"""Sous 5:30 : lit Garmin Connect, chiffre tout, prépare la page.

Lancé par GitHub Actions. Deux secrets du dépôt : CLE_GARMIN et PHRASE_SECRETE.
Le journal d'exécution est public : ce programme n'y écrit aucune donnée personnelle.

Il produit deux fichiers chiffrés :
  site/donnees.chiffre.json  toutes les données, lisibles avec la phrase secrète
  partage/dernieres.json     les dernières courses, lisibles par la tâche « Avis de Claude »
"""
import base64, datetime as dt, glob, gzip, io, json, math, os, re, shutil, struct, sys, time, unicodedata
import urllib.error, urllib.parse, urllib.request, zipfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

GARMIN = "https://personal.connectapi.garmin.com"
JETON = "/personalapitoken-service/personal-api/personal-api-key/token"
DEBUT = dt.date(2026, 12, 23)   # premier jour avec la montre
METEO = "https://api.open-meteo.com/v1/forecast"
SCHEMA = 2                      # à augmenter pour tout relire
PAUSE = 0.35                    # secondes entre deux appels à Garmin
TOURS = 600_000                 # PBKDF2 : ralentit quiconque voudrait deviner la phrase
SORTIE, FICHIER = Path("site"), "donnees.chiffre.json"
PLAFOND, CIBLE = 160, 330       # sorties faciles (bpm) et allure cible (s/km)
# Clé publique de la tâche « Avis de Claude » : elle permet d'écrire pour elle, pas de lire.
CLE_CLAUDE = "JnVd8VO9tZV2uK6L6LrF12ZUPidVM8NdUdY61vddy0k="


class Erreur(Exception):
    pass


# ---------------------------------------------------------------- Garmin
class Garmin:
    def __init__(self, cle):
        self.cle, self.jeton = cle, None

    def _http(self, methode, chemin, autorisation, accepte):
        req = urllib.request.Request(GARMIN + chemin, method=methode, headers={
            "Authorization": autorisation, "Accept": accepte, "User-Agent": "sous530/2.0"})
        if methode == "POST":
            req.data = b""
        try:
            with urllib.request.urlopen(req, timeout=40) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, b""
        except urllib.error.URLError:
            raise Erreur("Garmin est injoignable pour l'instant.")
        except (TimeoutError, OSError):
            raise Erreur("Garmin met trop de temps à répondre.")

    def connexion(self):
        code, corps = self._http("POST", JETON, "ApiKey " + self.cle, "*/*")
        if code in (400, 401, 403):
            raise Erreur("Garmin refuse la clé : elle est incomplète, expirée ou supprimée.")
        if code == 429:
            raise Erreur("Garmin limite les demandes pour l'instant.")
        if code >= 300:
            raise Erreur(f"Garmin a répondu par une erreur ({code}) à la connexion.")
        self.jeton = corps.decode("utf-8", "replace").strip().strip('"')

    def lire(self, chemin, brut=False, **params):
        if params:
            chemin += "?" + urllib.parse.urlencode(params)
        for essai in range(3):
            time.sleep(PAUSE)
            code, corps = self._http("GET", chemin, "Bearer " + self.jeton,
                                     "*/*" if brut else "application/json")
            if code == 401 and essai == 0:
                self.connexion()
                continue
            if code == 429 and essai < 2:
                time.sleep(15 * (essai + 1))
                continue
            break
        if code == 429:
            raise Erreur("Garmin limite les demandes pour l'instant. Ce qui est déjà lu est gardé.")
        if code in (204, 404):
            return None
        if code >= 300:
            raise Erreur(f"Garmin a répondu par une erreur ({code}).")
        if brut:
            return corps
        return json.loads(corps) if corps.strip() else None


# ---------------------------------------------------------------- fichier FIT
def lire_fit(o):
    """Renvoie [(secondes, mètres, bpm, pas/min, altitude)] depuis les messages « record ».

    La position GPS n'est jamais lue."""
    points, pos = [], 0
    while pos + 12 <= len(o):
        entete = o[pos]
        if entete < 12 or o[pos + 8:pos + 12] != b".FIT":
            break
        fin = pos + entete + struct.unpack_from("<I", o, pos + 4)[0]
        p, defs, dernier = pos + entete, {}, 0
        while p < min(fin, len(o)):
            h = o[p]; p += 1
            if h & 0x80:                                  # horodatage compressé
                local, dec = (h >> 5) & 3, h & 31
                dernier += (dec - (dernier & 31)) & 31
                heure = dernier
            elif h & 0x40:                                # définition
                bout = ">" if o[p + 1] else "<"
                num = struct.unpack_from(bout + "H", o, p + 2)[0]
                n = o[p + 4]; p += 5
                champs = [(o[p + 3 * i], o[p + 3 * i + 1]) for i in range(n)]
                p += 3 * n
                extra = 0
                if h & 0x20:
                    m = o[p]; p += 1
                    extra = sum(o[p + 3 * i + 1] for i in range(m))
                    p += 3 * m
                defs[h & 15] = (bout, num, champs, extra)
                continue
            else:
                local, heure = h & 15, None
            bout, num, champs, extra = defs[local]
            dist = fc = cad = alt = None
            for f, taille in champs:
                if f == 253 and taille == 4:
                    dernier = heure = struct.unpack_from(bout + "I", o, p)[0]
                elif num == 20:
                    if f == 5 and taille == 4:
                        v = struct.unpack_from(bout + "I", o, p)[0]
                        dist = None if v == 0xFFFFFFFF else v / 100
                    elif f == 3 and taille == 1:
                        fc = None if o[p] in (0, 255) else o[p]
                    elif f == 4 and taille == 1:
                        cad = None if o[p] in (0, 255) else o[p] * 2
                    elif f == 78 and taille == 4:
                        v = struct.unpack_from(bout + "I", o, p)[0]
                        alt = None if v == 0xFFFFFFFF else v / 5 - 500
                    elif f == 2 and taille == 2 and alt is None:
                        v = struct.unpack_from(bout + "H", o, p)[0]
                        alt = None if v == 0xFFFF else v / 5 - 500
                p += taille
            p += extra
            if num == 20 and heure and dist is not None:
                points.append((heure, dist, fc, cad, alt))
        pos = fin + 2
    return points


def trace(zip_ou_fit, pas=10):
    """Allège la séance à un point toutes les 10 s : temps, distance, bpm, cadence, altitude."""
    if zip_ou_fit[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(zip_ou_fit)) as z:
            nom = next((n for n in z.namelist() if n.lower().endswith(".fit")), None)
            if not nom:
                return None
            zip_ou_fit = z.read(nom)
    pts = lire_fit(zip_ou_fit)
    if len(pts) < 2:
        return None
    t0, r, sac = pts[0][0], {k: [] for k in "tdhca"}, {k: [] for k in "hca"}
    for i, (t, d, h, c, a) in enumerate(pts):
        for k, v in (("h", h), ("c", c), ("a", a)):
            if v is not None:
                sac[k].append(v)
        if not r["t"] or t - t0 - r["t"][-1] >= pas or i == len(pts) - 1:
            if r["d"] and (d < r["d"][-1] or t - t0 <= r["t"][-1]):
                continue
            r["t"].append(t - t0); r["d"].append(round(d))
            for k in "hca":
                r[k].append(round(sum(sac[k]) / len(sac[k])) if sac[k] else None)
                sac[k] = []
    return {k: v for k, v in r.items() if any(x is not None for x in v)}


# ---------------------------------------------------------------- lecture souple des réponses
def creuser(o, *cles):
    for c in cles:
        o = o.get(c) if isinstance(o, dict) else None
    return o


def nombre(o, *cles):
    v = creuser(o, *cles) if cles else o
    if isinstance(v, dict):
        v = v.get("value")
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def premier(*valeurs):
    return next((v for v in valeurs if v is not None), None)


def chercher(o, cle):
    """Première valeur numérique de « cle », où qu'elle soit dans la réponse."""
    if isinstance(o, dict):
        if nombre(o, cle) is not None:
            return nombre(o, cle)
        o = list(o.values())
    if isinstance(o, list):
        for x in o:
            v = chercher(x, cle)
            if v is not None:
                return v
    return None


def heure_locale(v):
    """Heure murale en minutes depuis minuit : Garmin l'envoie en millisecondes ou en texte ISO."""
    if isinstance(v, (int, float)) and v > 0:
        t = dt.datetime.fromtimestamp(v / 1000, dt.timezone.utc)
    elif isinstance(v, str):
        try:
            t = dt.datetime.fromisoformat(v[:19])
        except ValueError:
            return None
    else:
        return None
    return t.hour * 60 + t.minute


IGNORER = re.compile(r"(?i)(id|pk|timestamp\w*|version|uuid|offset\w*|millis\w*|(optimal|ideal)\w*)$")


def aplatir(o, prefixe="", sortie=None, prof=0):
    """Garde toutes les mesures chiffrées d'une réponse, pour l'explorateur."""
    sortie = {} if sortie is None else sortie
    if isinstance(o, dict) and prof < 4:
        for k, v in o.items():
            if not IGNORER.search(k):
                aplatir(v, f"{prefixe}.{k}" if prefixe else k, sortie, prof + 1)
    elif isinstance(o, (int, float)) and not isinstance(o, bool) and len(sortie) < 150:
        sortie[re.sub(r"\.value$", "", prefixe)] = round(o, 2)
    return sortie


def tranches(debut, fin, n):
    while debut <= fin:
        stop = min(fin, debut + dt.timedelta(days=n - 1))
        yield debut.isoformat(), stop.isoformat()
        debut = stop + dt.timedelta(days=1)


def quart(ms):
    t = dt.datetime.fromtimestamp(ms / 1000)
    return t.date().isoformat(), (t.hour * 60 + t.minute) // 15


# ---------------------------------------------------------------- jour par jour
def jour_resume(x):
    bb, st, im = x.get("bodyBattery"), x.get("stress"), x.get("intensityMinutes")
    return {
        "pas": nombre(x, "movement", "steps"),
        "objpas": premier(nombre(x, "movement", "steps", "goal"), nombre(x, "movement", "stepsGoal")),
        "dist": premier(nombre(x, "movement", "distanceMeters"), nombre(x, "movement", "steps", "distanceInMeters")),
        "etages": nombre(x, "movement", "floorsAscended"),
        "kcalact": nombre(x, "calories", "burnedActive"),
        "repos": nombre(x, "heartRate", "restingValue"),
        "fcmin": nombre(x, "heartRate", "minValue"), "fcmaxj": nombre(x, "heartRate", "maxValue"),
        "stress": nombre(st, "avgLevel"), "stressmax": nombre(st, "maxLevel"),
        "bb": nombre(bb, "maxValue"), "bbmin": nombre(bb, "minValue"),
        "bbplus": nombre(bb, "chargedValue"), "bbmoins": nombre(bb, "drainedValue"),
        "bbact": nombre(bb, "latestValue"),
        "intmod": nombre(im, "moderate"), "intvig": nombre(im, "vigorous"), "intobj": nombre(im, "goal"),
        "spo2": nombre(x, "pulseOx", "avgValue"), "spo2min": nombre(x, "pulseOx", "minValue"),
        "resp": nombre(x, "respiration", "avgValue"),
    }


def jour_sommeil(x):
    besoin = nombre(x, "sleepNeed", "actual")
    return {
        "sommeil": nombre(x, "sleepTimeSeconds"), "profond": nombre(x, "deepSleepSeconds"),
        "leger": nombre(x, "lightSleepSeconds"), "rem": nombre(x, "remSleepSeconds"),
        "eveil": nombre(x, "awakeSleepSeconds"), "sieste": nombre(x, "napTimeSeconds"),
        "reveils": nombre(x, "awakeCount"), "fcnuit": nombre(x, "avgHeartRate"),
        "stressnuit": nombre(x, "avgSleepStress"), "respnuit": nombre(x, "averageRespirationValue"),
        "spo2nuit": nombre(x, "averageSpO2Value"), "spo2nuitmin": nombre(x, "lowestSpO2Value"),
        "score": nombre(x, "sleepScores", "overall"),
        "besoin": besoin * 60 if besoin and 240 <= besoin <= 900 else None,
        "coucher": heure_locale(x.get("sleepStartTimestampLocal")),
        "lever": heure_locale(x.get("sleepEndTimestampLocal")),
    }


def jour_vfc(x):
    return {"vfc": nombre(x, "lastNightAvg"), "vfc7": nombre(x, "weeklyAvg"),
            "vfcmax": nombre(x, "lastNight5MinHigh"), "vfcbas": nombre(x, "baseline", "balancedLow"),
            "vfchaut": nombre(x, "baseline", "balancedUpper")}


def jour_stress(x):
    v = x.get("values") if isinstance(x.get("values"), dict) else x
    return {"stressrepos": nombre(v, "restStressDuration"), "stressbas": nombre(v, "lowStressDuration"),
            "stressmoyen": nombre(v, "mediumStressDuration"), "stresshaut": nombre(v, "highStressDuration")}


def activite(a, connu):
    z = [nombre(a, f"hrTimeInZone_{i}") for i in range(1, 6)]
    r = {
        "id": str(a["activityId"]), "nom": a.get("activityName") or "Activité",
        "type": str(creuser(a, "activityType", "typeKey") or "autre"),
        "date": a["startTimeLocal"][:10], "heure": a["startTimeLocal"][11:16],
        "m": nombre(a, "distance") or 0, "s": nombre(a, "duration") or 0, "mouv": nombre(a, "movingDuration"),
        "fc": nombre(a, "averageHR"), "fcmax": nombre(a, "maxHR"), "dplus": nombre(a, "elevationGain"),
        "kcal": nombre(a, "calories"), "cad": nombre(a, "averageRunningCadenceInStepsPerMinute"),
        "foulee": nombre(a, "avgStrideLength"), "osc": nombre(a, "avgVerticalOscillation"),
        "contact": nombre(a, "avgGroundContactTime"), "ratio": nombre(a, "avgVerticalRatio"),
        "watts": nombre(a, "avgPower"), "te": nombre(a, "aerobicTrainingEffect"),
        "tea": nombre(a, "anaerobicTrainingEffect"), "charge": nombre(a, "activityTrainingLoad"),
        "vo2": nombre(a, "vO2MaxValue"), "dbb": nombre(a, "differenceBodyBattery"),
        "tmin": nombre(a, "minTemperature"), "tmax": nombre(a, "maxTemperature"),
        "effet": a.get("trainingEffectLabel") if isinstance(a.get("trainingEffectLabel"), str) else None,
        "zones": z if any(z) else None,
    }
    r = {k: v for k, v in r.items() if v is not None}
    r["course"] = "running" in r["type"] and r["m"] > 0
    for k in ("trace", "essais", "vu", "meteo"):
        if k in connu:
            r[k] = connu[k]
    r.setdefault("vu", dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))
    return r


# ---------------------------------------------------------------- météo
def depart(a):
    """Zone de départ arrondie à environ 1 km, début et fin (UTC). None sans GPS (tapis, salle)."""
    la, lo, t = nombre(a, "startLatitude"), nombre(a, "startLongitude"), a.get("startTimeGMT")
    s = premier(nombre(a, "elapsedDuration"), nombre(a, "duration"))
    if la is None or lo is None or (la == 0 and lo == 0) or not s or not isinstance(t, str):
        return None
    d = dt.datetime.fromisoformat(t[:19]).replace(tzinfo=dt.timezone.utc).timestamp()
    return round(la, 2), round(lo, 2), d, d + s


def resumer_meteo(o, d, f):
    """Conditions entre d et f, à partir des valeurs horaires d'Open-Meteo.

    Température, humidité et vent sont instantanés ; pluie et rafales portent sur la période précédente."""
    h = o["hourly"]
    T = h["time"]

    def instantane(cle, t):
        for i in range(len(T) - 1):
            if T[i] <= t <= T[i + 1] and h[cle][i] is not None and h[cle][i + 1] is not None:
                return h[cle][i] + (h[cle][i + 1] - h[cle][i]) * (t - T[i]) / (T[i + 1] - T[i])
        raise ValueError("heure absente")

    def cumul(b, pas):
        parts = [(v, max(0, min(f, t) - max(d, t - pas)) / pas) for t, v in zip(b["time"], b["precipitation"])]
        utiles = [(v, p) for v, p in parts if p > 0]
        if any(v is None for v, _ in utiles) or sum(p for _, p in utiles) * pas < (f - d) * .99:
            return None
        return sum(v * p for v, p in utiles)

    ts = [d + (f - d) * i / 12 for i in range(13)]
    moy = lambda cle: sum(instantane(cle, t) for t in ts) / len(ts)
    x = y = 0
    for t in ts:                                          # moyenne vectorielle de la direction
        i = min(range(len(T)), key=lambda k: abs(T[k] - t))
        a, v = math.radians(h["wind_direction_10m"][i]), h["wind_speed_10m"][i]
        x, y = x + v * math.sin(a), y + v * math.cos(a)
    rafales = [v for t, v in zip(T, h["wind_gusts_10m"]) if v is not None and t > d and t - 3600 < f]
    pluie = premier(cumul(o["minutely_15"], 900) if o.get("minutely_15") else None, cumul(h, 3600))
    r = {"temp": round(moy("temperature_2m"), 1), "ressenti": round(moy("apparent_temperature"), 1),
         "humidite": round(moy("relative_humidity_2m")), "vent": round(moy("wind_speed_10m")),
         "vent_de": round(math.degrees(math.atan2(x, y))) % 360,
         "rafales": round(max(rafales)) if rafales else None, "pluie": None if pluie is None else round(pluie, 1)}
    return {k: v for k, v in r.items() if v is not None}


def meteo(zone):
    la, lo, d, f = zone
    jour = lambda t: dt.datetime.fromtimestamp(t, dt.timezone.utc).date().isoformat()
    q = urllib.parse.urlencode({
        "latitude": la, "longitude": lo, "start_date": jour(d - 3600), "end_date": jour(f + 3600),
        "timeformat": "unixtime", "timezone": "GMT", "minutely_15": "precipitation",
        "hourly": "temperature_2m,apparent_temperature,relative_humidity_2m,precipitation,"
                  "wind_speed_10m,wind_gusts_10m,wind_direction_10m"}, safe=",")
    with urllib.request.urlopen(urllib.request.Request(f"{METEO}?{q}", headers={"User-Agent": "sous530/2.0"}), timeout=20) as r:
        m = resumer_meteo(json.loads(r.read()), d, f)
    if time.time() < f + 3 * 3600:
        m["provisoire"] = True                            # encore une prévision : relue au passage suivant
    return m


def synchroniser(base, cle):
    """Complète « base » et renvoie un message d'erreur, ou None."""
    absents = []

    def facultatif(nom, f):
        """Mesure en plus : si la montre ou l'API ne la donne pas, on continue sans elle."""
        try:
            f()
        except Erreur as e:
            if "limite" in str(e) or "clé" in str(e):
                raise
            absents.append(nom)
        except (KeyError, TypeError, ValueError, AttributeError, IndexError):
            absents.append(nom)

    def ranger(date, valeurs):
        if isinstance(date, str) and date[:10] >= DEBUT.isoformat():
            base["jours"].setdefault(date[:10], {}).update({k: v for k, v in valeurs.items() if v is not None})

    try:
        print("Connexion à Garmin", flush=True)
        g = Garmin(cle)
        g.connexion()
        fin = dt.date.today()
        debut = DEBUT
        if base["maj"]:
            debut = max(DEBUT, dt.date.fromisoformat(base["maj"][:10]) - dt.timedelta(days=3))

        print("Lecture des activités", flush=True)
        debut_a = max(DEBUT, debut - dt.timedelta(days=4))
        vues, zones_depart, i = {}, {}, 0
        while True:
            lot = g.lire("/activitylist-service/activities/search/activities", start=i, limit=100,
                         startDate=debut_a.isoformat(), endDate=fin.isoformat()) or []
            for a in lot:
                k = str(a["activityId"])
                vues[k] = activite(a, base["activites"].get(k, {}))
                if vues[k]["course"] and vues[k].get("meteo", {}).get("provisoire", True):
                    try:
                        zones_depart[k] = depart(a)
                    except ValueError:
                        pass
            if len(lot) < 100:
                break
            i += 100
        base["activites"] = {**{k: c for k, c in base["activites"].items() if c["date"] < debut_a.isoformat()}, **vues}

        print("Lecture de la météo", flush=True)
        for k, zone in zones_depart.items():
            if zone:
                try:
                    vues[k]["meteo"] = meteo(zone)
                except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
                    print(f"Météo indisponible cette fois ({type(e).__name__}).", flush=True)

        print("Lecture des données de santé", flush=True)

        def resumes():
            for a, b in tranches(debut, fin, 28):
                for x in creuser(g.lire("/usersummary-service/v2/dailysummaries", startDate=a, endDate=b), "data") or []:
                    ranger(x.get("calendarDate"), {**jour_resume(x)})
                    base["brut"].setdefault(x["calendarDate"], {}).update(aplatir(x))

        def sommeil():
            for a, b in tranches(debut, fin, 28):
                for x in g.lire("/sleep-service/sleep/dailySleepSummariesByDate", startDate=a, endDate=b) or []:
                    if x.get("calendarDate"):
                        ranger(x["calendarDate"], jour_sommeil(x))
                        base["brut"].setdefault(x["calendarDate"], {}).update(aplatir(x, "sleep"))

        def vfc():
            for a, b in tranches(debut, fin, 28):
                for x in creuser(g.lire(f"/hrv-service/hrv/daily/{a}/{b}"), "hrvSummaries") or []:
                    ranger(x.get("calendarDate"), jour_vfc(x))

        def stress():
            for a, b in tranches(debut, fin, 28):
                for x in g.lire(f"/usersummary-service/stats/stress/daily/{a}/{b}") or []:
                    ranger(x.get("calendarDate"), jour_stress(x))

        def batterie():
            for x in g.lire("/wellness-service/wellness/bodyBattery/reports/daily",
                            startDate=max(debut, fin - dt.timedelta(days=7)).isoformat(), endDate=fin.isoformat()) or []:
                rang = {d.get("bodyBatteryValueDescriptorKey"): d.get("bodyBatteryValueDescriptorIndex")
                        for d in x.get("bodyBatteryValueDescriptorDTOList") or []}
                it, iv = rang.get("timestamp", 0), rang.get("bodyBatteryLevel", 1)
                for v in x.get("bodyBatteryValuesArray") or []:
                    if len(v) > max(it, iv) and v[iv] is not None:
                        d, q = quart(float(v[it]))
                        if d >= DEBUT.isoformat():
                            base["courbes"].setdefault(d, {}).setdefault("bb", [None] * 96)[q] = int(float(v[iv]))

        def pouls():
            for n in range(7, -1, -1):
                j = fin - dt.timedelta(days=n)
                if j < DEBUT or (n > 1 and creuser(base["courbes"], j.isoformat(), "fc")):
                    continue
                x = g.lire("/wellness-service/wellness/dailyHeartRate", date=j.isoformat())
                sacs = {}
                for v in (x or {}).get("heartRateValues") or []:
                    if len(v) > 1 and v[1]:
                        base["profil"]["derniere"] = max(v[0], base["profil"].get("derniere") or 0)
                        d, q = quart(v[0])
                        if d == j.isoformat():
                            sacs.setdefault(q, []).append(v[1])
                if sacs:
                    base["courbes"].setdefault(j.isoformat(), {})["fc"] = [
                        round(sum(sacs[q]) / len(sacs[q])) if q in sacs else None for q in range(96)]

        def vo2():
            for x in g.lire(f"/metrics-service/metrics/maxmet/daily/{debut}/{fin}") or []:
                s = x.get("generic") if isinstance(x.get("generic"), dict) else x
                ranger(s.get("calendarDate") or x.get("calendarDate"),
                       {"vo2": premier(nombre(s, "vo2MaxPreciseValue"), nombre(s, "vo2MaxValue"))})

        def age():
            x = g.lire(f"/fitnessage-service/fitnessage/v2/{fin}", fullHistoryScan="true")
            base["profil"].update({k: v for k, v in (
                ("ageforme", chercher(x, "fitnessAge")), ("agereel", chercher(x, "chronologicalAge")),
                ("agepossible", chercher(x, "achievableFitnessAge"))) if v is not None})

        def zones():
            z = g.lire("/biometric-service/heartRateZones/v2", generateDefaults="true") or []
            z = next((x for x in z if x.get("sport") == "RUNNING"), z[0] if z else None)
            if z and all(nombre(z, f"zone{i}Floor") for i in range(1, 6)):
                base["profil"]["zones"] = [nombre(z, f"zone{i}Floor") for i in range(1, 6)]
                base["profil"]["fcmax"] = nombre(z, "maxHeartRateUsed")

        def poids():
            for x in creuser(g.lire(f"/weight-service/weight/range/{debut}/{fin}", includeAll="true"),
                             "dailyWeightSummaries") or []:
                p = nombre(x, "latestWeight", "weight")
                ranger(x.get("summaryDate"), {"poids": round(p / 1000, 1) if p else None})

        for nom, f in (("résumés du jour", resumes), ("sommeil", sommeil), ("VFC", vfc), ("stress", stress),
                       ("Body Battery", batterie), ("fréquence cardiaque", pouls), ("VO2 max", vo2),
                       ("âge de forme", age), ("zones", zones), ("poids", poids)):
            facultatif(nom, f)
        limite = (fin - dt.timedelta(days=13)).isoformat()
        base["courbes"] = {d: c for d, c in base["courbes"].items() if d >= limite}

        print("Lecture du détail des courses", flush=True)
        for c in sorted(base["activites"].values(), key=lambda c: c["date"], reverse=True):
            if not c["course"] or c.get("trace") or c.get("essais", 0) >= 4:
                continue
            c["essais"] = c.get("essais", 0) + 1
            try:
                corps = g.lire(f"/download-service/files/activity/{c['id']}", brut=True)
                c["trace"] = trace(corps) if corps else None
            except Erreur as e:
                if "limite" in str(e) or "clé" in str(e):
                    raise
            except (struct.error, IndexError, KeyError, zipfile.BadZipFile):
                pass
        base["maj"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        base["absents"] = absents
        graves = [a for a in absents if a in ("résumés du jour", "sommeil", "VFC")]
        if graves:
            return "Non lu cette fois : " + ", ".join(graves) + "."
    except Erreur as e:
        return str(e)
    except Exception as e:                                # format inattendu
        return f"Réponse inattendue de Garmin ({type(e).__name__}). Envoie ce message à Claude."
    return None


# ---------------------------------------------------------------- analyse d'une course
def position(t, metres):
    """Temps de passage à une distance donnée, par interpolation."""
    T, D = t["t"], t["d"]
    for i in range(1, len(D)):
        if D[i] >= metres:
            e = D[i] - D[i - 1]
            return T[i - 1] + (T[i] - T[i - 1]) * ((metres - D[i - 1]) / e if e else 1)
    return T[-1]


def moyenne(t, a, b, k="h"):
    v = [x for x, s in zip(t.get(k) or [], t["t"]) if x is not None and a < s <= b]
    return round(sum(v) / len(v)) if v else None


def kilometres(t):
    r, avant = [], 0
    for k in range(1, int(t["d"][-1] // 1000) + 1):
        ici = position(t, k * 1000)
        r.append({"km": k, "s": round(ici - avant), "fc": moyenne(t, avant, ici)})
        avant = ici
    reste = t["d"][-1] - 1000 * len(r)
    if reste >= 200:
        r.append({"km": round(len(r) + reste / 1000, 2), "s": round((t["t"][-1] - avant) / reste * 1000),
                  "fc": moyenne(t, avant, t["t"][-1])})
    return r


def tenu(t, allure=CIBLE):
    """Plus longue portion continue dont l'allure moyenne tient la cible, pauses comprises."""
    T, D = t["t"], t["d"]
    f = [x - allure / 1000 * y for x, y in zip(T, D)]
    pile, m = [], 0
    for i in range(len(f)):
        if not pile or f[i] > f[pile[-1]]:
            pile.append(i)
    for j in range(len(f) - 1, -1, -1):
        while pile and f[pile[-1]] >= f[j]:
            i = pile.pop()
            if j > i:
                m = max(m, D[j] - D[i])
    return m if m >= 200 else 0


def derive(t):
    """Baisse du rendement (mètres par battement) entre les deux moitiés, en %."""
    mi, bout = t["t"][-1] / 2, t["t"][-1]
    if bout < 1500 or not t.get("h"):
        return None
    milieu = next(d for s, d in zip(t["t"], t["d"]) if s >= mi)
    a, b = moyenne(t, 300, mi), moyenne(t, mi, bout)
    d0 = next(d for s, d in zip(t["t"], t["d"]) if s >= 300)
    if not a or not b:
        return None
    r1, r2 = (milieu - d0) / ((mi - 300) * a), (t["d"][-1] - milieu) / ((bout - mi) * b)
    return round((r1 - r2) / r1 * 100, 1) if r1 else None


def sous(t, plafond=PLAFOND):
    a = b = 0
    for i in range(1, len(t["t"])):
        h = (t.get("h") or [None] * len(t["t"]))[i]
        if h:
            b += t["t"][i] - t["t"][i - 1]
            a += (t["t"][i] - t["t"][i - 1]) if h <= plafond else 0
    return round(a / b * 100) if b else None


def apparier(plan, courses):
    """Associe chaque séance à la course du jour même, sinon à un jour près."""
    pris, r = set(), {}
    for ecart in (0, 1):
        for s in (s for w in plan["semaines"] for s in w["s"]):
            if s["d"] in r:
                continue
            for c in courses:
                if c["id"] not in pris and abs((dt.date.fromisoformat(c["date"]) - dt.date.fromisoformat(s["d"])).days) == ecart:
                    r[s["d"]] = c["id"]
                    pris.add(c["id"])
                    break
    return r


def pour_claude(base, plan, liens, cle_app):
    seances = {s["d"]: {**s, "semaine": w["n"], "focus": w["f"]} for w in plan["semaines"] for s in w["s"]}
    inverse = {v: k for k, v in liens.items()}
    courses = sorted((c for c in base["activites"].values() if c["course"]), key=lambda c: (c["date"], c["heure"]))
    fiches = []
    for c in courses[-6:]:
        t = c.get("trace")
        f = {k: c.get(k) for k in ("id", "date", "heure", "vu", "fc", "fcmax", "dplus", "cad", "te", "tea", "charge", "vo2", "tmin", "tmax")}
        f.update(km=round(c["m"] / 1000, 2), duree_s=round(c["s"]), allure_s_km=round(c["s"] / c["m"] * 1000))
        if t:
            f.update(kilometres=kilometres(t), metres_tenus_a_530=tenu(t), part_sous_160=sous(t), derive_cardiaque=derive(t))
        if c.get("meteo"):
            f["meteo"] = c["meteo"]
        s = seances.get(inverse.get(c["id"]))
        f["seance_prevue"] = {k: s[k] for k in ("d", "t", "km", "ti", "obj", "st", "semaine", "focus")} if s else None
        fiches.append({k: v for k, v in f.items() if v is not None or k == "seance_prevue"})
    auj = dt.date.today().isoformat()
    sante = [{"date": d, **{k: j[k] for k in ("sommeil", "score", "vfc", "vfcbas", "vfchaut", "repos", "bb", "stress") if k in j}}
             for d, j in sorted(base["jours"].items())[-10:]]
    return {"genere": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "cle_app": cle_app,
            "courses": fiches[::-1], "sante": sante,
            "prochaines": [{k: s[k] for k in ("d", "t", "km", "ti", "obj")} for d, s in sorted(seances.items())
                           if d >= auj and d not in liens][:3],
            "absents": base.get("absents"),
            "champs": {"jour": sorted({k for j in base["jours"].values() for k in j}),
                       "brut": sorted({k for j in base["brut"].values() for k in j}),
                       "activite": sorted({k for c in base["activites"].values() for k in c}),
                       "courbes": sorted({k for c in base["courbes"].values() for k in c}),
                       "profil": sorted(base["profil"])}}


# ---------------------------------------------------------------- chiffrement
def b64(o):
    return base64.b64encode(o).decode()


def deriver(phrase, sel, tours=TOURS):
    return PBKDF2HMAC(SHA256(), 32, sel, tours).derive(unicodedata.normalize("NFC", phrase).encode("utf-8"))


def serrer(objet):
    return gzip.compress(json.dumps(objet, ensure_ascii=False, separators=(",", ":")).encode())


def chiffrer(objet, cle, sel):
    """gzip puis AES-256-GCM, avec un nonce neuf à chaque fois."""
    iv = os.urandom(12)
    return {"v": 1, "tours": TOURS, "sel": b64(sel), "iv": b64(iv), "data": b64(AESGCM(cle).encrypt(iv, serrer(objet), None))}


def dechiffrer(o, phrase):
    d = base64.b64decode
    clair = AESGCM(deriver(phrase, d(o["sel"]), o["tours"])).decrypt(d(o["iv"]), d(o["data"]), None)
    return json.loads(gzip.decompress(clair))


def cle_boite(partage, info):
    return HKDF(SHA256(), 32, None, info).derive(partage)


def sceller(objet, publique, info):
    """Chiffre pour le détenteur d'une clé X25519. Taille arrondie : elle ne dit rien du contenu."""
    moi, clair = X25519PrivateKey.generate(), serrer(objet)
    clair = struct.pack(">I", len(clair)) + clair
    clair += b"\0" * (-len(clair) % 8192)
    k = cle_boite(moi.exchange(X25519PublicKey.from_public_bytes(base64.b64decode(publique))), info)
    iv = os.urandom(12)
    return {"v": 1, "pub": b64(moi.public_key().public_bytes_raw()), "iv": b64(iv), "data": b64(AESGCM(k).encrypt(iv, clair, None))}


def ouvrir(o, privee, info):
    d = base64.b64decode
    k = cle_boite(privee.exchange(X25519PublicKey.from_public_bytes(d(o["pub"]))), info)
    clair = AESGCM(k).decrypt(d(o["iv"]), d(o["data"]), None)
    return json.loads(gzip.decompress(clair[4:4 + struct.unpack(">I", clair[:4])[0]]))


def vide():
    return {"schema": SCHEMA, "maj": None, "activites": {}, "jours": {}, "brut": {}, "courbes": {}, "profil": {}, "avis": {}}


def precedent(url, phrase):
    """Reprend le fichier déjà publié, pour ne pas tout relire chez Garmin."""
    try:
        with urllib.request.urlopen(f"{url.rstrip('/')}/{FICHIER}?t={int(time.time())}", timeout=40) as r:
            o = json.loads(r.read())
        b, sel = dechiffrer(o, phrase), base64.b64decode(o["sel"])
        if b.get("schema") == SCHEMA:
            return {k: b.get(k, v) for k, v in vide().items()}, sel
        print("Nouvelle version de l'app : relecture complète.")
        return vide(), sel
    except InvalidTag:
        print("La phrase secrète a changé : relecture complète.")
    except (OSError, ValueError, KeyError):
        print("Pas encore de données publiées : première lecture.")
    return vide(), os.urandom(16)


def main():
    os.environ["TZ"] = "Europe/Brussels"
    if hasattr(time, "tzset"):
        time.tzset()
    cle = "".join(os.environ.get("CLE_GARMIN", "").split())
    phrase = os.environ.get("PHRASE_SECRETE", "").strip()
    if not cle or not phrase:
        sys.exit("Il manque un secret : vérifie CLE_GARMIN et PHRASE_SECRETE dans les réglages du dépôt.")
    if len(phrase) < 20:
        sys.exit("PHRASE_SECRETE est trop courte : il faut au moins 20 caractères.")
    plan = json.loads(Path("plan.json").read_text(encoding="utf-8"))
    base, sel = precedent(os.environ.get("ADRESSE_PAGE", ""), phrase)
    erreur = synchroniser(base, cle)

    maitre = deriver(phrase, sel)
    privee = X25519PrivateKey.from_private_bytes(HKDF(SHA256(), 32, None, b"sous530 boite avis").derive(maitre))
    for f in glob.glob("avis_claude/avis/*.json"):
        try:
            a = ouvrir(json.loads(Path(f).read_text()), privee, b"sous530 avis")
            base["avis"][str(a["id"])] = {"texte": str(a["texte"])[:4000], "date": str(a.get("date", ""))[:25]}
        except (InvalidTag, ValueError, KeyError, TypeError, OSError, struct.error):
            pass                                          # écrit pour une ancienne phrase : ignoré

    courses = sorted((c for c in base["activites"].values() if c["course"]), key=lambda c: (c["date"], c["heure"]))
    liens = apparier(plan, courses)
    SORTIE.mkdir(exist_ok=True)
    contenu = {**base, "erreur": erreur, "plan": plan, "liens": liens, "debut": DEBUT.isoformat()}
    (SORTIE / FICHIER).write_text(json.dumps(chiffrer(contenu, maitre, sel)), encoding="utf-8")
    for f in ("index.html", "app.webmanifest", "icone.png", "icone-192.png", "icone-ronde.png"):
        shutil.copy(f, SORTIE / f)

    partage = Path("partage")
    partage.mkdir(exist_ok=True)
    fiche = pour_claude(base, plan, liens, b64(privee.public_key().public_bytes_raw()))
    (partage / "dernieres.json").write_text(json.dumps(sceller(fiche, CLE_CLAUDE, b"sous530 partage")), encoding="utf-8")

    if erreur and os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write("probleme=oui\n")
    print("Problème pendant la lecture : le détail s'affiche dans l'app." if erreur else "Lecture terminée.")


if __name__ == "__main__":
    main()
