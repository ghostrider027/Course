"""Sous 5:30, version GitHub : lit Garmin Connect, chiffre tout, prépare la page.

Lancé par GitHub Actions. Deux secrets du dépôt : CLE_GARMIN et PHRASE_SECRETE.
Le journal d'exécution est public : ce programme n'y écrit aucune donnée personnelle.
"""
import base64, datetime as dt, gzip, io, json, os, shutil, struct, sys, time, unicodedata
import urllib.error, urllib.parse, urllib.request, zipfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

GARMIN = "https://personal.connectapi.garmin.com"
JETON = "/personalapitoken-service/personal-api/personal-api-key/token"
HISTORIQUE = 180          # jours relus au premier lancement
PAUSE = 0.4               # secondes entre deux appels à Garmin
TOURS = 600_000           # PBKDF2 : ralentit quiconque voudrait deviner la phrase
SORTIE, FICHIER = Path("site"), "donnees.chiffre.json"


class Erreur(Exception):
    pass


# ---------------------------------------------------------------- Garmin
class Garmin:
    def __init__(self, cle):
        self.cle, self.jeton = cle, None

    def _http(self, methode, chemin, autorisation, accepte):
        req = urllib.request.Request(GARMIN + chemin, method=methode, headers={
            "Authorization": autorisation, "Accept": accepte, "User-Agent": "sous530/1.0"})
        if methode == "POST":
            req.data = b""
        try:
            with urllib.request.urlopen(req, timeout=40) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, b""
        except urllib.error.URLError as e:
            raise Erreur("Garmin est injoignable pour l'instant.")
        except (TimeoutError, OSError):
            raise Erreur("Garmin met trop de temps à répondre. Réessaie dans quelques minutes.")

    def connexion(self):
        code, corps = self._http("POST", JETON, "ApiKey " + self.cle, "*/*")
        if code in (400, 401, 403):
            raise Erreur("Garmin refuse la clé : elle est incomplète, expirée ou supprimée.")
        if code == 429:
            raise Erreur("Garmin limite les demandes pour l'instant. Réessaie plus tard.")
        if code >= 300:
            raise Erreur(f"Garmin a répondu par une erreur ({code}) à la connexion.")
        self.jeton = corps.decode("utf-8", "replace").strip().strip('"')

    def lire(self, chemin, brut=False, **params):
        if params:
            chemin += "?" + urllib.parse.urlencode(params)
        if not self.jeton:
            self.connexion()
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
TAILLES = {0: 1, 1: 1, 2: 1, 3: 2, 4: 2, 5: 4, 6: 4, 7: 1, 8: 4, 9: 8, 10: 1, 11: 2,
           12: 4, 13: 1, 14: 8, 15: 8, 16: 8}


def lire_fit(o):
    """Renvoie [(secondes, mètres, bpm ou None)] depuis les messages « record »."""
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
            dist = fc = None
            for f, taille in champs:
                if f == 253 and taille == 4:
                    dernier = heure = struct.unpack_from(bout + "I", o, p)[0]
                elif num == 20 and f == 5 and taille == 4:
                    v = struct.unpack_from(bout + "I", o, p)[0]
                    dist = None if v == 0xFFFFFFFF else v / 100
                elif num == 20 and f == 3 and taille == 1:
                    fc = None if o[p] in (0, 255) else o[p]
                p += taille
            p += extra
            if num == 20 and heure and dist is not None:
                points.append((heure, dist, fc))
        pos = fin + 2
    return points


def trace(zip_ou_fit, pas=10):
    """Allège la séance à un point toutes les 10 s : {t, d, h}."""
    if zip_ou_fit[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(zip_ou_fit)) as z:
            nom = next((n for n in z.namelist() if n.lower().endswith(".fit")), None)
            if not nom:
                return None
            zip_ou_fit = z.read(nom)
    pts = lire_fit(zip_ou_fit)
    if len(pts) < 2:
        return None
    t0, T, D, H, sac = pts[0][0], [], [], [], []
    for i, (t, d, h) in enumerate(pts):
        if h:
            sac.append(h)
        if not T or t - t0 - T[-1] >= pas or i == len(pts) - 1:
            if D and d < D[-1]:
                continue
            T.append(t - t0); D.append(round(d)); H.append(round(sum(sac) / len(sac)) if sac else None)
            sac = []
    return {"t": T, "d": D, "h": H}


# ---------------------------------------------------------------- synchronisation
def creuser(o, *cles):
    for c in cles:
        o = o.get(c) if isinstance(o, dict) else None
    return o


def tranches(debut, fin, n):
    while debut <= fin:
        stop = min(fin, debut + dt.timedelta(days=n - 1))
        yield debut.isoformat(), stop.isoformat()
        debut = stop + dt.timedelta(days=1)


def synchroniser(base, cle):
    """Complète « base » et renvoie un message d'erreur, ou None."""
    try:
        g = Garmin(cle)
        print("Connexion à Garmin", flush=True)
        g.connexion()
        fin = dt.date.today()
        debut = fin - dt.timedelta(days=HISTORIQUE)
        if base["maj"]:
            debut = max(debut, dt.date.fromisoformat(base["maj"][:10]) - dt.timedelta(days=7))

        print("Lecture des courses", flush=True)
        vues, i = {}, 0
        while True:
            lot = g.lire("/activitylist-service/activities/search/activities", start=i, limit=100,
                         startDate=debut.isoformat(), endDate=fin.isoformat()) or []
            for a in lot:
                if "running" not in str(creuser(a, "activityType", "typeKey")) or not a.get("distance"):
                    continue
                k = str(a["activityId"])
                vues[k] = {"id": k, "nom": a.get("activityName") or "Course",
                           "date": a["startTimeLocal"][:10], "heure": a["startTimeLocal"][11:16],
                           "m": a["distance"], "s": a.get("duration") or 0,
                           "fc": a.get("averageHR"), "fcmax": a.get("maxHR"),
                           "dplus": a.get("elevationGain"),
                           "trace": creuser(base["courses"], k, "trace")}
            if len(lot) < 100:
                break
            i += 100
        garde = {k: c for k, c in base["courses"].items() if c["date"] < debut.isoformat()}
        base["courses"] = {**garde, **vues}

        soucis = []
        etapes = [
            ("Lecture du sommeil", "sommeil", 28, lambda a, b: g.lire(
                "/sleep-service/sleep/dailySleepSummariesByDate", startDate=a, endDate=b)),
            ("Lecture de la VFC", "VFC", 28, lambda a, b: creuser(g.lire(
                f"/hrv-service/hrv/daily/{a}/{b}"), "hrvSummaries")),
            ("Lecture de la forme", "forme", 28, lambda a, b: creuser(g.lire(
                "/usersummary-service/v2/dailysummaries", startDate=a, endDate=b), "data")),
        ]
        debut_j = max(debut, fin - dt.timedelta(days=60))
        for titre, nom, n, appel in etapes:
            print(titre, flush=True)
            try:
                for a, b in tranches(debut_j, fin, n):
                    for x in appel(a, b) or []:
                        if not x.get("calendarDate"):
                            continue
                        j = base["jours"].setdefault(x["calendarDate"], {})
                        if nom == "sommeil":
                            neuf = {"sommeil": x.get("sleepTimeSeconds"),
                                    "score": creuser(x, "sleepScores", "overall", "value")}
                        elif nom == "VFC":
                            neuf = {"vfc": x.get("lastNightAvg"), "vfc7": x.get("weeklyAvg"),
                                    "vfcbas": creuser(x, "baseline", "balancedLow"),
                                    "vfchaut": creuser(x, "baseline", "balancedUpper")}
                        else:
                            neuf = {"repos": creuser(x, "heartRate", "restingValue"),
                                    "bb": creuser(x, "bodyBattery", "maxValue")}
                        j.update({k: v for k, v in neuf.items() if v is not None})
            except Erreur as e:
                if "limite" in str(e) or "clé" in str(e):
                    raise
                soucis.append(nom)

        reste = sorted((c for c in base["courses"].values() if not c.get("trace")),
                       key=lambda c: c["date"], reverse=True)
        print("Lecture du détail des courses", flush=True)
        for c in reste:
            try:
                corps = g.lire(f"/download-service/files/activity/{c['id']}", brut=True)
                c["trace"] = trace(corps) if corps else None
            except Erreur as e:
                if "limite" in str(e) or "clé" in str(e):
                    raise
            except (struct.error, IndexError, KeyError, zipfile.BadZipFile):
                pass
        base["maj"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        if soucis:
            return "Non lu cette fois : " + ", ".join(soucis) + "."
    except Erreur as e:
        return str(e)
    except Exception as e:                                # format inattendu
        return f"Réponse inattendue de Garmin ({type(e).__name__}). Envoie ce message à Claude."
    return None


# ---------------------------------------------------------------- plan « Plan course → 2027 »
# date, type (F facile, Q qualité, L longue, O option, T test), km, séance, objectif, version « avec du jus »
PLAN = [
 ["2026-11-18","F",6,"6 km facile + test cardio","3 km à 150-155 bpm stables",""],
 ["2026-11-19","Q",10,"10 km dont 4 × 4 min à 5:30","4 blocs de 4 min à 5:25-5:35/km",""],
 ["2026-11-22","L",10,"10 km facile + test cardio","10 km sans dépasser 160 bpm",""],
 ["2026-11-24","F",7,"7 km facile + test cardio","7 km sous 160 bpm",""],
 ["2026-11-26","Q",7,"7 km dont 3 × 6 min à 5:30","3 blocs de 6 min à 5:25-5:35/km",""],
 ["2026-11-28","O",4,"4 km très lents","Repos par défaut",""],
 ["2026-11-29","L",11,"11 km facile","11 km sans dépasser 160 bpm",""],
 ["2026-12-01","F",7,"7 km facile","7 km sous 160 bpm",""],
 ["2026-12-03","F",7,"7 km facile + test cardio","7 km sous 160 bpm",""],
 ["2026-12-05","O",4,"4 km très lents","Repos par défaut",""],
 ["2026-12-06","L",12,"12 km facile","12 km sans dépasser 160 bpm",""],
 ["2026-12-08","F",6,"6 km facile + test cardio de référence","3 km à 150-155 bpm stables",""],
 ["2026-12-10","F",5,"5 km facile + 4 lignes droites","5 km sous 160 bpm",""],
 ["2026-12-12","T",10,"Course 10 km","10 km en 59-60 min",""],
 ["2026-12-15","F",8,"8 km facile","8 km sous 160 bpm","9 km facile"],
 ["2026-12-17","Q",9,"9 km dont 3 × 2 km à 5:30","3 blocs de 2 km à 5:30/km","11 km dont 4 × 2 km à 5:30"],
 ["2026-12-19","O",5,"5 km très lents","Repos par défaut","6 km très lents"],
 ["2026-12-20","L",13,"13 km facile","13 km sans dépasser 160 bpm","15 km facile"],
 ["2026-12-22","F",8,"8 km facile","8 km sous 160 bpm","9 km facile"],
 ["2026-12-23","Q",8,"8 km dont 20 min continues à 5:30","20 min sans coupure à 5:30/km","10 km dont 30 min continues à 5:30"],
 ["2026-12-26","L",14,"14 km facile","14 km sans dépasser 160 bpm, marche autorisée","16 km facile"],
 ["2026-12-29","F",8,"8 km facile","8 km sous 160 bpm","9 km facile"],
 ["2026-12-30","Q",9,"9 km dont 2 × 3 km à 5:30","2 blocs de 3 km à 5:30/km","12 km dont 3 × 3 km à 5:30"],
 ["2027-01-03","L",15,"15 km, les 2 derniers à 5:30","13 km sous 160 bpm, puis 2 km à 5:30/km","17 km, les 3 derniers à 5:30"],
 ["2027-01-05","F",6,"6 km facile + test cardio n° 3","3 km à 150-155 bpm : battre ta référence",""],
 ["2027-01-07","Q",5,"5 km dont 4 × 1 min à 5:15","4 accélérations de 1 min à 5:15/km","6 km dont 6 × 1 min à 5:10"],
 ["2027-01-10","T",10,"Test 10 km","10 km sous 58:00","Test 10 km sous 57:00"],
]


# ---------------------------------------------------------------- chiffrement
def b64(o):
    return base64.b64encode(o).decode()


def deriver(phrase, sel, tours=TOURS):
    return PBKDF2HMAC(SHA256(), 32, sel, tours).derive(unicodedata.normalize("NFC", phrase).encode("utf-8"))


def chiffrer(objet, phrase, sel):
    """gzip puis AES-256-GCM, avec un nonce neuf à chaque fois."""
    iv = os.urandom(12)
    clair = gzip.compress(json.dumps(objet, ensure_ascii=False, separators=(",", ":")).encode())
    return {"v": 1, "tours": TOURS, "sel": b64(sel), "iv": b64(iv),
            "data": b64(AESGCM(deriver(phrase, sel)).encrypt(iv, clair, None))}


def dechiffrer(o, phrase):
    d = base64.b64decode
    clair = AESGCM(deriver(phrase, d(o["sel"]), o["tours"])).decrypt(d(o["iv"]), d(o["data"]), None)
    return json.loads(gzip.decompress(clair))


def precedent(url, phrase):
    """Reprend le fichier déjà publié, pour ne pas tout relire chez Garmin."""
    vide = {"maj": None, "courses": {}, "jours": {}}
    try:
        with urllib.request.urlopen(f"{url.rstrip('/')}/{FICHIER}?t={int(time.time())}", timeout=40) as r:
            o = json.loads(r.read())
        b = dechiffrer(o, phrase)
        return {k: b[k] for k in vide}, base64.b64decode(o["sel"])
    except (InvalidTag, KeyError):
        print("La phrase secrète a changé : relecture complète.")
    except (OSError, ValueError):
        print("Pas encore de données publiées : première lecture.")
    return vide, os.urandom(16)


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
    base, sel = precedent(os.environ.get("ADRESSE_PAGE", ""), phrase)
    erreur = synchroniser(base, cle)
    SORTIE.mkdir(exist_ok=True)
    contenu = {**base, "erreur": erreur, "plan": PLAN}
    (SORTIE / FICHIER).write_text(json.dumps(chiffrer(contenu, phrase, sel)), encoding="utf-8")
    for f in ("index.html", "icone.png"):
        shutil.copy(f, SORTIE / f)
    if erreur and os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write("probleme=oui\n")
    print("Problème pendant la lecture : le détail s'affiche dans l'app." if erreur else "Lecture terminée.")


if __name__ == "__main__":
    main()
