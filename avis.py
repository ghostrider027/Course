"""Outil de la tâche « Avis de Claude ». La clé privée arrive par la variable CLE_AVIS, jamais par ce dépôt.

  python avis.py lire dernieres.json [dossier_avis]   affiche les dernières courses ; « avis_fait » dit si un avis existe
  python avis.py ecrire dernieres.json ID texte.txt dossier_avis   chiffre l'avis pour l'app
"""
import base64, datetime as dt, json, os, re, sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from sync import ouvrir, sceller


def fiche(chemin):
    cle = X25519PrivateKey.from_private_bytes(base64.b64decode(os.environ["CLE_AVIS"]))
    return ouvrir(json.loads(Path(chemin).read_text()), cle, b"sous530 partage")


def main():
    f = fiche(sys.argv[2])
    if sys.argv[1] == "lire":
        faits = {p.stem for p in Path(sys.argv[3], "avis").glob("*.json")} if len(sys.argv) > 3 else set()
        for c in f["courses"]:
            c["avis_fait"] = c["id"] in faits
        f.pop("cle_app")
        if "--champs" not in sys.argv:
            f.pop("champs", None)
        print(json.dumps(f, ensure_ascii=False, indent=1))
    elif sys.argv[1] == "ecrire":
        i, texte, dossier = sys.argv[3], Path(sys.argv[4]).read_text(encoding="utf-8").strip(), Path(sys.argv[5], "avis")
        if not re.fullmatch(r"\d+", i) or not texte:
            sys.exit("Identifiant ou texte invalide.")
        dossier.mkdir(parents=True, exist_ok=True)
        a = {"id": i, "texte": texte, "date": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}
        (dossier / f"{i}.json").write_text(json.dumps(sceller(a, f["cle_app"], b"sous530 avis")))
        print("Avis chiffré.")


if __name__ == "__main__":
    main()
