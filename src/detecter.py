"""Détection de tunnels DoH dans une capture (VM ou réseau réel).

    python src/detecter.py entrainer                                        # modèle CIRA seul
    python src/detecter.py calibrer benin1.pcap benin2.pcap --serveurs-doh 10.0.0.53
    python src/detecter.py detecter capture.pcap --serveurs-doh 10.0.0.53 --sortie alertes.csv
    python src/detecter.py evaluer dossier_test --serveurs-doh 10.0.0.53

`evaluer` attend un sous-dossier par source : dossier_test/benin/*.pcap, dossier_test/iodine/*.pcap...
"""
import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

import canonique as can
import modeles as mod

RACINE = Path(__file__).resolve().parent.parent
MODELE, JEU = "Gradient boosting", "canonique"
CHEMIN_CIRA = RACINE / "models" / "detecteur_cira.joblib"
CHEMIN_LOCAL = RACINE / "models" / "detecteur_local.joblib"
MIN_FLUX_LOCAUX = 100


def lire_captures(chemins, serveurs=None):
    """Captures -> variables canoniques, limitées aux serveurs DoH indiqués."""
    morceaux = [can.preparer_pcap(c).assign(capture=Path(c).name) for c in chemins]
    t = pd.concat(morceaux, ignore_index=True)
    if serveurs:
        t = t[t["DestinationIP"].isin(serveurs)].reset_index(drop=True)
    return t


def entrainer_cira():
    l2 = pd.read_parquet(RACINE / "data" / "processed" / "l2_v2.parquet")
    tr, va = l2[l2["split"] == "train"], l2[l2["split"] == "val"]
    m = mod.entrainer(tr, MODELE, JEU)
    seuil = mod.seuil_fausses_alertes(mod.proba(m, va[va["label"] == 0], JEU), 0.01)
    return {"modele": m, "seuil": seuil, "jeu": JEU, "flux_locaux": 0}


def calibrer(local: pd.DataFrame, taux=0.05):
    """Réentraîne avec la première moitié (dans le temps) du bénin local, règle le seuil sur la seconde."""
    if len(local) < MIN_FLUX_LOCAUX:
        raise ValueError(f"{len(local)} flux bénins locaux : il en faut au moins {MIN_FLUX_LOCAUX} (200 conseillés)")
    l2 = pd.read_parquet(RACINE / "data" / "processed" / "l2_v2.parquet")
    local = local.sort_values("TimeStamp").assign(label=0, outil="aucun", source="local")
    n = len(local) // 2
    m = mod.entrainer_avec_local(l2[l2["split"] == "train"], local[:n], MODELE, JEU)
    seuil = mod.seuil_fausses_alertes(mod.proba(m, local[n:], JEU), taux)
    return {"modele": m, "seuil": seuil, "jeu": JEU, "flux_locaux": len(local)}


def predire(t, d):
    if not len(t):
        return t.assign(score=[], alerte=[])
    p = mod.proba(d["modele"], t, d["jeu"])
    return t.assign(score=p, alerte=p >= d["seuil"])


def charger_detecteur(chemin=None):
    chemin = Path(chemin) if chemin else (CHEMIN_LOCAL if CHEMIN_LOCAL.exists() else CHEMIN_CIRA)
    d = joblib.load(chemin)
    print(f"Modèle : {chemin.name} | seuil {d['seuil']:.3f} | {d['flux_locaux']} flux locaux")
    if not d["flux_locaux"]:
        print("ATTENTION : modèle non calibré sur cet environnement, fausses alertes fréquentes attendues.")
    return d


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = p.add_subparsers(dest="action", required=True)
    sp.add_parser("entrainer")
    for nom in ("calibrer", "detecter", "evaluer"):
        s = sp.add_parser(nom)
        s.add_argument("chemins", nargs="+", type=Path)
        s.add_argument("--serveurs-doh", nargs="+", help="adresses IP des résolveurs DoH (recommandé)")
        s.add_argument("--modele", type=Path)
        s.add_argument("--sortie", type=Path)
    a = p.parse_args()

    if a.action == "entrainer":
        d = entrainer_cira()
        joblib.dump(d, CHEMIN_CIRA)
        print(f"{CHEMIN_CIRA} écrit, seuil {d['seuil']:.3f}")
    elif a.action == "calibrer":
        t = lire_captures(a.chemins, a.serveurs_doh)
        d = calibrer(t)
        sortie = a.sortie or CHEMIN_LOCAL
        joblib.dump(d, sortie)
        print(f"{sortie} écrit : {len(t)} flux locaux, seuil {d['seuil']:.3f}")
    elif a.action == "detecter":
        r = predire(lire_captures(a.chemins, a.serveurs_doh), charger_detecteur(a.modele))
        if not len(r):
            print("Aucun flux classable.")
            return
        print(r.groupby(["SourceIP", "DestinationIP"]).agg(
            flux=("alerte", "size"), alertes=("alerte", "sum"), part=("alerte", "mean"),
            score_max=("score", "max")).round(3).to_string())
        if a.sortie:
            r.to_csv(a.sortie, index=False)
            print("Détail par flux :", a.sortie)
    else:
        d, lignes = charger_detecteur(a.modele), []
        for dossier in sorted(x for x in a.chemins[0].iterdir() if x.is_dir()):
            caps = sorted([*dossier.glob("*.pcap"), *dossier.glob("*.pcapng")])
            if not caps:
                continue
            r = predire(lire_captures(caps, a.serveurs_doh), d)
            n, k = len(r), int(r["alerte"].sum()) if len(r) else 0
            part = k / n if n else np.nan
            # intervalle de Wilson à 95 %
            if n:
                c, e = (part + 1.92 / n) / (1 + 3.84 / n), 1.96 * np.sqrt(part * (1 - part) / n + 0.96 / n**2) / (1 + 3.84 / n)
            else:
                c = e = np.nan
            lignes.append({"Source": dossier.name, "Mesure": "fausses alertes" if dossier.name == "benin" else "détection",
                           "Flux": n, "Alertes": k, "Taux": part, "IC bas": c - e, "IC haut": c + e})
        res = pd.DataFrame(lignes)
        print(res.round(3).to_string(index=False))
        if a.sortie:
            res.to_csv(a.sortie, index=False)


if __name__ == "__main__":
    main()
