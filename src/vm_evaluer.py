"""Évalue le détecteur (entraîné sur CIRA) sur les captures réelles des VM.

    python src/vm_evaluer.py <dossier_pcap>

Attend c_benin.pcap, c_iodine.pcap, c_dns2tcp.pcap, c_dnstt.pcap, c_dnscat2.pcap.
Produit : détection par outil et fausses alertes sur le bénin, avec intervalles de
confiance (bootstrap), avant et après recalibration du seuil sur le bénin local.
Écrit data/processed/resultats_vm.csv.
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

import canonique as can
import modeles as mod

RACINE = Path(__file__).resolve().parent.parent
TRAITE = RACINE / "data" / "processed"
JEU = "canonique"
rng = np.random.default_rng(42)
OUTILS = ["iodine", "dns2tcp", "dnstt", "dnscat2"]


def ic(bools, n=2000):
    """Moyenne et IC 95 % d'un taux (bootstrap)."""
    b = np.asarray(bools, float)
    if len(b) == 0:
        return (float("nan"),) * 3
    m = [rng.choice(b, len(b), replace=True).mean() for _ in range(n)]
    return float(b.mean()), float(np.quantile(m, 0.025)), float(np.quantile(m, 0.975))


def main(dossier):
    dossier = Path(dossier)
    # Modèle figé, entraîné sur CIRA ; seuil (1 % de fausses alertes) fixé sur la validation CIRA
    l2 = pd.read_parquet(TRAITE / "l2_v2.parquet")
    tr, va = l2[l2["split"] == "train"], l2[l2["split"] == "val"]
    m = mod.entrainer(tr, "Gradient boosting", JEU)
    seuil_cira = mod.seuil_fausses_alertes(mod.proba(m, va[va["label"] == 0], JEU), 0.01)

    caps = {n: can.preparer_pcap(dossier / f"c_{n}.pcap") for n in ["benin"] + OUTILS}
    scores = {n: mod.proba(m, t, JEU) if len(t) else np.array([]) for n, t in caps.items()}

    # Recalibration du seuil sur la 1re moitié du bénin local ; évaluation sur la 2de moitié
    b = scores["benin"]
    n2 = len(b) // 2
    calib, benin_test = b[:n2], b[n2:]
    seuil_local = mod.seuil_fausses_alertes(calib, 0.05) if n2 >= 5 else seuil_cira

    lignes = []
    for nom, seuil in [("CIRA (brut)", seuil_cira), ("recalibré local", seuil_local)]:
        fa_scores = benin_test if nom == "recalibré local" else scores["benin"]
        moy, lo, hi = ic(fa_scores >= seuil)
        ligne = {"Réglage": nom, "Seuil": round(seuil, 3),
                 "Fausses alertes (bénin)": moy, "FA IC bas": lo, "FA IC haut": hi, "n bénin": len(fa_scores)}
        for o in OUTILS:
            moy, lo, hi = ic(scores[o] >= seuil)
            ligne[f"{o}"] = moy
            ligne[f"{o} IC"] = f"[{lo:.2f};{hi:.2f}]"
        lignes.append(ligne)

    res = pd.DataFrame(lignes)
    res.to_csv(TRAITE / "resultats_vm.csv", index=False)
    pd.set_option("display.width", 240)
    print("Flux par capture :", {n: len(t) for n, t in caps.items()})
    print("\nDétection (taux de flux signalés) et fausses alertes, IC 95 % :\n")
    print(res.to_string(index=False))
    return res


if __name__ == "__main__":
    main(sys.argv[1])
