"""Comparaison détaillée de tous les modèles (ML classiques, boosting, deep learning).

Même protocole que `modeles.evaluer` : entraînement sur le train rééquilibré, seuil réglé
sur le bénin de validation (1 % de fausses alertes visées), mesure finale sur le test jamais
touché, puis généralisation aux trois outils externes HKD (dnstt, tcp-over-dns, tuns).

    python src/comparaison_modeles.py            # jeu « canonique » (défaut)
    python src/comparaison_modeles.py sans_os    # autre jeu de variables

Sortie : data/processed/resultats_comparaison.csv (une ligne par modèle).
"""
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (average_precision_score, f1_score, matthews_corrcoef,
                             precision_score, roc_auc_score)

import canonique as can
import modeles as mod

RACINE = Path(__file__).resolve().parent.parent
TRAITE = RACINE / "data" / "processed"
GRAINE = 42

FAMILLE = ({n: "ML classique" for n in mod.ML_CLASSIQUES}
           | {n: "Ensemble / boosting" for n in mod.ML_ENSEMBLES}
           | {n: "Deep learning" for n in mod.DL})


def _ic_mcc(y, pred, b=500, graine=GRAINE):
    """Intervalle de confiance à 95 % du MCC par bootstrap (ré-échantillonnage du test)."""
    y, pred = np.asarray(y), np.asarray(pred)
    rng = np.random.default_rng(graine)
    n = len(y)
    vals = []
    for _ in range(b):
        i = rng.integers(0, n, n)
        vals.append(matthews_corrcoef(y[i], pred[i]))
    return float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))


def evaluer_un(l2, hkd, nom, jeu):
    tr, va, te = [l2[l2["split"] == s] for s in ("train", "val", "test")]
    t0 = time.perf_counter()
    m = mod.entrainer(tr, nom, jeu)
    duree = time.perf_counter() - t0

    pv, pt, ph = mod.proba(m, va, jeu), mod.proba(m, te, jeu), mod.proba(m, hkd, jeu)
    s = mod.seuil_fausses_alertes(pv[va["label"] == 0])
    pred = (pt >= s).astype(int)
    bas, haut = _ic_mcc(te["label"].values, pred)

    ligne = {
        "Modèle": nom, "Famille": FAMILLE.get(nom, "?"), "Variables": jeu,
        "MCC test": matthews_corrcoef(te["label"], pred),
        "MCC bas": bas, "MCC haut": haut,
        "AUC test": roc_auc_score(te["label"], pt),
        "PR-AUC": average_precision_score(te["label"], pt),
        "Rappel test": (pt[te["label"] == 1] >= s).mean(),
        "Précision test": precision_score(te["label"], pred, zero_division=0),
        "F1 test": f1_score(te["label"], pred, zero_division=0),
        "Fausses alertes test": (pt[te["label"] == 0] >= s).mean(),
        "Seuil": s, "Temps (s)": round(duree, 2),
        "HKD global": (ph >= s).mean(),
    }
    for o in hkd["outil"].unique():
        ligne[f"HKD {o}"] = (ph[hkd["outil"] == o] >= s).mean()
    return ligne


def main():
    jeu = sys.argv[1] if len(sys.argv) > 1 else "canonique"
    l2 = pd.read_parquet(TRAITE / "l2_v2.parquet")
    hkd = pd.read_parquet(TRAITE / "hkd_v2.parquet")

    lignes = []
    for nom in mod.TOUS:
        if not mod.disponible(nom):
            print(f"  (ignoré, librairie absente) {nom}")
            continue
        try:
            r = evaluer_un(l2, hkd, nom, jeu)
            lignes.append(r)
            print(f"  {nom:26s} MCC={r['MCC test']:.3f} AUC={r['AUC test']:.3f} "
                  f"rappel={r['Rappel test']:.3f} FA={r['Fausses alertes test']:.3f} "
                  f"HKD={r['HKD global']:.3f} ({r['Temps (s)']}s)")
        except Exception as e:  # noqa: BLE001
            print(f"  ECHEC {nom}: {e}")

    res = pd.DataFrame(lignes).sort_values("MCC test", ascending=False).reset_index(drop=True)
    sortie = TRAITE / ("resultats_comparaison.csv" if jeu == "canonique" else f"resultats_comparaison_{jeu}.csv")
    res.to_csv(sortie, index=False)
    print(f"\n{sortie} écrit ({len(res)} modèles).")
    print(res[["Modèle", "Famille", "MCC test", "AUC test", "PR-AUC", "Rappel test",
               "Fausses alertes test", "HKD global", "Temps (s)"]].round(3).to_string(index=False))


if __name__ == "__main__":
    main()
