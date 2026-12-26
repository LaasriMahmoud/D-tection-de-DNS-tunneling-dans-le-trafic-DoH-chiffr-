"""Analyses demandées par la critique « jury » (niveau 1 de la feuille de route) :

1. Référence DÉTECTION D'ANOMALIE (entraînée sur le bénin seul) comparée au supervisé.
2. Protocole PROPRE : seuil et modèle fixés sur la validation uniquement, puis
   intervalles de confiance bootstrap sur le test (aucun réglage vu sur le test).
3. Taux de base : PR-AUC, rappel à très faible taux de fausses alertes, et
   estimation du nombre d'alertes par jour à une prévalence réaliste.

    python src/analyse_avancee.py        # écrit data/processed/resultats_avances_*.csv et figures/

Tout est calculé sur les données corrigées (l2_v2, hkd_v2).
"""
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.decomposition import PCA
from sklearn.metrics import average_precision_score, matthews_corrcoef, roc_auc_score
from sklearn.preprocessing import StandardScaler

import canonique as can
import modeles as mod

RACINE = Path(__file__).resolve().parent.parent
TRAITE = RACINE / "data" / "processed"
JEU = "canonique"
GRAINE = 42
rng = np.random.default_rng(GRAINE)


def charger():
    l2 = pd.read_parquet(TRAITE / "l2_v2.parquet")
    hkd = pd.read_parquet(TRAITE / "hkd_v2.parquet")
    return l2, hkd


def seuil_sur_validation(scores_val_benin, taux=0.01):
    """Seuil = quantile (1 - taux) du score sur le BÉNIN de validation. Aucun plancher, aucun
    réglage vu sur le test : c'est le protocole propre."""
    return float(np.quantile(scores_val_benin, 1 - taux, method="higher"))


# ───────────────────────── 1. Modèles ─────────────────────────
def scores_supervise(tr, va, te, hkd):
    """Probabilité d'être malveillant (gradient boosting, train équilibré)."""
    m = mod.entrainer(tr, "Gradient boosting", JEU)
    f = lambda d: mod.proba(m, d, JEU)
    return f(va), f(te), f(hkd)


def scores_anomalie(tr, va, te, hkd, methode):
    """Score d'anomalie (haut = suspect), modèle appris sur le BÉNIN du train SEULEMENT.

    C'est le cadre adapté à la détection d'outils inconnus : on ne modélise que le normal.
    """
    cols = can.JEUX[JEU]
    benin = can.transformer(tr[tr["label"] == 0][cols])
    sc = StandardScaler().fit(benin)
    Xb = sc.transform(benin)
    prep = lambda d: sc.transform(can.transformer(d[cols]))
    if methode == "IsolationForest":
        m = IsolationForest(n_estimators=300, random_state=GRAINE, n_jobs=4).fit(Xb)
        f = lambda d: -m.score_samples(prep(d))        # haut = anomalie
    else:  # autoencodeur linéaire = erreur de reconstruction PCA (appris sur le bénin)
        p = PCA(n_components=6, random_state=GRAINE).fit(Xb)
        def f(d):
            X = prep(d)
            return ((X - p.inverse_transform(p.transform(X))) ** 2).mean(axis=1)
    return f(va), f(te), f(hkd)


# ───────────────────────── 2. Intervalles de confiance ─────────────────────────
def ic_bootstrap(y, score, seuil, n=1000):
    """Bootstrap sur le test : renvoie moyenne et IC 95 % pour MCC, rappel, fausses alertes."""
    y = np.asarray(y); pred = score >= seuil
    idx = np.arange(len(y))
    mcc, rap, fa = [], [], []
    for _ in range(n):
        e = rng.choice(idx, len(idx), replace=True)
        ye, pe = y[e], pred[e]
        if ye.sum() and (ye == 0).sum():
            mcc.append(matthews_corrcoef(ye, pe))
            rap.append(pe[ye == 1].mean())
            fa.append(pe[ye == 0].mean())
    q = lambda v: (float(np.mean(v)), float(np.quantile(v, 0.025)), float(np.quantile(v, 0.975)))
    return {"MCC": q(mcc), "Rappel": q(rap), "Fausses alertes": q(fa)}


# ───────────────────────── 3. Taux de base ─────────────────────────
def analyse_taux_base(y_te, sc_te, seuil, prevalences=(1e-2, 1e-3, 1e-4), flux_par_jour=1_000_000):
    """À un taux de fausses alertes fixé, combien d'alertes/jour et quelle précision selon la rareté réelle ?"""
    fa = float((sc_te[y_te == 0] >= seuil).mean())
    rappel = float((sc_te[y_te == 1] >= seuil).mean())
    lignes = []
    for p in prevalences:
        vrais = rappel * p
        faux = fa * (1 - p)
        precision = vrais / (vrais + faux) if (vrais + faux) else 0.0
        lignes.append({"Prévalence (tunnels/flux)": p, "Précision": precision,
                       "Alertes/jour": (vrais + faux) * flux_par_jour,
                       "dont fausses/jour": faux * flux_par_jour})
    return pd.DataFrame(lignes), fa, rappel


def main():
    l2, hkd = charger()
    tr, va, te = [l2[l2["split"] == s] for s in ("train", "val", "test")]
    outils_hkd = list(hkd["outil"].unique())

    modeles = {
        "Supervisé (gradient boosting)": scores_supervise,
        "Anomalie — IsolationForest": lambda *a: scores_anomalie(*a, "IsolationForest"),
        "Anomalie — autoencodeur (PCA)": lambda *a: scores_anomalie(*a, "PCA"),
    }

    comparaison, base_rate = [], []
    for nom, fn in modeles.items():
        sv, st, sh = fn(tr, va, te, hkd)
        seuil = seuil_sur_validation(sv[va["label"] == 0])
        ic = ic_bootstrap(te["label"], st, seuil)
        ligne = {"Modèle": nom, "AUC test": roc_auc_score(te["label"], st),
                 "PR-AUC (malveillant)": average_precision_score(te["label"], st),
                 "MCC test": ic["MCC"][0], "MCC IC bas": ic["MCC"][1], "MCC IC haut": ic["MCC"][2],
                 "Rappel test": ic["Rappel"][0], "Fausses alertes test": ic["Fausses alertes"][0]}
        # rappel à 0,1 % de fausses alertes (point de fonctionnement sévère, pensé « production »)
        s01 = np.quantile(sv[va["label"] == 0], 0.999, method="higher")
        ligne["Rappel @0,1%FA"] = float((st[te["label"] == 1] >= s01).mean())
        # généralisation : détection des outils HKD jamais vus
        for o in outils_hkd:
            ligne[f"HKD {o}"] = float((sh[hkd["outil"] == o] >= seuil).mean())
        comparaison.append(ligne)

        tb, _, _ = analyse_taux_base(te["label"].values, st, seuil)
        tb.insert(0, "Modèle", nom)
        base_rate.append(tb)

    pd.DataFrame(comparaison).to_csv(TRAITE / "resultats_avances_modeles.csv", index=False)
    pd.concat(base_rate, ignore_index=True).to_csv(TRAITE / "resultats_avances_taux_base.csv", index=False)
    pd.set_option("display.width", 220)
    print(pd.DataFrame(comparaison).set_index("Modèle").T.round(4).to_string())
    print("\n--- Taux de base (seuil réglé à 1 % de fausses alertes) ---")
    print(pd.concat(base_rate, ignore_index=True).round(4).to_string(index=False))


if __name__ == "__main__":
    main()
