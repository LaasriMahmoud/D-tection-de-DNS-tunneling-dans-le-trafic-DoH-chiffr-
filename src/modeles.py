"""Modèles du niveau 2 et protocole d'évaluation (variables canoniques)."""
import numpy as np
import pandas as pd
from sklearn.ensemble import (AdaBoostClassifier, ExtraTreesClassifier, HistGradientBoostingClassifier,
                              RandomForestClassifier)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import matthews_corrcoef, roc_auc_score
from sklearn.calibration import CalibratedClassifierCV
from sklearn.naive_bayes import GaussianNB
from sklearn.neighbors import KNeighborsClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier

from canonique import JEUX, transformer

GRAINE = 42
BENIN, MALVEILLANT = ["firefox", "chrome"], ["dns2tcp", "dnscat2", "iodine"]


def _xgboost():
    from xgboost import XGBClassifier
    return XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, subsample=0.9,
                         colsample_bytree=0.9, eval_metric="logloss", n_jobs=4, random_state=GRAINE)


def _lightgbm():
    from lightgbm import LGBMClassifier
    return LGBMClassifier(n_estimators=300, max_depth=-1, learning_rate=0.05, num_leaves=63,
                          subsample=0.9, colsample_bytree=0.9, n_jobs=4, random_state=GRAINE, verbose=-1)


def _catboost():
    from catboost import CatBoostClassifier
    return CatBoostClassifier(iterations=400, depth=6, learning_rate=0.05, verbose=0, random_seed=GRAINE)


# Catalogue complet. Les modèles classiques (scikit-learn) et les modèles optionnels
# (XGBoost, LightGBM, CatBoost) et profonds (PyTorch) partagent la même interface fit / predict_proba,
# donc le même protocole d'évaluation s'applique sans distinction.
_FABRIQUES = {
    "Régression logistique": lambda: make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)),
    "Naïf bayésien": lambda: make_pipeline(StandardScaler(), GaussianNB()),
    "SVM (RBF)": lambda: make_pipeline(
        StandardScaler(), CalibratedClassifierCV(SVC(cache_size=700, random_state=GRAINE), ensemble=False)),
    "k-NN": lambda: make_pipeline(StandardScaler(), KNeighborsClassifier(n_neighbors=15, n_jobs=4)),
    "Arbre de décision": lambda: DecisionTreeClassifier(min_samples_leaf=5, random_state=GRAINE),
    "Random Forest": lambda: RandomForestClassifier(200, min_samples_leaf=3, n_jobs=4, random_state=GRAINE),
    "Extra Trees": lambda: ExtraTreesClassifier(300, min_samples_leaf=3, n_jobs=4, random_state=GRAINE),
    "AdaBoost": lambda: AdaBoostClassifier(n_estimators=300, random_state=GRAINE),
    "Gradient boosting": lambda: HistGradientBoostingClassifier(max_iter=200, random_state=GRAINE),
    "XGBoost": _xgboost,
    "LightGBM": _lightgbm,
    "CatBoost": _catboost,
    "MLP": lambda: make_pipeline(StandardScaler(), MLPClassifier((64, 32), early_stopping=True, random_state=GRAINE)),
}


def creer(nom):
    if nom in _FABRIQUES:
        return _FABRIQUES[nom]()
    import modeles_dl
    return modeles_dl.creer_dl(nom)   # modèles profonds (PyTorch)


# Les 4 modèles historiques (pipeline de production inchangé).
NOMS = ["Régression logistique", "Random Forest", "Gradient boosting", "MLP"]

# Catalogue étendu pour la comparaison détaillée (chapitre Modélisation).
import modeles_dl as _dl  # noqa: E402

ML_CLASSIQUES = ["Régression logistique", "Naïf bayésien", "SVM (RBF)", "k-NN", "Arbre de décision"]
ML_ENSEMBLES = ["Random Forest", "Extra Trees", "AdaBoost", "Gradient boosting", "XGBoost", "LightGBM", "CatBoost"]
DL = _dl.NOMS_DL
TOUS = ML_CLASSIQUES + ML_ENSEMBLES + DL


def disponible(nom) -> bool:
    """Le modèle peut-il être construit (librairie optionnelle présente) ?"""
    try:
        creer(nom)
        return True
    except Exception:  # noqa: BLE001
        return False


def equilibrer(t, graine=GRAINE):
    """Autant de malveillant que de bénin, réparti également entre les outils. Train uniquement."""
    benin, mal = t[t["label"] == 0], t[t["label"] == 1]
    quota = len(benin) // mal["outil"].nunique()
    return pd.concat([benin] + [g.sample(min(len(g), quota), random_state=graine) for _, g in mal.groupby("outil")])


def entrainer(t, nom, jeu, graine=GRAINE):
    e = equilibrer(t, graine)
    return creer(nom).fit(transformer(e[JEUX[jeu]]), e["label"])


def proba(modele, t, jeu):
    return modele.predict_proba(transformer(t[JEUX[jeu]]))[:, 1]


def seuil_fausses_alertes(p_benin, taux=0.01):
    """Seuil qui laisse passer au plus `taux` de fausses alertes sur le bénin de validation.

    Plancher à 0,5 : si le modèle est très sûr de lui sur le bénin de calibration, le quantile
    tombe près de 0 et le moindre écart du trafic réel déclencherait une alerte.
    """
    return float(np.clip(np.quantile(p_benin, 1 - taux, method="higher") + 1e-9, 0.5, 1.0))


def evaluer(l2, hkd, nom, jeu) -> dict:
    tr, va, te = [l2[l2["split"] == s] for s in ("train", "val", "test")]
    m = entrainer(tr, nom, jeu)
    pv, pt, ph = proba(m, va, jeu), proba(m, te, jeu), proba(m, hkd, jeu)
    s = seuil_fausses_alertes(pv[va["label"] == 0])
    ligne = {"Modèle": nom, "Variables": jeu, "Seuil": s,
             "MCC val": matthews_corrcoef(va["label"], pv >= s), "MCC test": matthews_corrcoef(te["label"], pt >= s),
             "AUC test": roc_auc_score(te["label"], pt),
             "Fausses alertes test": (pt[te["label"] == 0] >= s).mean(), "Rappel test": (pt[te["label"] == 1] >= s).mean()}
    for o in hkd["outil"].unique():
        ligne[f"HKD {o}"] = (ph[hkd["outil"] == o] >= s).mean()
    # Source exclue de l'entraînement et de la validation, puis testée
    for src in MALVEILLANT + BENIN:
        a, v = tr[tr["source"] != src], va[va["source"] != src]
        mo = entrainer(a, nom, jeu)
        so = seuil_fausses_alertes(proba(mo, v[v["label"] == 0], jeu))
        ligne[f"Jamais vu : {src}"] = (proba(mo, te[te["source"] == src], jeu) >= so).mean()
    return ligne


def entrainer_avec_local(tr, local, nom, jeu, poids_local=0.5, graine=GRAINE):
    """Entraînement CIRA + flux bénins du nouvel environnement.

    Les flux locaux reçoivent ensemble `poids_local` du poids total de la classe bénigne.
    """
    e = equilibrer(tr, graine)
    tout = pd.concat([e, local])
    w = np.ones(len(tout))
    n_benin = int((e["label"] == 0).sum())
    w[len(e):] = n_benin * poids_local / (1 - poids_local) / len(local)
    m = creer(nom)
    return m.fit(transformer(tout[JEUX[jeu]]), tout["label"], sample_weight=w)


def simuler_calibration(l2, jeu, nouveau, tailles=(0, 50, 100, 200, 500, 1000), nom="Gradient boosting", graines=(0, 1, 2)):
    """`nouveau` (un navigateur) joue le rôle d'un environnement inconnu, comme une VM.

    On donne au modèle N flux bénins de cet environnement : la moitié pour l'entraînement,
    l'autre moitié pour fixer le seuil. Mesure sur le test, jamais utilisé.
    """
    tr, va, te = [l2[l2["split"] == s] for s in ("train", "val", "test")]
    a, v = tr[tr["source"] != nouveau], va[va["source"] != nouveau]
    reserve = tr[tr["source"] == nouveau]
    b_te, m_te = te[te["source"] == nouveau], te[te["label"] == 1]
    lignes = []
    for n in tailles:
        for g in (graines if n else graines[:1]):
            if n == 0:
                variantes = {"aucun flux local": (entrainer(a, nom, jeu), v[v["label"] == 0])}
            else:
                loc = reserve.sample(n, random_state=g)
                variantes = {"seuil seul": (entrainer(a, nom, jeu), loc),
                             "réentraînement + seuil": (entrainer_avec_local(a, loc[: n // 2], nom, jeu), loc[n // 2:])}
            for methode, (m, calib) in variantes.items():
                s = seuil_fausses_alertes(proba(m, calib, jeu), 0.05 if n else 0.01)
                lignes.append({"Environnement": nouveau, "Variables": jeu, "Flux locaux": n, "Méthode": methode,
                               "Fausses alertes": (proba(m, b_te, jeu) >= s).mean(),
                               "Rappel": (proba(m, m_te, jeu) >= s).mean()})
    return pd.DataFrame(lignes)
