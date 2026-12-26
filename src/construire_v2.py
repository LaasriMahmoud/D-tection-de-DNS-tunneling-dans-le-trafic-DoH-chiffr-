"""Reconstruit les données corrigées (v2) et les résultats des modèles.

    python src/construire_v2.py donnees      # l2_v2, l1_v2, hkd_v2 (~1 min)
    python src/construire_v2.py resultats    # modèles, calibration, stabilité (~6 min)
"""
import sys
import tempfile
import zipfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import matthews_corrcoef, roc_auc_score

import canonique as can
import modeles as mod

RACINE = Path(__file__).resolve().parent.parent
CSV, TRAITE = RACINE / "data" / "raw" / "CSVs", RACINE / "data" / "processed"
ARCHIVE_HKD = RACINE / "data" / "raw" / "hkd" / "DoH-Tunnel-Traffic-HKD.zip"
GB = "Gradient boosting"


def _niveau(n):
    t, journal = (can.preparer_niveau2 if n == 2 else can.preparer_niveau1)(CSV)
    t.to_parquet(TRAITE / f"l{n}_v2.parquet", index=False)
    journal.to_csv(TRAITE / f"journal_l{n}_v2.csv", index=False)
    return f"l{n}_v2 : {len(t)} flux"


def _hkd():
    with tempfile.TemporaryDirectory() as d, zipfile.ZipFile(ARCHIVE_HKD) as z:
        t = pd.concat([can.preparer_pcap(z.extract(f"DoH-Pcaps/DoH-Pcaps-48h/{o}-48h.pcap", d), 1, o)
                       for o in ("dnstt", "tcp-over-dns", "tuns")], ignore_index=True)
    t.to_parquet(TRAITE / "hkd_v2.parquet", index=False)
    return f"hkd_v2 : {len(t)} flux"


def _charger():
    return pd.read_parquet(TRAITE / "l2_v2.parquet"), pd.read_parquet(TRAITE / "hkd_v2.parquet")


def _modele(args):
    return pd.DataFrame([mod.evaluer(*_charger(), *args)])


def _calibration(args):
    return mod.simuler_calibration(_charger()[0], *args, tailles=(0, 50, 200, 1000))


def _stabilite(jeu):
    l2, hkd = _charger()
    tr, va, te = [l2[l2["split"] == s] for s in ("train", "val", "test")]
    lignes = []
    for g in range(5):
        m = mod.entrainer(tr, GB, jeu, g)
        s = mod.seuil_fausses_alertes(mod.proba(m, va[va["label"] == 0], jeu))
        p, h = mod.proba(m, te, jeu) >= s, mod.proba(m, hkd, jeu) >= s
        lignes.append({"Variables": jeu, "Graine": g, "MCC test": matthews_corrcoef(te["label"], p),
                       "Fausses alertes": p[te["label"] == 0].mean(), "Rappel": p[te["label"] == 1].mean(),
                       **{f"HKD {o}": h[hkd["outil"] == o].mean() for o in hkd["outil"].unique()}})
    return pd.DataFrame(lignes)


def _niveau1(jeu):
    t = pd.read_parquet(TRAITE / "l1_v2.parquet")
    tr, te, v = t[t["split"] == "train"], t[t["split"] == "test"], can.JEUX[jeu]
    e = pd.concat([g.sample(min(len(g), 40_000), random_state=mod.GRAINE) for _, g in tr.groupby("origine")])
    m = HistGradientBoostingClassifier(max_iter=200, random_state=mod.GRAINE, class_weight="balanced")
    p = m.fit(can.transformer(e[v]), e["label"]).predict_proba(can.transformer(te[v]))[:, 1]
    part = pd.Series(p >= 0.5, index=te["origine"]).groupby(level=0).mean()
    return pd.DataFrame([{"Variables": jeu, "MCC test": matthews_corrcoef(te["label"], p >= 0.5),
                          "AUC test": roc_auc_score(te["label"], p), **part.add_prefix("Classé DoH : ").to_dict()}])


def donnees():
    with ProcessPoolExecutor(3) as ex:
        for f in [ex.submit(_niveau, 1), ex.submit(_niveau, 2), ex.submit(_hkd)]:
            print(f.result())


def resultats():
    with ProcessPoolExecutor(4) as ex:
        taches = {
            "resultats_calibration": ex.map(_calibration, [(j, b) for j in ("canonique", "sans_os") for b in mod.BENIN]),
            "resultats_modeles": ex.map(_modele, [(n, j) for j in can.JEUX for n in mod.NOMS]),
            "resultats_stabilite": ex.map(_stabilite, ["canonique", "sans_os"]),
            "resultats_niveau1": ex.map(_niveau1, ["canonique", "sans_os"]),
        }
        for nom, r in taches.items():
            pd.concat(r, ignore_index=True).to_csv(TRAITE / f"{nom}.csv", index=False)
            print(nom, "écrit")


if __name__ == "__main__":
    {"donnees": donnees, "resultats": resultats}[sys.argv[1]]()
