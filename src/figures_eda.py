"""Figures d'analyse exploratoire (EDA) du niveau 2 corrigé, pour le rapport.

    python src/figures_eda.py

Écrit dans rapport_latex/figures/ : eda_correlation, eda_pca, eda_boxplots, eda_importances.
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from sklearn.preprocessing import StandardScaler

import canonique as can
import modeles as mod

RACINE = Path(__file__).resolve().parent.parent
FIG = RACINE / "rapport_latex" / "figures"
BLEU, ORANGE, VERT, ROUGE = "#257de0", "#f47230", "#00b894", "#ec4647"
plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False,
                     "axes.edgecolor": "#cccccc", "font.size": 10, "figure.dpi": 130})

l2 = pd.read_parquet(RACINE / "data" / "processed" / "l2_v2.parquet")
V = can.JEUX["canonique"]
X = can.transformer(l2[V])

# ---- 1. Matrice de corrélation (Spearman) ----
corr = X.corr(method="spearman")
fig, ax = plt.subplots(figsize=(9, 7.5))
im = ax.imshow(corr, cmap="RdBu_r", vmin=-1, vmax=1)
ax.set_xticks(range(len(V))); ax.set_xticklabels(V, rotation=90, fontsize=7)
ax.set_yticks(range(len(V))); ax.set_yticklabels(V, fontsize=7)
fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04, label="Corrélation de Spearman")
ax.set_title("Matrice de corrélation des 17 variables canoniques", loc="left", fontsize=11)
plt.tight_layout(); plt.savefig(FIG / "eda_correlation.png", bbox_inches="tight"); plt.close()

# ---- 2. Projection PCA 2D colorée par classe ----
ech = l2.sample(n=min(6000, len(l2)), random_state=42)
Xe = StandardScaler().fit_transform(can.transformer(ech[V]))
pcs = PCA(n_components=2, random_state=42).fit(Xe)
proj = pcs.transform(Xe)
fig, ax = plt.subplots(figsize=(8, 5.5))
for lab, nom, coul in [(0, "DoH bénin", BLEU), (1, "DoH malveillant", ROUGE)]:
    m = ech["label"].values == lab
    ax.scatter(proj[m, 0], proj[m, 1], s=8, alpha=0.4, color=coul, label=nom, edgecolors="none")
ax.set_xlabel(f"CP1 ({pcs.explained_variance_ratio_[0]*100:.0f} % de variance)")
ax.set_ylabel(f"CP2 ({pcs.explained_variance_ratio_[1]*100:.0f} %)")
ax.set_title("Projection PCA du niveau 2 (échantillon de 6000 flux)", loc="left", fontsize=11)
ax.legend(frameon=False, markerscale=2)
plt.tight_layout(); plt.savefig(FIG / "eda_pca.png", bbox_inches="tight"); plt.close()

# ---- 3. Boîtes à moustaches par outil (variables clés) ----
cles = ["Duration", "OctetsTotal", "DebitOctets", "PacketTimeMedianRelative"]
titres = {"Duration": "Durée (s)", "OctetsTotal": "log1p(octets totaux)",
          "DebitOctets": "log1p(débit octets/s)", "PacketTimeMedianRelative": "Position médiane des paquets"}
sources = ["aucun", "dns2tcp", "dnscat2", "iodine"]
noms = ["bénin", "dns2tcp", "dnscat2", "iodine"]
fig, axes = plt.subplots(2, 2, figsize=(11, 7))
for ax, c in zip(axes.ravel(), cles):
    donnees = [X.loc[l2["outil"] == o, c].values for o in sources]
    bp = ax.boxplot(donnees, showfliers=False, patch_artist=True, tick_labels=noms)
    for patch, coul in zip(bp["boxes"], [BLEU, ORANGE, VERT, ROUGE]):
        patch.set_facecolor(coul); patch.set_alpha(0.6)
    ax.set_title(titres[c], loc="left", fontsize=10.5); ax.tick_params(labelsize=9)
plt.suptitle("Distribution de variables clés par outil (niveau 2)", x=0.12, ha="left", fontsize=12)
plt.tight_layout(); plt.savefig(FIG / "eda_boxplots.png", bbox_inches="tight"); plt.close()

# ---- 4. Importance des variables (gradient boosting par permutation rapide via impuretés RF) ----
from sklearn.ensemble import RandomForestClassifier
tr = l2[l2["split"] == "train"]
e = mod.equilibrer(tr)
rf = RandomForestClassifier(200, min_samples_leaf=3, n_jobs=4, random_state=42).fit(can.transformer(e[V]), e["label"])
imp = pd.Series(rf.feature_importances_, index=V).sort_values()
fig, ax = plt.subplots(figsize=(8, 6))
ax.barh(imp.index, imp.values, color=BLEU)
ax.set_title("Importance des variables (Random Forest)", loc="left", fontsize=11)
ax.set_xlabel("Importance (réduction d'impureté)")
plt.tight_layout(); plt.savefig(FIG / "eda_importances.png", bbox_inches="tight"); plt.close()

print("Figures EDA écrites :", sorted(p.name for p in FIG.glob("eda_*.png")))
