"""Figures de comparaison des modèles (chapitre Modélisation / Résultats).

    python src/figures_comparaison.py      # après comparaison_modeles.py

Lit data/processed/resultats_comparaison.csv et écrit dans rapport_latex/figures/ :
  comp_mcc.png        classement par MCC avec intervalle de confiance 95 %
  comp_cout.png       compromis performance (MCC) / coût (temps d'entraînement)
  comp_rappel_fa.png  point de fonctionnement : rappel vs fausses alertes
  comp_hkd.png        généralisation aux trois outils externes (HKD)
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

RACINE = Path(__file__).resolve().parent.parent
TRAITE = RACINE / "data" / "processed"
FIG = RACINE / "rapport_latex" / "figures"

# Couleurs par famille (ordre fixe, repris des figures EDA)
COUL = {"Ensemble / boosting": "#257de0", "ML classique": "#f47230", "Deep learning": "#00b894"}
plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False,
                     "axes.edgecolor": "#cccccc", "font.size": 10, "figure.dpi": 130})

res = pd.read_csv(TRAITE / "resultats_comparaison.csv")


def couleurs(df):
    return [COUL.get(f, "#888888") for f in df["Famille"]]


def legende_familles(ax):
    handles = [plt.Line2D([0], [0], marker="s", linestyle="", markersize=9, color=c, label=f)
               for f, c in COUL.items() if f in set(res["Famille"])]
    ax.legend(handles=handles, frameon=False, fontsize=9, loc="lower right")


# ---- 1. Classement par MCC avec IC 95 % ----
d = res.sort_values("MCC test")
fig, ax = plt.subplots(figsize=(9, 6.5))
err = np.vstack([d["MCC test"] - d["MCC bas"], d["MCC haut"] - d["MCC test"]])
ax.barh(d["Modèle"], d["MCC test"], color=couleurs(d), alpha=0.85,
        xerr=err, error_kw={"ecolor": "#444444", "elinewidth": 1, "capsize": 3})
for y, v in enumerate(d["MCC test"]):
    ax.text(v + 0.012, y, f"{v:.3f}", va="center", fontsize=8.5)
ax.set_xlim(0, 1.05)
ax.set_xlabel("MCC sur le test (intervalle de confiance bootstrap 95 %)")
ax.set_title("Classement des modèles par MCC (variables canoniques)", loc="left", fontsize=12)
legende_familles(ax)
plt.tight_layout(); plt.savefig(FIG / "comp_mcc.png", bbox_inches="tight"); plt.close()

# ---- 2. Compromis performance / coût ----
fig, ax = plt.subplots(figsize=(8.5, 5.8))
ax.scatter(res["Temps (s)"], res["MCC test"], s=70, color=couleurs(res), alpha=0.85, edgecolors="white")
for _, r in res.iterrows():
    ax.annotate(r["Modèle"], (r["Temps (s)"], r["MCC test"]), fontsize=7.5,
                xytext=(4, 3), textcoords="offset points")
ax.set_xscale("log")
ax.set_xlabel("Temps d'entraînement (s, échelle log)")
ax.set_ylabel("MCC sur le test")
ax.set_title("Compromis performance / coût d'entraînement", loc="left", fontsize=12)
legende_familles(ax)
plt.tight_layout(); plt.savefig(FIG / "comp_cout.png", bbox_inches="tight"); plt.close()

# ---- 3. Point de fonctionnement : rappel vs fausses alertes ----
fig, ax = plt.subplots(figsize=(8.5, 5.8))
ax.scatter(res["Fausses alertes test"] * 100, res["Rappel test"] * 100, s=70,
           color=couleurs(res), alpha=0.85, edgecolors="white")
for _, r in res.iterrows():
    ax.annotate(r["Modèle"], (r["Fausses alertes test"] * 100, r["Rappel test"] * 100), fontsize=7.5,
                xytext=(4, 3), textcoords="offset points")
ax.axvline(1.0, color="#bbbbbb", linestyle="--", linewidth=1)
ax.text(1.05, ax.get_ylim()[0] + 1, "cible 1 % FA", fontsize=8, color="#888888")
ax.set_xlabel("Fausses alertes sur le test (%)")
ax.set_ylabel("Rappel sur le test (%)")
ax.set_title("Point de fonctionnement : rappel vs fausses alertes", loc="left", fontsize=12)
legende_familles(ax)
plt.tight_layout(); plt.savefig(FIG / "comp_rappel_fa.png", bbox_inches="tight"); plt.close()

# ---- 4. Généralisation HKD (outils externes) pour les meilleurs modèles ----
cols_hkd = [c for c in res.columns if c.startswith("HKD ") and c != "HKD global"]
top = res.sort_values("MCC test", ascending=False).head(8).iloc[::-1]
fig, ax = plt.subplots(figsize=(9, 6))
y = np.arange(len(top)); h = 0.8 / max(1, len(cols_hkd))
palette = ["#257de0", "#f47230", "#00b894", "#ec4647"]
for i, c in enumerate(cols_hkd):
    ax.barh(y + i * h, top[c] * 100, height=h, label=c.replace("HKD ", ""),
            color=palette[i % len(palette)], alpha=0.85)
ax.set_yticks(y + h * (len(cols_hkd) - 1) / 2); ax.set_yticklabels(top["Modèle"])
ax.set_xlabel("Détection des outils externes HKD (%)")
ax.set_title("Généralisation aux outils jamais vus (HKD) — 8 meilleurs modèles", loc="left", fontsize=12)
ax.legend(frameon=False, fontsize=9, title="Outil externe")
plt.tight_layout(); plt.savefig(FIG / "comp_hkd.png", bbox_inches="tight"); plt.close()

print("Figures de comparaison écrites :", sorted(p.name for p in FIG.glob("comp_*.png")))
