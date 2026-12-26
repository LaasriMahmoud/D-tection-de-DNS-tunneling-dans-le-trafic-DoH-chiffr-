"""Construit et exécute les notebooks 02 (corrections) et 03 (modèles). À lancer depuis notebooks/."""
import sys
import nbformat as nbf
from nbclient import NotebookClient

INIT = r'''
import sys
from pathlib import Path
import numpy as np, pandas as pd, matplotlib.pyplot as plt
RACINE = Path("..").resolve(); sys.path.insert(0, str(RACINE / "src"))
import preparation as prep, canonique as can
CSV, TRAITE, FIGURES = RACINE / "data/raw/CSVs", RACINE / "data/processed", RACINE / "figures"
BLEU, ORANGE, VERT, ENCRE = "#257de0", "#f47230", "#00b894", "#666666"
plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False, "axes.edgecolor": "#cccccc",
                     "axes.labelcolor": ENCRE, "xtick.color": ENCRE, "ytick.color": ENCRE, "font.size": 10})
pd.set_option("display.width", 160)
'''

N2 = [("md", r'''
# Notebook 02 — Correction des artefacts de CIRA

**Équipe :** Lahrouf Hiba · Chaira Hajar · Laasri Mahmoud · Nacir Yassir

Le notebook 01 donnait des scores presque parfaits. Ce notebook montre qu'ils venaient en grande partie de **quatre défauts**, puis construit des données corrigées (`l2_v2`, `l1_v2`, `hkd_v2`). Le but est un modèle utilisable sur du trafic capturé **dans nos propres VM** : chaque variable doit pouvoir être recalculée à l'identique depuis un PCAP.

Code : `src/canonique.py`, `src/extracteur_pcap.py`. Reconstruction : `python src/construire_v2.py donnees`.
'''), ("code", INIT), ("code", r'''
brut = prep.charger_niveau2(CSV)
brut["source"] = brut["outil"].where(brut["label"] == 1, can.navigateur(brut))
'''), ("md", r'''
## 1. Deux octets de trop dans les paquets malveillants

Un accusé de réception TCP fait 40 ou 52 octets au niveau IP. Avec un en-tête Ethernet (14 octets), la capture montre **54**, **66**, ou **60** (bourrage Ethernet). Avec un en-tête « Linux cooked » (16 octets), elle montre **56**, **68** ou **62**.
'''), ("code", r'''
tailles = [54, 60, 66, 56, 62, 68]
t = pd.crosstab(brut["PacketLengthMode"], brut["outil"]).reindex(tailles, fill_value=0)
t.insert(0, "En-tête", ["Ethernet (14)"] * 3 + ["Linux cooked (16)"] * 3); t
'''), ("md", r'''
**Interprétation.** La séparation est totale : 54, 60 et 66 n'existent que dans le bénin, 56, 62 et 68 que dans le malveillant. Ce sont les mêmes paquets avec 2 octets de plus : l'interface de capture était différente. Un modèle pouvait donc reconnaître la classe sans regarder le comportement du tunnel, et il classait HKD (capturé en Ethernet) comme bénin.

**Correction.** Toutes les tailles sont ramenées au niveau IP. Le nombre de paquets, égal au total d'octets divisé par la taille moyenne, est toujours entier : la correction du volume total est donc exacte.

## 2. Client et serveur inversés

Après la coupure d'un flux vers 120 s, DoHMeter prend comme source le premier paquet qui suit, parfois celui du serveur. Octets envoyés et reçus sont alors échangés.
'''), ("code", r'''
(brut["SourcePort"] == 443).groupby(brut["source"]).mean().mul(100).round(1).rename("% de flux inversés").to_frame()
'''), ("md", r'''
**Interprétation.** L'inversion touche surtout les tunnels longs (dnscat2, iodine) : c'est une conséquence de l'extracteur, pas du réseau. **Correction :** le client est toujours le côté qui n'utilise pas le port 443. Les temps de réponse ne peuvent pas être recalculés dans ce cas, et dépendent de la distance au serveur : ils sont **retirés**.

## 3. Firefox dans le train, Chrome dans le test
'''), ("code", r'''
b = brut[brut["label"] == 0]
v1 = pd.read_parquet(TRAITE / "l2_propre.parquet", columns=["TimeStamp", "label", "split_temporel"])
v1 = v1[v1["label"] == 0]
display(b.assign(t=pd.to_datetime(b["TimeStamp"])).groupby("source")["t"].agg(["min", "max", "size"]))
pd.crosstab(can.navigateur(v1), v1["split_temporel"], rownames=["Navigateur (ancien découpage)"])
'''), ("md", r'''
**Interprétation.** Firefox a été capturé en décembre et Chrome en janvier. L'ancien découpage temporel entraînait donc sur Firefox seul et testait sur Chrome seul : ce que la gap analysis appelait « dérive dans le temps » (G3) est un **changement de navigateur**. **Correction :** le découpage temporel se fait à l'intérieur de chaque source (navigateur ou outil). Le cas « navigateur jamais vu » devient un test à part (notebook 03).

## 4. Niveau 1 : plus de DoH bénin en validation ni en test

Même cause, même correction : découpage par origine.
'''), ("code", r'''
l1 = pd.read_parquet(TRAITE / "l1_v2.parquet", columns=["origine", "split"])
l2 = pd.read_parquet(TRAITE / "l2_v2.parquet")
display(pd.crosstab(l1["origine"], l1["split"])[["train", "val", "test"]])
display(pd.crosstab(l2["source"], l2["split"])[["train", "val", "test"]])
pd.read_csv(TRAITE / "journal_l2_v2.csv")
'''), ("md", r'''
## 5. Effet de la correction

Pouvoir de séparation d'une **seule** variable (AUC sur le test, petit arbre de décision), avant et après.
'''), ("code", r'''
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import roc_auc_score
def auc_seule(t, col, split):
    tr, te = t[t[split] == "train"], t[t[split] == "test"]
    m = DecisionTreeClassifier(max_leaf_nodes=64, min_samples_leaf=100, class_weight="balanced", random_state=0)
    return roc_auc_score(te["label"], m.fit(tr[[col]], tr["label"]).predict_proba(te[[col]])[:, 1])
avant = pd.read_parquet(TRAITE / "l2_propre.parquet")
cols = ["PacketLengthMode", "PacketLengthMedian", "PacketLengthMean", "Duration"]
r = pd.DataFrame({"Avant": [auc_seule(avant, c, "split_temporel") for c in cols],
                  "Après": [auc_seule(l2, c, "split") for c in cols]}, index=cols)
fig, ax = plt.subplots(figsize=(8, 3.4))
y = np.arange(len(cols))[::-1]
ax.hlines(y, r["Après"], r["Avant"], color="#cccccc", lw=2, zorder=1)
for nom, coul in (("Avant", ORANGE), ("Après", BLEU)):
    ax.scatter(r[nom], y, s=70, color=coul, edgecolor="white", linewidth=1.5, label=f"{nom} correction", zorder=2)
ax.set_yticks(y, cols); ax.set_xlim(0.5, 1.02); ax.set_xlabel("AUC avec cette seule variable (0,5 = hasard)")
ax.set_title("Ce qu'une seule variable permet de deviner", loc="left"); ax.legend(frameon=False, loc="lower left")
plt.savefig(FIGURES / "02_auc_une_variable.png", dpi=130, bbox_inches="tight"); plt.show()
r.round(3)
'''), ("md", r'''
**Interprétation.** Le mode des tailles ne suffit plus à séparer les classes (AUC de 0,99 à 0,66). La médiane, la taille moyenne et `Duration` restent très séparatrices (0,91 à 0,93) ; la moyenne et la durée le sont même plus qu'avant, car le découpage a aussi changé et le test contient maintenant surtout du Firefox. Ce pouvoir est en partie réel (un tunnel dure plus longtemps), en partie lié au laboratoire et au système utilisé. D'autres artefacts peuvent donc subsister, et seul un test sur un autre environnement peut le dire.

## 6. Validation de notre extracteur

Pour les VM, les variables seront calculées par `src/extracteur_pcap.py`. On vérifie sur tuns (PCAP fournis avec HKD) qu'il reproduit les CSV publiés.
'''), ("code", r'''
import tempfile, zipfile
from extracteur_pcap import extraire
hkd = RACINE / "data/raw/hkd"
with tempfile.TemporaryDirectory() as d, zipfile.ZipFile(hkd / "DoH-Tunnel-Traffic-HKD.zip") as z:
    moi = extraire(z.extract("DoH-Pcaps/DoH-Pcaps-48h/tuns-48h.pcap", d), mode="dohlyzer")
ref = pd.read_csv(hkd / "DoH-CSVs/DoH-CSVs-48h/tuns-48h.csv")
var = prep.colonnes_variables(ref)
for x in (moi, ref):
    x["k"] = x["SourcePort"].astype(str) + "_" + x["FlowBytesSent"].astype(int).astype(str) + "_" + x["FlowBytesReceived"].astype(int).astype(str) + "_" + x["Duration"].round(3).astype(str)
    x["r"] = x.groupby("k").cumcount()
j = ref.merge(moi, on=["k", "r"])
ecarts = sum((~np.isclose(j[v + "_x"], j[v + "_y"], rtol=1e-3, atol=1e-5)).sum() for v in var)
print(f"Flux : {len(moi)} extraits, {len(ref)} publiés, {len(j)} appariés | valeurs différentes sur {len(var)} variables : {ecarts}")
'''), ("md", r'''
**Interprétation.** Même nombre de flux, et aucune différence sur les flux appariés (les rares flux non appariés viennent de l'arrondi de la durée utilisé pour les associer). Le même contrôle sur dnstt et tcp-over-dns donne aussi zéro écart.

**Limites.** Le nombre de paquets par sens n'est pas publié par CIRA : `PartEnvoyee` est approchée (erreur médiane de 0,011 mesurée sur HKD). Le bourrage Ethernet (6 octets sur certains ACK) reste dans la moyenne et la variance de CIRA.
''')]

N3 = [("md", r'''
# Notebook 03 — Modèles, généralisation et préparation du test en VM

**Équipe :** Lahrouf Hiba · Chaira Hajar · Laasri Mahmoud · Nacir Yassir

**Protocole.** Train équilibré par sous-échantillonnage, avec autant de flux pour chaque outil. Seuil fixé sur la **validation** pour au plus 1 % de fausses alertes, jamais sous 0,5. Le test garde ses proportions réelles.

Les résultats sont produits par `python src/construire_v2.py resultats` (code dans `src/modeles.py`).
'''), ("code", INIT + r'''
res = pd.read_csv(TRAITE / "resultats_modeles.csv")
'''), ("md", "## 1. Test CIRA : sources connues\n\nTrois jeux de variables : **canonique** (17), **sans_os** (sans les variables liées aux options TCP du système), **sans_os_ni_coupure** (sans durée ni volume non plus)."),
("code", r'''
res[["Variables", "Modèle", "MCC val", "MCC test", "AUC test", "Fausses alertes test", "Rappel test"]].round(3)
'''), ("md", r'''
**Interprétation.** Le **gradient boosting** avec les variables **canoniques** a le meilleur MCC de validation : c'est le modèle retenu. La régression logistique échoue à ce niveau d'exigence : la frontière n'est pas linéaire. Les scores sont plus bas que dans le notebook 01, mais ils ne reposent plus sur l'artefact.

## 2. Ce que le modèle n'a jamais vu
'''), ("code", r'''
gb = res[res["Modèle"] == "Gradient boosting"].set_index("Variables")
detect = [c for c in gb if c.startswith("HKD")] + [f"Jamais vu : {o}" for o in prep.OUTILS]
fausses = ["Jamais vu : firefox", "Jamais vu : chrome"]
display(gb[detect].T.round(3).rename_axis("Taux de détection (à maximiser)"))
display(gb[fausses].T.round(3).rename_axis("Fausses alertes (à minimiser)"))
fig, axes = plt.subplots(1, 2, figsize=(11, 3.6), width_ratios=[3, 1.3])
for ax, cols, titre, coul in ((axes[0], detect, "Tunnels jamais vus : détection", BLEU), (axes[1], fausses, "Navigateur jamais vu : fausses alertes", ORANGE)):
    v = gb.loc["canonique", cols] * 100
    barres = ax.bar([c.replace("Jamais vu : ", "").replace("HKD ", "HKD\n") for c in cols], v, color=coul, width=0.55)
    ax.bar_label(barres, fmt="%.0f %%", color="#191919", padding=2); ax.set_ylim(0, 110); ax.set_yticks([0, 50, 100])
    ax.set_title(titre, loc="left", fontsize=10.5)
axes[0].set_ylabel("% des flux"); plt.tight_layout()
plt.savefig(FIGURES / "03_jamais_vu.png", dpi=130, bbox_inches="tight"); plt.show()
'''), ("md", r'''
**Interprétation.**

- **HKD.** Avant correction, le modèle de la gap analysis détectait 0 à 0,3 % des flux HKD. Maintenant tcp-over-dns est presque toujours détecté, mais dnstt et tuns ne le sont qu'en partie.
- **Outils CIRA exclus.** iodine et dnscat2 restent détectés sans avoir été appris ; **dns2tcp** ne l'est qu'à moitié. Un tunnel d'un type nouveau peut donc passer.
- **Navigateur jamais vu.** C'est le point faible principal : 30 à 60 % de fausses alertes. Le modèle apprend le bénin qu'on lui montre, et **une VM sera pour lui un client inconnu**.

## 3. Stabilité (5 tirages du train)
'''), ("code", r'''
pd.read_csv(TRAITE / "resultats_stabilite.csv").drop(columns="Graine").groupby("Variables").agg(["mean", "std"]).T.unstack().round(3)
'''), ("md", r'''
**Interprétation.** Les résultats sur CIRA sont stables. En revanche, la détection de **tuns** avec les variables canoniques varie énormément d'un tirage à l'autre : ce chiffre ne doit pas être cité seul. Sans les variables liées au système, tuns est toujours détecté mais dnstt ne l'est presque plus : aucun jeu de variables n'est meilleur partout.

## 4. Combien de trafic bénin local faut-il dans les VM ?

On simule l'arrivée dans un nouvel environnement : un navigateur est totalement retiré de l'entraînement, puis on fournit N de ses flux bénins. Moitié pour réentraîner, moitié pour régler le seuil ; mesure sur le test, jamais utilisé.
'''), ("code", r'''
cal = pd.read_csv(TRAITE / "resultats_calibration.csv")
c = cal[cal["Variables"] == "canonique"].groupby(["Environnement", "Méthode", "Flux locaux"])[["Fausses alertes", "Rappel"]].mean()
display(c.round(3))
fig, axes = plt.subplots(1, 2, figsize=(10, 3.5))
xs = [0, 50, 200, 1000]
for ax, mesure in zip(axes, ["Fausses alertes", "Rappel"]):
    for nav, coul in (("firefox", BLEU), ("chrome", ORANGE)):
        s = c.loc[nav][mesure]
        v = [s[("aucun flux local", 0)]] + [s[("réentraînement + seuil", n)] for n in xs[1:]]
        ax.plot(range(4), np.array(v) * 100, color=coul, lw=2, marker="o", ms=8, mec="white", label=f"{nav.capitalize()} inconnu")
    ax.set_xticks(range(4), xs); ax.set_xlabel("Flux bénins locaux fournis"); ax.set_ylim(0, 105)
    ax.set_title(f"{mesure} (%)", loc="left"); ax.grid(axis="y", color="#eeeeee")
axes[0].legend(frameon=False); plt.tight_layout()
plt.savefig(FIGURES / "03_calibration.png", dpi=130, bbox_inches="tight"); plt.show()
'''), ("md", r'''
**Interprétation.** Avec **200 flux** bénins locaux et un réentraînement, les fausses alertes tombent à 3-6 % pour un rappel d'environ 93 %. Régler seulement le seuil ne suffit pas : le rappel chute vers 73-79 %. Le protocole VM prévoit donc une phase de calibration.

## 5. Niveau 1 : DoH contre HTTPS
'''), ("code", r'''
pd.read_csv(TRAITE / "resultats_niveau1.csv").set_index("Variables").T.round(3)
'''), ("md", r'''
**Interprétation.** Le HTTPS ordinaire est très rarement pris pour du DoH, et les tunnels sont bien reconnus comme DoH. Le DoH bénin, surtout de Chrome, est plus souvent manqué : l'ancien découpage ne pouvait pas le montrer. Dans les VM, l'adresse du résolveur est connue : on filtre dessus plutôt que d'utiliser le niveau 1.

## 6. Conclusion

| Question | Réponse |
|---|---|
| Le modèle reconnaît-il les tunnels CIRA sans l'artefact ? | Oui, rappel d'environ 97-98 % pour environ 1 % de fausses alertes |
| Détecte-t-il des outils inconnus ? | Certains seulement : très variable selon l'outil |
| Peut-on le poser tel quel dans une VM ? | **Non** : il faut d'abord le calibrer avec du trafic bénin local |

**Réserves.** Le plancher de 0,5 sur le seuil a été ajouté après avoir observé un seuil presque nul dans la simulation de calibration, sur ces mêmes jeux de test : les chiffres peuvent être légèrement optimistes. Le bénin ne vient que de deux navigateurs. Le test en VM (`PROTOCOLE_VM.md`) sera la première mesure vraiment indépendante.
''')]

for nom, cellules in (("02_correction_artefacts", N2), ("03_modeles_generalisation", N3)):
    nb = nbf.v4.new_notebook()
    nb["cells"] = [(nbf.v4.new_markdown_cell if k == "md" else nbf.v4.new_code_cell)(s.strip("\n")) for k, s in cellules]
    nb["metadata"]["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
    NotebookClient(nb, timeout=300, kernel_name="python3").execute()
    nbf.write(nb, f"{nom}.ipynb")
    print(nom, "exécuté")
