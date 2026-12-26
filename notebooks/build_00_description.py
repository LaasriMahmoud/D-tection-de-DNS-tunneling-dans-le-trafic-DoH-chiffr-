"""Construit notebooks/00_description_datasets.ipynb : présentation et description des datasets utilisés."""
import sys
import nbformat as nbf

try:
    from textes_00_description import INTERP
except ImportError:
    INTERP = {}

C = []
def md(s): C.append(nbf.v4.new_markdown_cell(s.strip("\n")))
def code(s): C.append(nbf.v4.new_code_cell(s.strip("\n")))
def interp(cle):
    if cle in INTERP:
        md(INTERP[cle])

md(r"""
# Projet — Détection de DNS tunneling / DoH malveillant
## Notebook 00 — Présentation et description des datasets

**Équipe :** Lahrouf Hiba · Chaira Hajar · Laasri Mahmoud · Nacir Yassir

Ce notebook **décrit** les données utilisées dans le projet, telles qu'elles ont été téléchargées : fichiers, nombre de lignes et de colonnes, signification de chaque colonne, classes, outils, serveurs, dates et statistiques. Il ne modifie rien ; le nettoyage et la préparation sont faits dans le notebook 01.

| Partie | Contenu |
|---|---|
| 1 | Contexte : DoH, tunnels DNS et création des datasets |
| 2 | Les fichiers : lignes, colonnes, tailles |
| 3 | Les 35 colonnes : signification, unité, type |
| 4 | Les classes : DoH / non-DoH, bénin / malveillant, outils, navigateurs |
| 5 | Les serveurs DoH et les machines |
| 6 | Les périodes de capture |
| 7 | Exemples de lignes |
| 8 | Statistiques descriptives des variables |
| 9 | Qualité des données brutes |
| 10 | Le jeu externe DoH-Tunnel-Traffic-HKD |
| 11 | Résumé |
""")

md(r"""
## 1. Contexte

### DNS over HTTPS (DoH)
Le **DNS** traduit un nom de domaine (`www.exemple.ma`) en adresse IP. Il circule normalement en clair. Le **DoH** envoie ces requêtes **chiffrées dans du HTTPS** (port 443), vers un résolveur comme Cloudflare (1.1.1.1) ou Google (8.8.8.8) : personne sur le réseau ne voit plus quels sites sont demandés.

### Tunnel DNS
Un **tunnel DNS** cache d'autres données dans des requêtes et réponses DNS : vol de fichiers (exfiltration), canal de commande d'un malware. Des outils comme **dns2tcp**, **dnscat2** ou **iodine** font passer une connexion TCP complète à travers le DNS. Combiné au DoH, le tunnel devient **invisible au contenu** : on ne peut plus lire les requêtes, il ne reste que les **statistiques du trafic** (tailles, durées, rythme). C'est ce que les modèles du projet vont analyser.

### Comment CIRA-CIC-DoHBrw-2020 a été créé
Dataset du **Canadian Institute for Cybersecurity** (Université du Nouveau-Brunswick) et du **CIRA**, publié en 2020 (MontazeriShatoori et al., IEEE CyberSciTech 2020).
- **Trafic bénin** : navigation sur les sites les plus visités avec **Chrome** et **Firefox**, en HTTPS ordinaire et en DoH.
- **Trafic malveillant** : tunnels créés avec **dns2tcp**, **dnscat2** et **iodine**, passant par un proxy DoH.
- **Serveurs DoH** : AdGuard, Cloudflare, Google et Quad9.
- **Variables** : calculées pour chaque **flux** (échange entre deux machines) par l'outil **DoHMeter** (boîte à outils DoHLyzer).

### Organisation en deux niveaux
- **Niveau 1** : distinguer le trafic **DoH** du trafic **HTTPS ordinaire** (non-DoH).
- **Niveau 2** : parmi le DoH, distinguer le **bénin** du **malveillant** (tunnel). C'est la tâche principale du projet.
""")

code(r"""
import sys, zipfile
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

RACINE = Path("..").resolve()
sys.path.insert(0, str(RACINE / "src"))
import preparation as prep

CSV = RACINE / "data" / "raw" / "CSVs"
HKD = RACINE / "data" / "raw" / "hkd"
FIGURES = RACINE / "figures"
FIGURES.mkdir(exist_ok=True)
sns.set_theme(style="whitegrid")
pd.set_option("display.max_columns", 40)
pd.set_option("display.width", 180)
pd.set_option("display.max_colwidth", 120)

def sauver(nom):
    plt.savefig(FIGURES / f"00_{nom}.png", dpi=120, bbox_inches="tight")
""")

# ───────────────────── 2. Fichiers ─────────────────────
md(r"""
## 2. Les fichiers

L'archive officielle `CSVs.zip` contient trois archives. Nous décrivons ici tous les fichiers CSV utiles au projet.
""")
code(r"""
FICHIERS = {
    "l1-doh.csv": (CSV / "total" / "l1-doh.csv", "Niveau 1 : tout le trafic DoH (bénin + malveillant)"),
    "l1-nondoh.csv": (CSV / "total" / "l1-nondoh.csv", "Niveau 1 : trafic HTTPS ordinaire (non-DoH)"),
    "l2-benign.csv": (CSV / "total" / "l2-benign.csv", "Niveau 2 : DoH bénin (navigateurs)"),
    "l2-malicious.csv": (CSV / "total" / "l2-malicious.csv", "Niveau 2 : DoH malveillant (tunnels)"),
    "dns2tcp/all.csv": (CSV / "par_outil" / "CSVs" / "dns2tcp" / "all.csv", "Malveillant produit par dns2tcp"),
    "dnscat2/all.csv": (CSV / "par_outil" / "CSVs" / "dnscat2" / "all.csv", "Malveillant produit par dnscat2"),
    "iodine/all.csv": (CSV / "par_outil" / "CSVs" / "iodine" / "all.csv", "Malveillant produit par iodine"),
    "Chrome/all.csv": (CSV / "par_navigateur" / "CSVs" / "Chrome" / "all.csv", "Trafic de Chrome (DoH et non-DoH)"),
    "Firefox/all.csv": (CSV / "par_navigateur" / "CSVs" / "Firefox" / "all.csv", "Trafic de Firefox (DoH et non-DoH)"),
}
tables = {nom: pd.read_csv(chemin) for nom, (chemin, _) in FICHIERS.items()}

pd.DataFrame([{
    "Fichier": nom, "Contenu": role,
    "Lignes (flux)": len(tables[nom]), "Colonnes": tables[nom].shape[1],
    "Taille (Mo)": round(chemin.stat().st_size / 1e6, 1),
    "Dernière colonne": tables[nom].columns[-1],
} for nom, (chemin, role) in FICHIERS.items()]).set_index("Fichier")
""")
interp("fichiers")
code(r"""
# Les fichiers se recoupent : vérifions comment
l1_doh, l1_non = tables["l1-doh.csv"], tables["l1-nondoh.csv"]
l2_b, l2_m = tables["l2-benign.csv"], tables["l2-malicious.csv"]
outils = sum(len(tables[f"{o}/all.csv"]) for o in prep.OUTILS)
navig = sum(len(tables[f"{n}/all.csv"]) for n in ["Chrome", "Firefox"])
pd.DataFrame({
    "Égalité vérifiée": [
        "l1-doh = l2-benign + l2-malicious",
        "l2-malicious = dns2tcp + dnscat2 + iodine",
        "Chrome + Firefox = l1-nondoh + l2-benign",
        "Total niveau 1 = l1-doh + l1-nondoh"],
    "Gauche": [len(l1_doh), len(l2_m), navig, len(l1_doh) + len(l1_non)],
    "Droite": [len(l2_b) + len(l2_m), outils, len(l1_non) + len(l2_b), len(l1_doh) + len(l1_non)],
}).assign(Écart=lambda t: t["Gauche"] - t["Droite"])
""")
interp("recoupements")

# ───────────────────── 3. Colonnes ─────────────────────
md(r"""
## 3. Les 35 colonnes

Toutes les tables de CIRA ont la même structure : **5 identifiants**, **29 variables statistiques** et **1 étiquette**. Les définitions ci-dessous viennent du code source de DoHMeter (dépôt DoHLyzer).

Quelques notions utiles :
- un **flux** est l'ensemble des paquets échangés entre deux machines sur une même connexion ;
- le sens **envoyé** va de la machine qui capture (le client) vers le serveur, le sens **reçu** est l'inverse ;
- la **taille d'un paquet** est celle de la trame complète capturée, **en-têtes réseau compris** ;
- l'**asymétrie depuis la médiane** vaut 3 × (moyenne − médiane) / écart-type, l'**asymétrie depuis le mode** vaut (moyenne − mode) / écart-type, et le **coefficient de variation** vaut écart-type / moyenne.
""")
code(r"""
DESCRIPTIONS = {
    "SourceIP": ("Identifiant", "Adresse IP de la machine qui envoie le premier paquet du flux", "—"),
    "DestinationIP": ("Identifiant", "Adresse IP de l'autre machine (souvent le serveur DoH)", "—"),
    "SourcePort": ("Identifiant", "Port TCP source", "—"),
    "DestinationPort": ("Identifiant", "Port TCP de destination (443 pour HTTPS et DoH)", "—"),
    "TimeStamp": ("Identifiant", "Date et heure du premier paquet du flux", "date"),
    "Duration": ("Volume et débit", "Durée du flux : temps entre le premier et le dernier paquet", "s"),
    "FlowBytesSent": ("Volume et débit", "Total des octets envoyés par le client", "octets"),
    "FlowSentRate": ("Volume et débit", "Débit envoyé : octets envoyés / durée (-1 si durée nulle)", "octets/s"),
    "FlowBytesReceived": ("Volume et débit", "Total des octets reçus par le client", "octets"),
    "FlowReceivedRate": ("Volume et débit", "Débit reçu : octets reçus / durée (-1 si durée nulle)", "octets/s"),
    "ResponseTimeTime": ("Temps de réponse", "Statistique des délais entre un paquet envoyé et le paquet reçu qui le suit immédiatement", "s"),
    "PacketLength": ("Taille des paquets", "Statistique des tailles des paquets du flux (trame complète)", "octets"),
    "PacketTime": ("Instant des paquets", "Statistique des instants des paquets, mesurés depuis le premier paquet du flux", "s"),
    "Label": ("Étiquette", "Classe du flux (DoH / NonDoH au niveau 1, Benign / Malicious au niveau 2)", "—"),
}
STATS = {"Variance": "variance", "StandardDeviation": "écart-type", "Mean": "moyenne", "Median": "médiane",
         "Mode": "mode (valeur la plus fréquente)", "SkewFromMedian": "asymétrie depuis la médiane",
         "SkewFromMode": "asymétrie depuis le mode", "CoefficientofVariation": "coefficient de variation"}

exemple = l2_b
lignes = []
for col in exemple.columns:
    if col in DESCRIPTIONS:
        famille, desc, unite = DESCRIPTIONS[col]
    else:
        prefixe = next(p for p in ["PacketLength", "PacketTime", "ResponseTimeTime"] if col.startswith(p))
        stat = col[len(prefixe):]
        famille, desc, unite = DESCRIPTIONS[prefixe]
        desc = f"{STATS[stat].capitalize()} — {desc[0].lower() + desc[1:]}"
        if stat in ("SkewFromMedian", "SkewFromMode", "CoefficientofVariation"):
            unite = "sans unité"
        elif stat == "Variance":
            unite = f"{unite}²"
    lignes.append({"N°": len(lignes) + 1, "Colonne": col, "Famille": famille, "Description": desc,
                   "Unité": unite, "Type": str(exemple[col].dtype), "Exemple": exemple[col].iloc[0]})
colonnes = pd.DataFrame(lignes).set_index("N°")
colonnes
""")
code(r"""
colonnes.groupby("Famille", sort=False).size().rename("Nombre de colonnes").to_frame()
""")
interp("colonnes")

# ───────────────────── 4. Classes ─────────────────────
md(r"""
## 4. Les classes

### Niveau 1 : DoH contre HTTPS ordinaire
""")
code(r"""
n1 = pd.Series({"DoH": len(l1_doh), "NonDoH (HTTPS ordinaire)": len(l1_non)}, name="Flux").to_frame()
n1["Pourcentage"] = (n1["Flux"] / n1["Flux"].sum() * 100).round(2)
display(n1)

niveau2 = prep.charger_niveau2(CSV)
n2 = niveau2.groupby(["Label", "outil"]).size().rename("Flux").to_frame()
n2["Pourcentage"] = (n2["Flux"] / n2["Flux"].sum() * 100).round(2)
print("Niveau 2 : DoH bénin contre DoH malveillant, par outil")
display(n2)

fig, axes = plt.subplots(1, 2, figsize=(13, 4))
n1["Flux"].plot.bar(ax=axes[0], color=["#0B7A6E", "#8FB4D9"], rot=0)
axes[0].set_title("Niveau 1"); axes[0].set_ylabel("Flux")
n2["Flux"].rename(lambda i: f"{i[0]}\n{i[1]}" if isinstance(i, tuple) else i).plot.bar(
    ax=axes[1], color=["#0B7A6E", "#C2410C", "#E07B39", "#F2A65A"], rot=0)
axes[1].set_title("Niveau 2 (par outil)"); axes[1].set_ylabel("Flux")
for ax in axes:
    for p in ax.patches:
        ax.annotate(f"{int(p.get_height()):,}".replace(",", " "), (p.get_x() + p.get_width() / 2, p.get_height()),
                    ha="center", va="bottom", fontsize=8)
plt.tight_layout(); sauver("classes"); plt.show()
""")
md("### Par navigateur")
code(r"""
nav = pd.concat([tables["Chrome/all.csv"].assign(Navigateur="Chrome"),
                 tables["Firefox/all.csv"].assign(Navigateur="Firefox")])
tab_nav = pd.crosstab(nav["Navigateur"], nav["DoH"].map({True: "DoH", False: "Non-DoH"}), margins=True, margins_name="Total")
tab_nav
""")
interp("classes")

# ───────────────────── 5. Serveurs ─────────────────────
md(r"""
## 5. Les serveurs DoH et les machines

Les adresses de destination les plus fréquentes correspondent aux résolveurs DoH publics utilisés pour créer le dataset.
""")
code(r"""
RESOLVEURS = {"1.1.1.1": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google", "9.9.9.9": "Quad9",
              "9.9.9.11": "Quad9", "176.103.130.130": "AdGuard", "176.103.130.131": "AdGuard"}
serveur = niveau2["DestinationIP"].map(RESOLVEURS).fillna("autre (machine du laboratoire)")
display(pd.crosstab(serveur, niveau2["outil"], margins=True, margins_name="Total"))

print("Nombre d'adresses distinctes par classe :")
display(niveau2.groupby("Label")[["SourceIP", "DestinationIP"]].nunique())
print("Ports de destination les plus fréquents :")
display(niveau2.groupby("Label")["DestinationPort"].value_counts().groupby(level=0).head(3).to_frame("Flux"))
""")
interp("serveurs")

# ───────────────────── 6. Dates ─────────────────────
md("## 6. Les périodes de capture")
code(r"""
temps = pd.to_datetime(niveau2["TimeStamp"])
periodes = niveau2.assign(temps=temps).groupby(["Label", "outil"])["temps"].agg(["min", "max", "count"])
periodes["Jours de capture"] = niveau2.assign(jour=temps.dt.date).groupby(["Label", "outil"])["jour"].nunique()
periodes.columns = ["Premier flux", "Dernier flux", "Flux", "Jours de capture"]
display(periodes)

t1 = pd.to_datetime(pd.concat([l1_doh["TimeStamp"], l1_non["TimeStamp"]]))
lab1 = pd.concat([l1_doh["Label"], l1_non["Label"]])
display(pd.DataFrame({"Premier flux": t1.groupby(lab1.values).min(), "Dernier flux": t1.groupby(lab1.values).max()}))
""")
interp("dates")

# ───────────────────── 7. Exemples ─────────────────────
md("## 7. Exemples de lignes\n\nUn flux de chaque catégorie, avec quelques colonnes représentatives.")
code(r"""
apercu = ["SourceIP", "DestinationIP", "DestinationPort", "TimeStamp", "Duration", "FlowBytesSent", "FlowBytesReceived",
          "PacketLengthMean", "PacketLengthMode", "PacketTimeMedian", "ResponseTimeTimeMedian", "Label", "outil"]
exemples = pd.concat([niveau2[niveau2["outil"] == o].sample(1, random_state=1) for o in ["aucun"] + prep.OUTILS]
                     + [l1_non.sample(1, random_state=1).assign(outil="—")])
exemples[apercu].reset_index(drop=True)
""")

# ───────────────────── 8. Statistiques ─────────────────────
md(r"""
## 8. Statistiques descriptives des variables

### Sur tout le niveau 2
Les valeurs brutes, avant nettoyage : les minimums à -1 ou -10 sont les codes « non calculable » de DoHMeter (partie 9).
""")
code(r"""
variables = prep.colonnes_variables(niveau2)
desc = niveau2[variables].describe(percentiles=[0.25, 0.5, 0.75]).T
desc["asymétrie"] = niveau2[variables].skew()
desc.round(3)
""")
md("### Médiane de chaque variable par classe et par outil")
code(r"""
medianes = niveau2.groupby("outil")[variables].median().T
medianes.columns.name = None
medianes.round(3)
""")
code(r"""
fig, axes = plt.subplots(2, 3, figsize=(15, 7))
for ax, (col, log) in zip(axes.ravel(), [("Duration", False), ("FlowBytesSent", True), ("FlowSentRate", True),
                                         ("PacketLengthMean", False), ("PacketTimeMedian", False), ("ResponseTimeTimeMedian", True)]):
    for outil, g in niveau2.groupby("outil"):
        x = g[col].clip(lower=0)
        x = np.log10(x + 1e-6) if log else x
        ax.hist(x, bins=50, alpha=0.5, density=True, label=outil)
    ax.set_title(f"log10({col})" if log else col)
axes[0, 0].legend(fontsize=8)
plt.suptitle("Distribution de six variables par outil (niveau 2)")
plt.tight_layout(); sauver("distributions"); plt.show()
""")
interp("stats")

# ───────────────────── 9. Qualité ─────────────────────
md("## 9. Qualité des données brutes\n\nUn résumé ; le traitement complet est dans le notebook 01 (étape A.3).")
code(r"""
qualite = []
for nom in ["l1-doh.csv", "l1-nondoh.csv", "l2-benign.csv", "l2-malicious.csv"]:
    t = tables[nom]
    var = [c for c in t.columns if c not in prep.COLONNES_ID + ["Label"]]
    qualite.append({"Fichier": nom, "Lignes": len(t),
                    "Lignes avec NaN": int(t[var].isnull().any(axis=1).sum()),
                    "Lignes avec code -1": int((t[var] == -1).any(axis=1).sum()),
                    "Lignes avec code -10": int((t[var] == -10).any(axis=1).sum()),
                    "Doublons exacts": int(t.duplicated().sum()),
                    "Doublons sans identifiants": int(t[var].duplicated().sum()),
                    "Colonnes constantes": int((t[var].nunique() <= 1).sum())})
pd.DataFrame(qualite).set_index("Fichier")
""")
interp("qualite")

# ───────────────────── 10. HKD ─────────────────────
md(r"""
## 10. Le jeu externe DoH-Tunnel-Traffic-HKD

Publié par l'université d'Hokkaido (Mitsuhashi et al., IEEE TNSM 2022). Il contient le trafic de **trois outils de tunneling absents de CIRA** : **dnstt** (qui parle directement DoH), **tcp-over-dns** et **tuns** (qui passent par un proxy DoH). Il sert uniquement à tester la généralisation.
""")
code(r"""
archive = zipfile.ZipFile(HKD / "DoH-Tunnel-Traffic-HKD.zip")
contenu = pd.DataFrame([{"Dossier": "/".join(i.filename.split("/")[:2]), "Taille (Mo)": i.file_size / 1e6}
                        for i in archive.infolist() if not i.is_dir()])
display(contenu.groupby("Dossier").agg(Fichiers=("Taille (Mo)", "size"), **{"Taille (Mo)": ("Taille (Mo)", "sum")}).round(1))

hkd_tables = {
    "Total-48h.csv (flux réels)": pd.read_csv(HKD / "DoH-CSVs" / "DoH-CSVs-48h" / "Total-48h.csv"),
    "Total-48h-Augmentation.csv": pd.read_csv(HKD / "Total-48h-Augmentation.csv"),
}
var_hkd = [c for c in hkd_tables["Total-48h.csv (flux réels)"].columns if c not in prep.COLONNES_ID + ["Label"]]
pd.DataFrame([{"Fichier": nom, "Lignes": len(t), "Colonnes": t.shape[1],
               "Profils distincts": len(t.drop_duplicates(var_hkd)),
               "Mêmes colonnes que CIRA": list(t.columns) == list(l2_b.columns),
               **t["Label"].value_counts().to_dict()} for nom, t in hkd_tables.items()]).set_index("Fichier")
""")
code(r"""
hkd = hkd_tables["Total-48h.csv (flux réels)"]
th = pd.to_datetime(hkd["TimeStamp"], format="%Y/%m/%d %H:%M")
display(hkd.assign(t=th).groupby("Label").agg(Flux=("t", "size"), **{"Premier flux": ("t", "min"), "Dernier flux": ("t", "max")}))
print("Adresses IP :", hkd["SourceIP"].unique(), "->", hkd["DestinationIP"].unique())
hkd.groupby("Label")[["Duration", "FlowBytesSent", "PacketLengthMean", "PacketLengthMode", "PacketTimeMedian"]].median().round(3)
""")
interp("hkd")

# ───────────────────── 11. Résumé ─────────────────────
md("## 11. Résumé")
code(r"""
pd.DataFrame([
    ("CIRA niveau 1", "DoH contre HTTPS ordinaire", len(l1_doh) + len(l1_non), "DoH / NonDoH", "déc. 2019 → avril 2020"),
    ("CIRA niveau 2", "DoH bénin contre DoH malveillant", len(l2_b) + len(l2_m), "Benign / Malicious (+ outil)", "déc. 2019 → avril 2020"),
    ("HKD (flux réels)", "Tunnels d'outils inconnus de CIRA", len(hkd), "dnstt / tcp-over-dns / tuns", "oct. → nov. 2021"),
], columns=["Jeu", "Tâche", "Flux", "Classes", "Période"]).set_index("Jeu")
""")
interp("resume")

nb = nbf.v4.new_notebook()
nb["cells"] = C
nb["metadata"]["kernelspec"] = {"name": "projetdoh", "display_name": "Python (projet DoH)", "language": "python"}
nbf.write(nb, sys.argv[1])
print("cellules :", len(C))
