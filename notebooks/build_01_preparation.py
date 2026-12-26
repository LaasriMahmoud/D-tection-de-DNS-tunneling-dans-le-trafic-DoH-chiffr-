"""Construit notebooks/01_preparation_dataset.ipynb (partie A du plan)."""
import sys
import nbformat as nbf

try:
    from textes_01_preparation import INTERP
except ImportError:
    INTERP = {}

C = []
def md(s): C.append(nbf.v4.new_markdown_cell(s.strip("\n")))
def code(s): C.append(nbf.v4.new_code_cell(s.strip("\n")))
def interp(cle):
    if cle in INTERP:
        md(INTERP[cle])

# ───────────────────────── En-tête ─────────────────────────
md(r"""
# Projet — Détection de DNS tunneling / DoH malveillant
## Notebook 01 — Préparation du dataset CIRA-CIC-DoHBrw-2020

**Équipe :** Lahrouf Hiba · Chaira Hajar · Laasri Mahmoud · Nacir Yassir

Ce notebook réalise la **partie A** du plan (`PLAN_PROJET.md`) : de la donnée brute téléchargée sur le site du CIC jusqu'aux jeux prêts pour les modèles. Le code réutilisable se trouve dans `src/preparation.py`.

| Étape | Contenu |
|---|---|
| A.1 | Fichiers téléchargés et vérification de leur intégrité |
| A.2 | Structure des données, répartition des classes et des outils |
| A.3 | Nettoyage : valeurs non calculables, doublons, colonnes constantes |
| A.4 | Fuites d'information : identifiants et test de contrôle |
| A.5 | Étiquettes |
| A.6 | Découpage train / validation / test |
| A.7 | Équilibrage des classes |
| A.8 | Transformation et sélection des variables |
| A.9 | Jeu de test externe HKD |
| A.10 | Sauvegarde |
| Annexe | Préparation du niveau 1 (DoH contre HTTPS) |

**Tâche principale (niveau 2) :** classer un flux DoH en **bénin (0)** ou **malveillant (1)**.
""")

code(r"""
import sys, json, hashlib, time
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import joblib

RACINE = Path("..").resolve()
sys.path.insert(0, str(RACINE / "src"))
import preparation as prep

BRUT = RACINE / "data" / "raw"
CSV = BRUT / "CSVs"
TRAITE = RACINE / "data" / "processed"
FIGURES = RACINE / "figures"
MODELES = RACINE / "models"
for dossier in (TRAITE, FIGURES, MODELES):
    dossier.mkdir(exist_ok=True)

GRAINE = 42
sns.set_theme(style="whitegrid")
pd.set_option("display.max_columns", 40)
pd.set_option("display.width", 160)

def sauver(nom):
    plt.savefig(FIGURES / f"01_{nom}.png", dpi=120, bbox_inches="tight")
""")

# ───────────────────────── A.1 ─────────────────────────
md(r"""
## A.1 Fichiers téléchargés

Le dataset a été téléchargé depuis la page officielle du CIC (<https://www.unb.ca/cic/datasets/dohbrw-2020.html>) sous la forme d'une archive `CSVs.zip`, qui contient trois archives accompagnées de leur empreinte MD5. On vérifie d'abord que les fichiers n'ont pas été abîmés pendant le téléchargement.
""")
code(r"""
lignes = []
for fichier_md5 in sorted(CSV.glob("*.md5")):
    attendu = fichier_md5.read_text().split()[0]
    archive = CSV / fichier_md5.name.replace(".md5", ".zip")
    calcule = hashlib.md5(archive.read_bytes()).hexdigest()
    lignes.append({"Archive": archive.name, "Taille (Mo)": round(archive.stat().st_size / 1e6, 1),
                   "MD5 attendu": attendu, "MD5 calculé": calcule, "Intègre": attendu == calcule})
display(pd.DataFrame(lignes))

fichiers = sorted(p for p in CSV.rglob("*.csv") if "Separate" not in p.parts)
pd.DataFrame({"Fichier": [str(p.relative_to(CSV)) for p in fichiers],
              "Taille (Mo)": [round(p.stat().st_size / 1e6, 1) for p in fichiers]})
""")
interp("A1")

# ───────────────────────── A.2 ─────────────────────────
md(r"""
## A.2 Structure des données

Nous chargeons le niveau 2 : `l2-benign.csv` et `l2-malicious.csv`. Le fichier malveillant n'indique pas quel outil a produit chaque flux ; cette information est retrouvée dans les fichiers `par_outil/<outil>/all.csv`, en associant les flux par leurs identifiants (IP, ports, horodatage).
""")
code(r"""
df_brut = prep.charger_niveau2(CSV)
print("Dimensions :", df_brut.shape)
print("Variables statistiques :", len(prep.colonnes_variables(df_brut)))
df_brut.head(3)
""")
code(r"""
variables_brutes = prep.colonnes_variables(df_brut)
familles = {
    "Identifiants": prep.COLONNES_ID,
    "Volume et débit": [v for v in variables_brutes if v.startswith("Flow") or v == "Duration"],
    "Tailles de paquets": [v for v in variables_brutes if v.startswith("PacketLength")],
    "Instants des paquets (depuis le début du flux)": [v for v in variables_brutes if v.startswith("PacketTime")],
    "Temps requête / réponse": [v for v in variables_brutes if v.startswith("ResponseTime")],
    "Étiquette": ["Label"],
}
pd.DataFrame({"Famille": list(familles), "Nombre": [len(v) for v in familles.values()],
              "Colonnes": [", ".join(v) for v in familles.values()]}).set_index("Famille")
""")
code(r"""
repartition = (df_brut.groupby(["Label", "outil"]).size().rename("Flux").to_frame()
               .assign(Pourcentage=lambda t: (t["Flux"] / t["Flux"].sum() * 100).round(2)))
display(repartition)

temps = pd.to_datetime(df_brut["TimeStamp"])
periodes = df_brut.assign(temps=temps).groupby(["Label", "outil"])["temps"].agg(["min", "max"])
periodes.columns = ["Premier flux", "Dernier flux"]
display(periodes)

fig, ax = plt.subplots(figsize=(11, 3.8))
for (nom, outil), g in df_brut.assign(jour=temps.dt.floor("D")).groupby(["Label", "outil"]):
    par_jour = g.groupby("jour").size()
    ax.scatter(par_jour.index, par_jour.values, s=18, label=f"{nom} ({outil})")
ax.set_yscale("log"); ax.set_ylabel("Flux par jour (log)"); ax.legend(fontsize=8)
ax.set_title("Dates de capture des flux par classe et par outil")
sauver("dates_capture"); plt.show()
""")
interp("A2")

# ───────────────────────── A.3 ─────────────────────────
md(r"""
## A.3 Nettoyage

### Valeurs manquantes et codes « non calculable »

DoHMeter n'écrit pas toujours une valeur manquante quand une statistique est impossible à calculer : il écrit parfois **-1** ou **-10**. Ces codes ne sont pas de vraies mesures et fausseraient les modèles.
""")
code(r"""
variables = prep.colonnes_variables(df_brut)
diagnostic = pd.DataFrame({
    "NaN": df_brut[variables].isnull().sum(),
    "Infini": np.isinf(df_brut[variables]).sum(),
    "Valeur -1": (df_brut[variables] == -1).sum(),
    "Valeur -10": (df_brut[variables] == -10).sum(),
})
display(diagnostic[diagnostic.sum(axis=1) > 0])

# Les -10 des asymétries apparaissent-ils seulement quand l'écart-type est nul ?
for prefixe in ["PacketLength", "PacketTime", "ResponseTimeTime"]:
    m = df_brut[f"{prefixe}SkewFromMedian"] == -10
    print(f"{prefixe:17} : {m.sum():5} valeurs -10, dont {(df_brut.loc[m, f'{prefixe}StandardDeviation'] == 0).sum():5} avec un écart-type nul")

concernees = df_brut[variables].isin([-1, -10]).any(axis=1) | df_brut[variables].isnull().any(axis=1)
print("\nLignes concernées par au moins un code ou un NaN :", concernees.sum())
print(df_brut.loc[concernees, "Label"].value_counts().rename("lignes").to_frame()
      .assign(**{"% de la classe": lambda t: (t["lignes"] / df_brut["Label"].value_counts() * 100).round(1)}))
""")
interp("A3a")
md(r"""
### Application du nettoyage

La fonction `prep.nettoyer` applique, dans l'ordre :
1. les asymétries **-10** dont l'écart-type est nul sont remplacées par **0** : quand toutes les valeurs sont égales, la distribution n'a pas d'asymétrie ;
2. les lignes qui gardent un code -1 / -10, une valeur manquante ou infinie sont supprimées ;
3. les doublons (mêmes valeurs pour toutes les variables, identifiants exclus) sont supprimés ;
4. les flux identiques présents dans les deux classes sont supprimés ;
5. les colonnes constantes sont supprimées.
""")
code(r"""
df, journal = prep.nettoyer(df_brut)
display(journal)
print("Dimensions après nettoyage :", df.shape)
df.groupby(["Label", "outil"]).size().rename("Flux").to_frame()
""")
interp("A3b")

# ───────────────────────── A.4 ─────────────────────────
md(r"""
## A.4 Fuites d'information

Les colonnes d'identification (IP, ports, horodatage) décrivent **comment et quand les données ont été capturées au laboratoire**, pas le comportement du flux. Si elles permettent de prédire la classe, un modèle les utiliserait comme raccourci et ne fonctionnerait pas sur un autre réseau.
""")
code(r"""
print("Adresses IP de destination les plus fréquentes, par classe :")
display(pd.crosstab(df["DestinationIP"], df["Label"]).sort_values("Malicious", ascending=False).head(8))
""")
md(r"""
### Test de contrôle : que peut-on prédire avec les seuls identifiants ?

On entraîne un Random Forest **uniquement** sur les identifiants (adresses IP converties en numéros, ports, horodatage converti en secondes). Un score élevé confirme la fuite.
""")
code(r"""
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import f1_score, balanced_accuracy_score

ident = pd.DataFrame({
    "SourceIP": df["SourceIP"].astype("category").cat.codes,
    "DestinationIP": df["DestinationIP"].astype("category").cat.codes,
    "SourcePort": df["SourcePort"], "DestinationPort": df["DestinationPort"],
    "TimeStamp": pd.to_datetime(df["TimeStamp"]).astype("int64") // 10**9,
})
X_tr, X_te, y_tr, y_te = train_test_split(ident, df["label"], test_size=0.3, stratify=df["label"], random_state=GRAINE)

resultats_fuite = []
for nom, colonnes in [("Tous les identifiants", list(ident.columns)), ("Horodatage seul", ["TimeStamp"]),
                      ("IP de destination seule", ["DestinationIP"]), ("IP source seule", ["SourceIP"]),
                      ("Ports seuls", ["SourcePort", "DestinationPort"])]:
    rf = RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=GRAINE).fit(X_tr[colonnes], y_tr)
    pred = rf.predict(X_te[colonnes])
    resultats_fuite.append({"Colonnes utilisées": nom, "Exactitude équilibrée": balanced_accuracy_score(y_te, pred),
                            "F1 bénin": f1_score(y_te, pred, pos_label=0), "F1 malveillant": f1_score(y_te, pred)})
pd.DataFrame(resultats_fuite).set_index("Colonnes utilisées").round(4)
""")
interp("A4")
code(r"""
# Décision : les identifiants ne font jamais partie des variables des modèles.
# L'horodatage est seulement conservé à part pour le découpage temporel (A.6).
variables = prep.colonnes_variables(df)
assert not set(variables) & set(prep.COLONNES_ID)
print(len(variables), "variables conservées :", variables)
""")

# ───────────────────────── A.5 ─────────────────────────
md(r"""
## A.5 Étiquettes

| Colonne | Valeurs | Usage |
|---|---|---|
| `label` | 0 = DoH bénin, 1 = DoH malveillant | cible de la tâche principale |
| `outil` | aucun, dns2tcp, dnscat2, iodine | analyse par outil et test « leave-one-tool-out » |
| `Label` | Benign, Malicious | libellé texte pour les graphiques |
""")
code(r"""
pd.crosstab(df["outil"], df["label"], margins=True, margins_name="Total")
""")

# ───────────────────────── A.6 ─────────────────────────
md(r"""
## A.6 Découpage train / validation / test

Deux découpages 70 / 15 / 15 sont préparés, **avant** tout équilibrage ou transformation :

- **temporel** (principal) : dans chaque groupe *(classe, outil)*, les flux les plus anciens vont au train, les suivants à la validation, les plus récents au test. Le modèle est évalué sur des flux capturés **après** ceux qu'il a vus, comme en conditions réelles ;
- **aléatoire stratifié** (comparaison) : le découpage habituel, stratifié sur la classe et l'outil.
""")
code(r"""
df["split_temporel"] = prep.decoupage_temporel(df, groupes=["label", "outil"])
df["split_aleatoire"] = prep.decoupage_aleatoire(df, strate=df["label"].astype(str) + "_" + df["outil"])

for nom in ["split_temporel", "split_aleatoire"]:
    t = pd.crosstab(df["outil"], df[nom])[["train", "val", "test"]]
    t.loc["Total"] = t.sum()
    print(f"\n{nom} (nombre de flux)")
    display(t)
""")
md(r"""
### Les flux voisins se ressemblent-ils trop ?

Un même tunnel produit de nombreux flux successifs presque identiques. Avec un découpage aléatoire, un flux du test a souvent un « jumeau » dans le train, ce qui rend le test trop facile. On mesure, pour 3 000 flux du test, la distance à leur plus proche voisin dans le train (variables passées en log puis standardisées).
""")
code(r"""
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler

def distances_plus_proche_voisin(split, n=3000):
    X = np.log1p(df[variables].clip(lower=0))
    train = X[df[split] == "train"]
    test = X[df[split] == "test"].sample(n=n, random_state=GRAINE)
    sc = StandardScaler().fit(train)
    voisins = NearestNeighbors(n_neighbors=1).fit(sc.transform(train))
    return voisins.kneighbors(sc.transform(test))[0].ravel()

dist = {nom: distances_plus_proche_voisin(nom) for nom in ["split_temporel", "split_aleatoire"]}
display(pd.DataFrame({nom: {"Médiane": np.median(d), "Part < 0,05": (d < 0.05).mean(), "Part < 0,2": (d < 0.2).mean()}
                      for nom, d in dist.items()}).T.round(3))

fig, ax = plt.subplots(figsize=(8, 3.8))
for nom, d in dist.items():
    ax.hist(np.log10(d + 1e-4), bins=60, alpha=0.6, label=nom)
ax.set_xlabel("log10 de la distance au plus proche voisin du train"); ax.set_ylabel("Flux du test")
ax.set_title("Proximité entre test et train selon le découpage"); ax.legend()
sauver("plus_proche_voisin"); plt.show()
""")
interp("A6")

# ───────────────────────── A.7 ─────────────────────────
md(r"""
## A.7 Équilibrage des classes

Le DoH bénin est la classe **minoritaire**. Pour choisir la stratégie, on entraîne un même modèle rapide (`HistGradientBoostingClassifier`) avec chaque méthode, **sur le train temporel uniquement**, et on compare les résultats sur la **validation**, qui garde sa répartition réelle. Ce n'est pas encore le modèle final (partie C) : on ne fait que choisir la méthode d'équilibrage.
""")
code(r"""
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import precision_score, recall_score, average_precision_score, matthews_corrcoef
from imblearn.under_sampling import RandomUnderSampler
from imblearn.over_sampling import SMOTE

train = df[df["split_temporel"] == "train"]
val = df[df["split_temporel"] == "val"]
X_train, y_train = train[variables], train["label"]
X_val, y_val = val[variables], val["label"]
print("Train :", y_train.value_counts().to_dict(), "| Validation :", y_val.value_counts().to_dict())

methodes = {
    "Aucune": (X_train, y_train, None),
    "Pondération des classes": (X_train, y_train, "balanced"),
    "Sous-échantillonnage": (*RandomUnderSampler(random_state=GRAINE).fit_resample(X_train, y_train), None),
    "SMOTE": (*SMOTE(random_state=GRAINE).fit_resample(X_train, y_train), None),
}
resultats_eq = []
for nom, (X_m, y_m, poids) in methodes.items():
    t0 = time.time()
    modele = HistGradientBoostingClassifier(max_iter=200, random_state=GRAINE, class_weight=poids).fit(X_m, y_m)
    proba = modele.predict_proba(X_val)[:, 1]
    pred = (proba >= 0.5).astype(int)
    resultats_eq.append({
        "Méthode": nom, "Lignes d'entraînement": len(y_m),
        "Précision bénin": precision_score(y_val, pred, pos_label=0), "Rappel bénin": recall_score(y_val, pred, pos_label=0),
        "F1 bénin": f1_score(y_val, pred, pos_label=0), "F1 malveillant": f1_score(y_val, pred),
        "F1 macro": f1_score(y_val, pred, average="macro"), "PR-AUC bénin": average_precision_score(1 - y_val, 1 - proba),
        "MCC": matthews_corrcoef(y_val, pred), "Durée (s)": time.time() - t0})
tableau_eq = pd.DataFrame(resultats_eq).set_index("Méthode")
tableau_eq.round(4)
""")
interp("A7")

# ───────────────────────── A.8 ─────────────────────────
md(r"""
## A.8 Transformation et sélection des variables

Toutes les statistiques de cette étape sont calculées **sur le train uniquement**, puis appliquées telles quelles à la validation et au test.
""")
code(r"""
train = df[df["split_temporel"] == "train"]
asym = train[variables].skew().rename("Asymétrie").to_frame()
asym["Minimum"] = train[variables].min()
a_logger = prep.colonnes_log(train, variables)
asym["log1p appliqué"] = asym.index.isin(a_logger)
display(asym.sort_values("Asymétrie", ascending=False).round(2))
print(len(a_logger), "variables passées en log1p")
""")
code(r"""
paires = prep.paires_redondantes(train, variables, seuil=0.95)
display(paires.round(4))

# On garde la première variable de chaque paire et on retire la seconde
a_retirer = []
for v1, v2 in zip(paires["Variable 1"], paires["Variable 2"]):
    if v1 not in a_retirer and v2 not in a_retirer:
        a_retirer.append(v2)
variables_finales = [v for v in variables if v not in a_retirer]
print("Variables retirées :", a_retirer)
print(len(variables_finales), "variables finales")
""")
code(r"""
from sklearn.preprocessing import StandardScaler

def transformer(table):
    X = table[variables_finales].copy()
    for c in a_logger:
        if c in X:
            X[c] = np.log1p(X[c])
    return X

scaler = StandardScaler().fit(transformer(df[df["split_temporel"] == "train"]))
jeux = {}
for partie in ["train", "val", "test"]:
    t = df[df["split_temporel"] == partie]
    X = pd.DataFrame(scaler.transform(transformer(t)), columns=variables_finales, index=t.index)
    jeux[partie] = X.assign(label=t["label"].values, outil=t["outil"].values)

print("Moyenne du train après standardisation :", round(float(jeux["train"][variables_finales].mean().abs().max()), 6))
print("Écart-type du train :", round(float(jeux["train"][variables_finales].std().mean()), 4))
print("Moyenne de la validation (non ré-ajustée) :", round(float(jeux["val"][variables_finales].mean().abs().mean()), 4))

fig, axes = plt.subplots(1, 2, figsize=(11, 3.5))
c = "FlowBytesSent"
axes[0].hist(df.loc[df["split_temporel"] == "train", c], bins=60, color="#C2410C"); axes[0].set_title(f"{c} brut")
axes[1].hist(jeux["train"][c], bins=60, color="#0B7A6E"); axes[1].set_title(f"{c} après log1p et standardisation")
sauver("transformation"); plt.show()
""")
interp("A8")

# ───────────────────────── A.9 ─────────────────────────
md(r"""
## A.9 Jeu de test externe DoH-Tunnel-Traffic-HKD

Ce jeu (Mitsuhashi et al., IEEE TNSM 2022, archive `DoH-Tunnel-Traffic-HKD.zip` du dépôt de l'université d'Hokkaido) contient le trafic de **trois outils de tunneling absents de CIRA** : dnstt, tcp-over-dns et tuns. Il sert **uniquement de test** : aucun modèle ne sera entraîné dessus.

Les variables ont été extraites par DoHLyzer, la même boîte à outils que CIRA. L'archive propose deux versions des CSV : les flux réels capturés pendant 48 heures par outil, et un fichier « augmenté » en supposant 20 PC clients.
""")
code(r"""
HKD = BRUT / "hkd"
hkd_reel = pd.read_csv(HKD / "DoH-CSVs" / "DoH-CSVs-48h" / "Total-48h.csv")
hkd_augmente = pd.read_csv(HKD / "Total-48h-Augmentation.csv")
cira_colonnes = list(pd.read_csv(CSV / "total" / "l2-benign.csv", nrows=1).columns)

var_hkd = [c for c in hkd_reel.columns if c not in prep.COLONNES_ID + ["Label"]]
display(pd.DataFrame({
    "Flux": [len(hkd_reel), len(hkd_augmente)],
    "Profils de flux distincts": [len(hkd_reel.drop_duplicates(var_hkd)), len(hkd_augmente.drop_duplicates(var_hkd))],
    "Mêmes colonnes que CIRA": [list(hkd_reel.columns) == cira_colonnes, list(hkd_augmente.columns) == cira_colonnes],
}, index=["Flux réels (48 h)", "Fichier augmenté (20 PC)"]))
print("Flux réels par outil :", hkd_reel["Label"].value_counts().to_dict())
print("Période de capture :", hkd_reel["TimeStamp"].min(), "->", hkd_reel["TimeStamp"].max())
""")
interp("A9a")
code(r"""
# Même chargement et même nettoyage que pour CIRA
hkd = prep.charger_hkd(HKD)
hkd, journal_hkd = prep.nettoyer(hkd)
display(journal_hkd)

# Même transformation, avec le scaler appris sur le train CIRA (pas de nouvel ajustement)
config_transfo = {"variables_finales": variables_finales,
                  "variables_log1p": [c for c in a_logger if c in variables_finales]}
X_hkd = prep.appliquer_transformation(hkd, config_transfo, scaler)
X_hkd = X_hkd.assign(label=hkd["label"].values, outil=hkd["outil"].values)
print("Valeurs manquantes ou infinies après transformation :", int((~np.isfinite(X_hkd[variables_finales])).sum().sum()))
print(X_hkd["outil"].value_counts().to_dict())
""")
md(r"""
### HKD ressemble-t-il au trafic de CIRA ?

On compare quelques variables entre le train CIRA (bénin et malveillant) et HKD, puis on mesure, comme en A.6, la distance de chaque flux à son plus proche voisin du train CIRA.
""")
code(r"""
train_brut = df[df["split_temporel"] == "train"]
groupes = {"CIRA bénin": train_brut[train_brut["label"] == 0], "CIRA malveillant": train_brut[train_brut["label"] == 1],
           **{f"HKD {o}": hkd[hkd["outil"] == o] for o in ["dnstt", "tcp-over-dns", "tuns"]}}
cles = ["Duration", "FlowBytesSent", "FlowSentRate", "PacketLengthMean", "PacketTimeMedian", "ResponseTimeTimeMedian"]
display(pd.DataFrame({nom: g[cles].median() for nom, g in groupes.items()}).T.round(3))

fig, axes = plt.subplots(1, 3, figsize=(15, 3.8))
for ax, c in zip(axes, ["Duration", "FlowBytesSent", "PacketLengthMean"]):
    donnees = [np.log1p(g[c]) if c != "Duration" else g[c] for g in groupes.values()]
    ax.boxplot(donnees, showfliers=False)
    ax.set_xticks(range(1, len(groupes) + 1), list(groupes), rotation=30, ha="right", fontsize=8)
    ax.set_title(c if c == "Duration" else f"log1p({c})")
plt.suptitle("Quelques variables : CIRA (train) contre HKD")
plt.tight_layout(); sauver("cira_contre_hkd"); plt.show()

voisins_cira = NearestNeighbors(n_neighbors=1).fit(jeux["train"][variables_finales])
d_test = voisins_cira.kneighbors(jeux["test"][variables_finales].sample(n=3000, random_state=GRAINE))[0].ravel()
d_hkd = {o: voisins_cira.kneighbors(X_hkd.loc[X_hkd["outil"] == o, variables_finales])[0].ravel()
         for o in ["dnstt", "tcp-over-dns", "tuns"]}
pd.DataFrame({nom: {"Médiane": np.median(d), "Part < 0,2": (d < 0.2).mean(), "Part > 1": (d > 1).mean()}
              for nom, d in {"Test CIRA (temporel)": d_test, **{f"HKD {o}": d for o, d in d_hkd.items()}}.items()}).T.round(3)
""")
interp("A9b")
code(r"""
X_hkd.to_parquet(TRAITE / "hkd_test.parquet", index=False)
hkd[variables + ["TimeStamp", "Label", "label", "outil"]].to_parquet(TRAITE / "hkd_propre.parquet", index=False)
print("hkd_test.parquet :", len(X_hkd), "flux |", "hkd_propre.parquet :", len(hkd), "flux")
""")

# ───────────────────────── A.10 ─────────────────────────
md(r"""
## A.10 Sauvegarde

| Fichier | Contenu |
|---|---|
| `l2_propre.parquet` | Toutes les lignes nettoyées, variables brutes (non transformées), étiquettes, horodatage et les deux découpages : pour refaire n'importe quelle transformation |
| `l2_train.parquet`, `l2_val.parquet`, `l2_test.parquet` | Découpage temporel, variables finales transformées (log1p + standardisation), prêtes pour les modèles |
| `hkd_test.parquet` | Jeu externe HKD (sauvegardé en A.9), transformé avec le scaler du train CIRA |
| `hkd_propre.parquet` | HKD nettoyé, variables brutes |
| `models/scaler_l2.joblib` | Le scaler appris sur le train, à réappliquer aux nouvelles données |
| `data/processed/config_l2.json` | Variables finales, variables en log, variables retirées, méthode d'équilibrage retenue |

L'équilibrage n'est **pas** appliqué aux fichiers sauvegardés : il se fait sur le train au moment de l'entraînement, pour que la validation et le test gardent leur répartition réelle.
""")
code(r"""
colonnes_propres = variables + ["TimeStamp", "Label", "label", "outil", "split_temporel", "split_aleatoire"]
df[colonnes_propres].to_parquet(TRAITE / "l2_propre.parquet", index=False)
for partie, X in jeux.items():
    X.to_parquet(TRAITE / f"l2_{partie}.parquet", index=False)
joblib.dump(scaler, MODELES / "scaler_l2.joblib")

config = {"variables_finales": variables_finales,
          "variables_log1p": [c for c in a_logger if c in variables_finales], "variables_retirees_redondance": a_retirer,
          "identifiants_exclus": prep.COLONNES_ID, "decoupage_principal": "split_temporel (70/15/15 par classe et outil)",
          "equilibrage_retenu": tableau_eq["MCC"].idxmax(),
          "equilibrage_critere": "meilleur MCC sur la validation (A.7), à reconfirmer avec les modèles finaux",
          "graine": GRAINE}
(TRAITE / "config_l2.json").write_text(json.dumps(config, indent=2, ensure_ascii=False), encoding="utf-8")

pd.DataFrame({"Fichier": [p.name for p in sorted(TRAITE.glob("l2_*.parquet"))],
              "Lignes": [len(pd.read_parquet(p)) for p in sorted(TRAITE.glob("l2_*.parquet"))],
              "Taille (Mo)": [round(p.stat().st_size / 1e6, 1) for p in sorted(TRAITE.glob("l2_*.parquet"))]})
""")
md(r"""
### Vérifications finales (checklist A.11)
""")
code(r"""
controles = {
    "Aucune valeur manquante ou infinie": all(np.isfinite(X[variables_finales]).all().all() for X in jeux.values()),
    "Aucun identifiant dans les variables": not set(variables_finales) & set(prep.COLONNES_ID),
    "Aucun code -1 / -10 restant": not df[variables].isin([-1, -10]).any().any(),
    "Train, validation et test disjoints": len(set(jeux["train"].index) & set(jeux["test"].index)) == 0
                                          and len(set(jeux["train"].index) & set(jeux["val"].index)) == 0,
    "Les deux classes présentes dans chaque jeu": all(X["label"].nunique() == 2 for X in jeux.values()),
    "Validation et test non rééquilibrés": abs(jeux["test"]["label"].mean() - df["label"].mean()) < 0.05,
    "HKD préparé avec le scaler CIRA, sans valeur manquante": bool(np.isfinite(X_hkd[variables_finales]).all().all()),
    "HKD absent de l'entraînement": len(jeux["train"]) == (df["split_temporel"] == "train").sum(),
}
for nom, ok in controles.items():
    print("✅" if ok else "❌", nom)
""")
interp("A10")

# ───────────────────────── Annexe niveau 1 ─────────────────────────
md(r"""
## Annexe — Préparation du niveau 1 (DoH contre HTTPS non-DoH)

Même démarche, appliquée à `l1-doh.csv` et `l1-nondoh.csv`. Les transformations (log, standardisation) seront faites au moment de la modélisation, avec les mêmes fonctions.
""")
code(r"""
df1_brut = prep.charger_niveau1(CSV)
print("Dimensions :", df1_brut.shape)
print(df1_brut["Label"].value_counts())
t1 = pd.to_datetime(df1_brut["TimeStamp"])
display(df1_brut.assign(t=t1).groupby("Label")["t"].agg(["min", "max"]))

df1, journal1 = prep.nettoyer(df1_brut)
display(journal1)
df1["split_temporel"] = prep.decoupage_temporel(df1, groupes=["label"])
df1["split_aleatoire"] = prep.decoupage_aleatoire(df1, strate=df1["label"])
display(pd.crosstab(df1["Label"], df1["split_temporel"])[["train", "val", "test"]])

variables1 = prep.colonnes_variables(df1)
df1[variables1 + ["TimeStamp", "Label", "label", "split_temporel", "split_aleatoire"]].to_parquet(
    TRAITE / "l1_propre.parquet", index=False)
print("l1_propre.parquet :", len(df1), "lignes")
""")
interp("L1")

nb = nbf.v4.new_notebook()
nb["cells"] = C
nb["metadata"]["kernelspec"] = {"name": "projetdoh", "display_name": "Python (projet DoH)", "language": "python"}
nbf.write(nb, sys.argv[1])
print("cellules :", len(C))
