# Projet — Détection de DNS tunneling / DoH malveillant

**Équipe :** Lahrouf Hiba · Chaira Hajar · Laasri Mahmoud · Nacir Yassir
**Dataset principal :** CIRA-CIC-DoHBrw-2020
**Dataset de test complémentaire :** DoH-Tunnel-Traffic-HKD

> Ce document est le plan de travail du projet. La **partie A (dataset)** est détaillée étape par étape ; les parties suivantes sont des grandes lignes, à détailler au moment de les commencer.
> Les valeurs marquées *(à vérifier)* viennent de la documentation ou des articles et seront confirmées au chargement des fichiers.
>
> **Mise à jour du 20 décembre 2026.** La partie A a été corrigée (notebook 02) et les parties C et D réalisées en première version (notebook 03). Une nouvelle partie s'ajoute : le **test en machines virtuelles**, décrit dans `PROTOCOLE_VM.md`.

---

## Sommaire

- [0. Problématique et objectifs](#0-problématique-et-objectifs)
- [A. Dataset : de la donnée brute aux jeux prêts à l'emploi](#a-dataset--de-la-donnée-brute-aux-jeux-prêts-à-lemploi)
  - [A.1 Récupération des données](#a1-récupération-des-données)
  - [A.2 Comprendre la structure](#a2-comprendre-la-structure)
  - [A.3 Nettoyage](#a3-nettoyage)
  - [A.4 Suppression des fuites d'information](#a4-suppression-des-fuites-dinformation)
  - [A.5 Définition des étiquettes](#a5-définition-des-étiquettes)
  - [A.6 Découpage train / validation / test](#a6-découpage-train--validation--test)
  - [A.7 Équilibrage des classes](#a7-équilibrage-des-classes)
  - [A.8 Transformation et sélection des variables](#a8-transformation-et-sélection-des-variables)
  - [A.9 Préparation du jeu de test externe HKD](#a9-préparation-du-jeu-de-test-externe-hkd)
  - [A.10 Sauvegarde et fiche du dataset](#a10-sauvegarde-et-fiche-du-dataset)
  - [A.11 Checklist de fin de partie A](#a11-checklist-de-fin-de-partie-a)
- [B. Analyse exploratoire (EDA)](#b-analyse-exploratoire-eda)
- [C. Modèles](#c-modèles)
- [D. Évaluation](#d-évaluation)
- [E. Explicabilité et robustesse](#e-explicabilité-et-robustesse)
- [F. Livrables](#f-livrables)
- [G. Organisation de l'équipe](#g-organisation-de-léquipe)
- [H. Arborescence du projet](#h-arborescence-du-projet)
- [Références](#références)

---

## 0. Problématique et objectifs

Le **DNS over HTTPS (DoH)** chiffre les requêtes DNS dans du HTTPS. Il protège la vie privée, mais un attaquant peut aussi l'utiliser pour faire passer un **tunnel DNS** (exfiltration de données, canal de commande d'un malware) que les outils classiques d'inspection DNS ne voient plus.

**Question du projet :** peut-on reconnaître un tunnel DNS caché dans du trafic DoH chiffré, uniquement à partir des statistiques des flux (tailles, durées, rythmes des paquets) ?

**Objectifs :**
1. **Niveau 1** : distinguer le trafic DoH du trafic HTTPS ordinaire.
2. **Niveau 2** : distinguer le DoH bénin du DoH malveillant (tunnel).
3. **Généralisation** : vérifier si un modèle entraîné sur 3 outils de tunneling détecte des outils qu'il n'a jamais vus.
4. Comparer des modèles de **ML classique** et de **deep learning**, et expliquer leurs décisions.

---

## A. Dataset : de la donnée brute aux jeux prêts à l'emploi

### A.1 Récupération des données

| Source | Contenu | Utilisation |
|---|---|---|
| **CIRA-CIC-DoHBrw-2020** ([UNB](https://www.unb.ca/cic/datasets/dohbrw-2020.html)) | CSV de caractéristiques calculées par DoHMeter + PCAP bruts | Entraînement, validation, test principal |
| **DoH-Tunnel-Traffic-HKD** ([Hokkaido University](https://eprints.lib.hokudai.ac.jp/dspace/handle/2115/88092)) | Trafic de 3 outils de tunneling absents de CIRA (dnstt, tcp-over-dns, tuns), sans trafic bénin | Test de généralisation uniquement |

**Tâches :**
- [ ] Télécharger les 4 CSV de CIRA *(à vérifier)* : `l1-doh.csv`, `l1-nondoh.csv`, `l2-benign.csv`, `l2-malicious.csv`.
- [ ] Télécharger les PCAP seulement si nécessaire (étiquette par outil, modèles séquentiels en partie C).
- [ ] Télécharger HKD et vérifier son format : CSV avec les **mêmes variables** que CIRA, ou seulement des PCAP ? (voir A.9).
- [ ] Ranger les fichiers bruts dans `data/raw/` sans jamais les modifier.
- [ ] Noter dans la fiche du dataset (A.10) la date de téléchargement, l'URL et la taille de chaque fichier.

**Ordre de grandeur attendu** *(à vérifier)* :

| Niveau | Classe | Flux |
|---|---|---|
| 1 | Non-DoH (HTTPS) | ≈ 897 000 |
| 1 | DoH | ≈ 270 000 |
| 2 | DoH bénin | ≈ 20 000 |
| 2 | DoH malveillant | ≈ 250 000 |

### A.2 Comprendre la structure

- [ ] Charger chaque CSV, afficher dimensions, types, premières lignes.
- [ ] Lister les colonnes et les classer :
  - **identifiants** : `SourceIP`, `DestinationIP`, `SourcePort`, `DestinationPort`, `TimeStamp` *(noms à vérifier)* ;
  - **caractéristiques statistiques du flux** (≈ 28) : durée, octets envoyés et reçus, débits, statistiques des tailles de paquets (moyenne, médiane, mode, variance, écart-type, asymétrie…), statistiques des instants des paquets (mesurés depuis le début du flux) et des temps de réponse ;
  - **étiquette** : `Label`.
- [ ] Vérifier que les CSV de niveau 1 et de niveau 2 ont les mêmes colonnes et peuvent être assemblés.
- [ ] Vérifier si les CSV indiquent **quel outil** a produit chaque flux malveillant (sinon, voir A.5).
- [ ] Rédiger un tableau « colonne → signification → unité » pour le rapport.

### A.3 Nettoyage

| Problème | Vérification | Traitement prévu |
|---|---|---|
| Valeurs manquantes (NaN) | `isnull().sum()` par colonne | Certaines statistiques ne sont pas calculables sur des flux de 1 ou 2 paquets. Si peu de lignes : supprimer. Si une colonne entière : comprendre pourquoi avant de décider. |
| Valeurs infinies | `np.isinf` | Les remplacer par NaN puis les traiter comme ci-dessus. |
| Doublons exacts | `duplicated()` sur les variables (hors identifiants) | Supprimer, et compter combien par classe : ils biaisent l'évaluation. |
| Colonnes constantes | `nunique() == 1` | Supprimer. |
| Valeurs négatives impossibles | `describe()` (durées, tailles) | Enquêter : erreur d'extraction ou de signe. |
| Types incorrects | `dtypes` | Convertir les nombres lus comme texte, normaliser les noms de colonnes (espaces). |
| Étiquettes incohérentes | `value_counts()` de `Label` | Uniformiser l'écriture des classes. |

- [ ] Tenir un **journal de nettoyage** : nombre de lignes avant et après chaque étape, par classe. Il ira tel quel dans le rapport.

### A.4 Suppression des fuites d'information

C'est l'étape la plus importante. Dans un dataset de laboratoire, certaines colonnes permettent de reconnaître la classe **sans rien comprendre au trafic** (comme la variable `a_http` du TP sur les URLs, qui révélait comment les données avaient été collectées).

- [ ] **Supprimer les adresses IP** : les machines du laboratoire et les serveurs DoH utilisés sont différents d'une capture à l'autre ; le modèle apprendrait « telle IP = attaque ».
- [ ] **Supprimer les ports** : le port source est aléatoire, et le port destination vaut 443 pour tout le trafic DoH.
- [ ] **Supprimer l'horodatage** : bénin et malveillant ont été capturés à des moments différents.
- [ ] **Test de contrôle** : entraîner un Random Forest **uniquement** sur les colonnes supprimées. S'il obtient un score élevé, cela confirme qu'elles constituaient une fuite, et c'est un résultat à présenter.
- [ ] Après le premier modèle, regarder l'importance des variables : une variable qui domine anormalement doit être examinée (fuite cachée ?).

### A.5 Définition des étiquettes

| Tâche | Classes | Source |
|---|---|---|
| Niveau 1 | 0 = non-DoH, 1 = DoH | fichiers `l1-*` |
| Niveau 2 (principal) | 0 = DoH bénin, 1 = DoH malveillant | fichiers `l2-*` |
| Par outil (optionnel) | dns2tcp, DNSCat2, Iodine | colonne dédiée si elle existe, sinon dossiers des PCAP *(à vérifier)* |
| Généralisation | 0 = bénin, 1 = malveillant (outils inconnus) | HKD |

- [ ] Créer une colonne `label` numérique et garder le nom de la classe dans une autre colonne pour les graphiques.
- [ ] Si l'étiquette par outil est disponible, la conserver : elle est indispensable pour le test « leave-one-tool-out » (partie D).

### A.6 Découpage train / validation / test

Règle d'or : **le découpage se fait avant tout équilibrage, toute standardisation et toute sélection de variables.** Le test ne sert qu'une seule fois, à la fin.

- [ ] **Découpage stratifié** 70 % train / 15 % validation / 15 % test, avec une graine fixe (`random_state=42`).
- [ ] **Risque de flux quasi identiques** : un même tunnel produit des centaines de flux très proches. Si certains tombent dans le train et d'autres dans le test, le score sera surestimé.
  - [ ] Vérifier s'il existe une notion de session ou de capture (fichier PCAP d'origine, couple IP source / serveur, plage horaire).
  - [ ] Si oui, faire un **découpage par groupe** (`GroupShuffleSplit`) pour qu'une même session reste d'un seul côté.
  - [ ] Sinon, comparer découpage aléatoire et découpage **chronologique** (début des captures en train, fin en test) et discuter l'écart.
- [ ] Vérifier les proportions de chaque classe dans les trois parties.
- [ ] **HKD n'est jamais utilisé pour l'entraînement** : c'est un test externe.

### A.7 Équilibrage des classes

Le niveau 2 est déséquilibré **à l'envers** de la réalité : environ **92 % de malveillant** pour 8 % de bénin. Un modèle qui répond toujours « malveillant » aurait déjà 92 % d'accuracy.

| Méthode | Principe | Avantage | Risque |
|---|---|---|---|
| **Pondération des classes** (`class_weight`) | Les erreurs sur la classe rare coûtent plus cher | Aucune donnée inventée ni perdue | Peut nécessiter un réglage du seuil |
| **Sous-échantillonnage** du malveillant | On garde autant de malveillant que de bénin | Rapide, données réelles | On jette ≈ 90 % du malveillant |
| **SMOTE** | Création d'exemples bénins synthétiques | Plus de bénin | Exemples artificiels ; **uniquement sur le train** |

- [ ] Méthode de référence : **pondération des classes**.
- [ ] Comparer avec sous-échantillonnage et SMOTE sur la **validation**, et garder la meilleure.
- [ ] **Interdit** : équilibrer avant le découpage, ou équilibrer la validation et le test. Ils doivent garder la répartition réelle des données.
- [ ] Ne pas utiliser la version BCCC du dataset : son équilibre vient d'exemples SMOTE ajoutés à l'ensemble du jeu.
- [ ] Métriques adaptées au déséquilibre : **F1, rappel, précision, PR-AUC, MCC**, matrice de confusion. Jamais l'accuracy seule.

### A.8 Transformation et sélection des variables

- [ ] Étudier l'asymétrie de chaque variable (`skew`) ; appliquer `log1p` aux volumes, durées et débits très asymétriques.
- [ ] **Standardiser** (`StandardScaler`) en apprenant sur le **train uniquement**, puis appliquer à la validation, au test et à HKD. Essayer aussi `RobustScaler` si les valeurs extrêmes sont nombreuses.
- [ ] Supprimer les variables **redondantes** : paires avec une corrélation supérieure à 0,95 (garder la plus interprétable).
- [ ] Les arbres (Random Forest, XGBoost) n'ont pas besoin de standardisation : garder une version non standardisée pour eux.
- [ ] Sauvegarder le scaler avec `joblib` pour l'appliquer à l'identique aux nouvelles données.

### A.9 Préparation du jeu de test externe HKD

Pour tester un modèle entraîné sur CIRA, HKD doit avoir **exactement les mêmes variables, calculées de la même façon**.

- [x] HKD fournit des CSV DoHLyzer avec exactement les mêmes colonnes que CIRA : mêmes étapes A.3, A.4 et A.8 appliquées, avec le scaler appris sur CIRA.
- [x] Fichier augmenté (×20 copies) écarté : seuls les 5 258 flux réels sont utilisés.
- [x] HKD ne contient **que les 3 outils jamais vus** (dnstt, tcp-over-dns, tuns) et aucun trafic bénin : il mesure le taux de détection des outils inconnus.
- [x] Distributions comparées : HKD est très éloigné de CIRA (autre laboratoire, 2021), à mentionner dans l'évaluation.

### A.10 Sauvegarde et fiche du dataset

- [ ] Sauvegarder les jeux finaux dans `data/processed/` au format **Parquet** (plus rapide et plus léger que le CSV) :
  `l2_train`, `l2_val`, `l2_test`, `l2_propre`, `l1_propre`, `hkd_test`, `hkd_propre`.
- [ ] Écrire tout le pipeline dans des **fonctions réutilisables** (`src/preparation.py`) : le même code doit produire les mêmes fichiers.
- [ ] Rédiger `data/FICHE_DATASET.md` :
  - sources, dates, tailles ;
  - journal de nettoyage (lignes supprimées à chaque étape, par classe) ;
  - colonnes supprimées et pourquoi ;
  - répartition des classes dans chaque jeu ;
  - limites connues du dataset.

### A.11 Checklist de fin de partie A

- [ ] Aucun NaN ni infini dans les jeux finaux.
- [ ] Aucune colonne IP, port ou horodatage dans les variables.
- [ ] Le test de contrôle sur les identifiants (A.4) est fait et documenté.
- [ ] Le découpage a été fait avant équilibrage et standardisation.
- [ ] Le scaler a été appris sur le train seulement.
- [ ] Validation et test gardent leur répartition de classes réelle.
- [ ] HKD est préparé avec le même pipeline et n'a servi à aucun entraînement.
- [ ] La fiche du dataset est complète.

---

## B. Analyse exploratoire (EDA)

- Répartition des classes à chaque niveau, avant et après nettoyage.
- Distributions des principales variables par classe (histogrammes en échelle log, boîtes à moustaches).
- Matrice de corrélation et paires redondantes.
- Projection 2D (PCA, éventuellement t-SNE) colorée par classe et par outil.
- Comparaison des trois outils de tunneling : se distinguent-ils facilement ?
- Comparaison CIRA / HKD sur les variables clés.

## C. Modèles

| Famille | Modèles | Rôle |
|---|---|---|
| Référence simple | Régression logistique | Plancher de performance |
| ML classique | Random Forest, XGBoost ou LightGBM | Référence forte sur données tabulaires |
| Deep learning tabulaire | MLP | Comparaison directe avec le ML classique |
| Deep learning séquentiel (optionnel) | CNN 1D ou LSTM sur les séquences de paquets (tailles, intervalles) extraites des PCAP | Exploiter l'ordre des paquets |
| Non supervisé (optionnel) | Autoencodeur ou Isolation Forest entraîné sur le DoH bénin | Détecter des tunnels inconnus sans étiquette d'attaque |

- Réglage des hyperparamètres sur la **validation** (recherche aléatoire ou Optuna), un modèle à la fois.
- Choix du seuil de décision selon le coût des erreurs (fausse alerte contre tunnel manqué).

## D. Évaluation

1. **Test CIRA** : métriques de A.7, matrices de confusion, courbes précision-rappel.
2. **Leave-one-tool-out** : entraîner sur 2 outils, tester sur le 3ᵉ (si l'étiquette par outil est disponible).
3. **Test externe HKD** : taux de détection sur les 3 outils jamais vus (dnstt, tcp-over-dns, tuns). C'est le résultat central du projet ; il faudra distinguer l'effet des outils nouveaux de celui du changement d'environnement de capture.
4. **Temps** : durée d'entraînement et de prédiction par flux (utilisable en temps réel ?).
5. Plusieurs graines ou validation croisée pour vérifier que les écarts entre modèles sont réels.

## E. Explicabilité et robustesse

- Importance des variables (Random Forest) et **SHAP** pour le meilleur modèle.
- Analyse des erreurs : quels flux bénins sont pris pour des tunnels, et l'inverse ?
- Robustesse : effet d'un débit de tunnel plus lent ou de tailles de paquets modifiées (un attaquant qui cherche à se cacher).

## F. Livrables

- Notebooks exécutés et commentés (un par partie).
- Code réutilisable dans `src/`.
- Rapport écrit : contexte, données, méthode, résultats, limites.
- Présentation orale (diapositives).
- Fiche du dataset et journal de nettoyage.

## G. Organisation de l'équipe

Répartition proposée, à adapter :

| Partie | Responsable principal | Relecture |
|---|---|---|
| A. Dataset CIRA (A.1 à A.8, A.10) | *à définir* | *à définir* |
| A.9 Dataset HKD | *à définir* | *à définir* |
| B. EDA | *à définir* | *à définir* |
| C. ML classique | *à définir* | *à définir* |
| C. Deep learning | *à définir* | *à définir* |
| D/E. Évaluation et explicabilité | *à définir* | *à définir* |
| F. Rapport et présentation | toute l'équipe | toute l'équipe |

Chaque partie est relue par une autre personne avant d'être considérée comme terminée.

## H. Arborescence du projet

```
project/
├── PLAN_PROJET.md
├── data/
│   ├── raw/                 # fichiers téléchargés, jamais modifiés
│   ├── processed/           # jeux finaux (Parquet)
│   └── FICHE_DATASET.md
├── notebooks/
│   ├── 01_dataset_preparation.ipynb
│   ├── 02_eda.ipynb
│   ├── 03_modeles_ml.ipynb
│   ├── 04_modeles_dl.ipynb
│   └── 05_evaluation_generalisation.ipynb
├── src/
│   ├── preparation.py
│   ├── modeles.py
│   └── evaluation.py
├── models/                  # modèles et scalers sauvegardés
├── figures/
└── rapport/
```

---

## Références

- MontazeriShatoori, M., Davidson, L., Kaur, G., Lashkari, A. H. (2020). *Detection of DoH Tunnels using Time-series Classification of Encrypted Traffic*. IEEE CyberSciTech. — article du dataset CIRA-CIC-DoHBrw-2020.
- Page du dataset : <https://www.unb.ca/cic/datasets/dohbrw-2020.html>
- Mitsuhashi, R., Jin, Y., Iida, K., Shinagawa, T., Takai, Y. (2022). *Malicious DNS Tunnel Tool Recognition using Persistent DoH Traffic Analysis*. IEEE Transactions on Network and Service Management. — article du dataset DoH-Tunnel-Traffic-HKD.
- Version BCCC et limites de la version d'origine : <https://yorku.ca/research/bccc/2024/02/21/new-dataset-alert-bccc-cira-cic-dohbrw-2020>
- Détection d'exfiltration DoH résistante à l'évasion : <https://arxiv.org/pdf/2512.20423>
- Collection de datasets DoH (Data in Brief, 2022) : <https://www.ncbi.nlm.nih.gov/pmc/articles/PMC9168479/>
