# Gap analysis — Projet DNS tunneling / DoH malveillant

**Date :** 23 novembre 2026
**Périmètre :** tout le projet (`project/`) : plan, partie A réalisée (notebook 01, `src/preparation.py`, fiche du dataset, données préparées) et préparation des parties B à H.
**Références :** `PLAN_PROJET.md` et les bonnes pratiques d'un projet de ML en cybersécurité.

> **Suivi au 20 décembre 2026**
>
> | Écart | État |
> |---|---|
> | G1 artefact des 2 octets | **Corrigé.** Prouvé par les tailles d'ACK, sans télécharger les PCAP CIRA (notebook 02) |
> | G2 découpage du niveau 1 | **Corrigé** |
> | G3 dérive dans le temps | **Expliqué et corrigé** : c'était un changement de navigateur (Firefox puis Chrome) |
> | G4 généralisation | **Remesurée** : tcp-over-dns détecté, dnstt et tuns en partie ; pas de bénin hors CIRA, ce sera le rôle des VM |
> | G5 effet de `Duration` | **Mesuré** (jeu `sans_os_ni_coupure`, notebook 03) |
> | G6 équilibrage | Sous-échantillonnage par outil ; pas de nouvelle comparaison |
> | R2, R3, R5 | **Faits** : `requirements.txt`, `README.md`, `tests/` |
> | S2 métrique et seuil | **Fixés** : MCC de validation, 1 % de fausses alertes |
> | R1 git, D1 rôles, D2 calendrier, D3 citation DoHMeter, D4 rapport, G7 découpage par capture | À faire |

---

## 1. Résumé

La partie A est techniquement complète : données vérifiées, nettoyage documenté, fuites par les identifiants écartées, découpages sauvegardés, jeu externe HKD préparé. Mais les contrôles faits pour cette analyse révèlent **trois problèmes de fond**, invisibles dans les scores actuels :

1. **Une seule variable, `PacketLengthMode`, sépare parfaitement les classes** (AUC 1,000 sur la validation). La raison la plus probable est un **artefact de capture** (en-tête réseau de 2 octets de plus côté malveillant), pas le comportement des tunnels.
2. **Le découpage temporel du niveau 1 est faussé** : le DoH du test et de la validation n'est composé que de flux malveillants.
3. **Le modèle reconnaît le laboratoire CIRA, pas les tunnels** : il retrouve à 98-99 % un outil CIRA qu'il n'a jamais vu, mais ne détecte **aucun** flux HKD (0 à 0,3 %).

À cela s'ajoutent des manques de reproductibilité (pas de git, de README ni de `requirements.txt`) qui gêneront le travail à quatre.

> Les chiffres ci-dessous viennent de contrôles rapides (HistGradientBoosting par défaut, sans équilibrage). Ils servent à repérer les problèmes, pas à évaluer le modèle final.

---

## 2. Ce qui est solide

- Intégrité des téléchargements vérifiée (MD5 des 3 archives CIRA).
- Fuites par les identifiants démontrées puis écartées (horodatage seul : exactitude équilibrée 1,000).
- Traitement justifié des codes DoHMeter : les -10 correspondent à 100 % à un écart-type nul.
- Fichier HKD augmenté (×20 copies) repéré et écarté.
- Découpage, équilibrage et standardisation faits dans le bon ordre, scaler appris sur le train uniquement.
- Journal de nettoyage et fiche du dataset complets, code réutilisable dans `src/`.

---

## 3. Écarts détaillés

Gravité : 🔴 bloquant (fausse les résultats) · 🟠 important · 🟢 amélioration.

### 3.1 Données et méthode

| # | Gravité | Constat (avec preuve) | Action recommandée | Effort |
|---|---|---|---|---|
| G1 | 🔴 | **Variable raccourci `PacketLengthMode`.** Un modèle sur cette seule variable obtient une AUC de **1,000** sur la validation (`PacketLengthMedian` : 0,995). Le mode vaut **68** pour 96 % des flux dns2tcp et 70 à 74 % des flux dnscat2 et iodine, contre **66** pour 51 % du bénin. Or **100 % des flux HKD** ont un mode de 66, et leurs PCAP sont en **Ethernet** (en-tête de 14 octets). 68 − 66 = 2 octets, soit exactement la différence avec un en-tête « Linux cooked » (16 octets). Hypothèse : le malveillant CIRA a été capturé avec un autre type d'interface, ce qui ajoute 2 octets à **chaque** paquet. Sans mode ni médiane, l'erreur sur le bénin du test passe de 7 % à **62 %**. | 1) **Vérifier** le type d'en-tête sur une capture CIRA malveillante et une bénigne (télécharger une petite PCAP du CIC). 2) Si c'est confirmé, corriger les variables de position des tailles (moyenne, médiane, mode : −2 octets côté malveillant) **ou** les retirer, et comparer les deux options. 3) Refaire A.7 et A.8, puis documenter dans la fiche. | Moyen |
| G2 | 🔴 | **Niveau 1 : découpage temporel faussé.** Le DoH a été trié par date sans distinguer bénin et malveillant : le DoH de la validation (40 250 flux) et du test (40 251) est **100 % malveillant** (mars-avril 2020), et tout le DoH bénin est dans le train. | Découper le niveau 1 par groupe (classe × origine bénin/malveillant × outil), comme le niveau 2. | Faible |
| G3 | 🟠 | **Dérive dans le temps.** Le même modèle passe d'un MCC de 0,99 sur la validation à un F1 macro de **0,915** (MCC 0,834) sur le test temporel : 7,2 % du bénin et 3,1 % du dns2tcp sont mal classés. Avec le découpage aléatoire, le score est de 0,9999. Le bénin du test (12-14 janvier) est séparé du train (9-20 décembre) par plus de 3 semaines. | Sélectionner les modèles par validation croisée temporelle (plusieurs blocs de temps), et toujours présenter les deux découpages côte à côte. | Moyen |
| G4 | 🟠 | **Généralisation hors du laboratoire.** Leave-one-tool-out dans CIRA : rappel de 97,8 à 99,8 % sur l'outil exclu. Sur HKD : **0 % (dnstt), 0,3 % (tcp-over-dns), 0 % (tuns)**. Le modèle a appris l'environnement de capture de CIRA, ce qui est cohérent avec G1 (HKD a le mode 66 du bénin). | Après G1, refaire ce test : c'est le résultat central du projet. HKD n'ayant pas de bénin, envisager d'ajouter du DoH bénin d'un autre environnement (collection DoH tchèque, Data in Brief 2022) pour mesurer aussi les fausses alertes hors CIRA. | Moyen |
| G5 | 🟠 | **`Duration` reflète en partie l'extracteur.** Les flux sont coupés vers 120 s : 55 à 58 % des flux dnscat2 et iodine, et 90 à 94 % des flux HKD tcp-over-dns et tuns, durent entre 115 et 125 s. Le bénin, lui, est court (39 % de moins d'une seconde). | Mesurer l'importance de `Duration` et tester un modèle sans elle ; l'expliquer dans le rapport. | Faible |
| G6 | 🟠 | **Choix de l'équilibrage fragile.** Il repose sur un seul modèle et une seule validation, avec des écarts inférieurs à 0,01 de MCC, alors que G3 montre des écarts bien plus grands entre périodes. | Considérer le sous-échantillonnage comme provisoire ; refaire la comparaison avec la validation croisée temporelle de G3. | Faible |
| G7 | 🟢 | Les fichiers `Separate/` (un CSV par capture) ne sont pas utilisés. Le découpage temporel garde la plupart des captures entières, mais pas toutes aux frontières. | Optionnel : découper par capture pour supprimer totalement les quasi-doublons entre jeux. | Moyen |
| G8 | 🟢 | Le niveau 1 n'a ni transformation, ni scaler, ni fichier de configuration, contrairement au niveau 2. | Appliquer A.8 au niveau 1 après G2. | Faible |

### 3.2 Reproductibilité et travail en équipe

| # | Gravité | Constat | Action recommandée | Effort |
|---|---|---|---|---|
| R1 | 🟠 | **Pas de suivi de versions** : `project/` n'est pas un dépôt git, alors que 4 personnes vont y travailler. | Créer un dépôt git (GitHub privé), avec un `.gitignore` qui exclut `data/raw/` (3,4 Go), `data/processed/`, `.venv/` et `models/`. | Faible |
| R2 | 🟠 | **Pas de `requirements.txt`** : les versions utilisées (pandas 3.1.1, scikit-learn 1.9.1, numpy 2.5.5, imbalanced-learn 0.14.2, pyarrow 26.0.1…) ne sont notées nulle part. | Générer `requirements.txt` avec les versions exactes. | Faible |
| R3 | 🟠 | **Pas de README** : rien n'explique comment obtenir les données (formulaire CIC pour CIRA, lien direct pour HKD), créer l'environnement et lancer les notebooks. | Écrire un README court : installation, téléchargement, ordre d'exécution. | Faible |
| R4 | 🟢 | Le notebook 01 est **généré** par `build_01_preparation.py` et `textes_01_preparation.py` : une modification faite directement dans le notebook sera écrasée à la reconstruction. | Documenter cette règle dans le README, ou abandonner la génération une fois la partie A figée. | Faible |
| R5 | 🟢 | Aucun test automatique pour `src/preparation.py`. | Ajouter quelques tests simples : règle des -10, exclusion du fichier augmenté, absence d'identifiants dans les variables. | Moyen |

### 3.3 Préparation du rendu

| # | Gravité | Constat | Action recommandée | Effort |
|---|---|---|---|---|
| D1 | 🟠 | **Répartition de l'équipe vide** : les 6 lignes de la section G du plan sont « à définir ». | Attribuer un responsable et un relecteur à chaque partie. | Faible |
| D2 | 🟠 | **Aucun calendrier** : le plan ne contient ni échéance ni date de rendu. | Ajouter les dates de rendu et de soutenance, puis un jalon par partie. | Faible |
| D3 | 🟢 | Citation incomplète : la page du CIC demande de citer aussi l'outil **DoHMeter**, absent des références de la fiche. | Ajouter DoHMeter / DoHLyzer aux citations. | Faible |
| D4 | 🟢 | Pas encore de squelette de rapport. | Créer `rapport/` avec le plan des sections ; la fiche du dataset fournit déjà la partie Données. | Faible |

### 3.4 Suite du projet (parties B à H)

| # | Gravité | Constat | Action recommandée | Effort |
|---|---|---|---|---|
| S1 | 🟠 | La partie B (EDA) ne prévoit pas d'étudier les artefacts de capture. | Ajouter à l'EDA l'analyse de G1 et G5 (distributions par outil et par jeu de données). | Faible |
| S2 | 🟠 | Aucune **métrique principale** ni **point de fonctionnement** n'est fixé. | Choisir une métrique principale (MCC ou PR-AUC bénin) et un taux de fausses alertes cible pour régler le seuil. | Faible |
| S3 | 🟢 | Les modèles séquentiels (CNN 1D, LSTM sur les paquets) nécessitent les **PCAP CIRA**, non téléchargés et volumineux. | Décider tôt si cette option est gardée ; sinon la retirer du plan. | Faible |

---

## 4. Actions prioritaires

| Ordre | Action | Écarts traités | Pourquoi en premier |
|---|---|---|---|
| 1 | Vérifier puis traiter l'artefact de taille des paquets | G1, G4 | Tous les résultats actuels en dépendent |
| 2 | Corriger le découpage du niveau 1 | G2 | Rapide, et le niveau 1 est faux en l'état |
| 3 | Mettre en place git, `.gitignore`, `requirements.txt` et README | R1, R2, R3 | Indispensable avant que l'équipe travaille en parallèle |
| 4 | Répartir les rôles et fixer le calendrier | D1, D2 | Débloque le travail des 4 membres |
| 5 | Définir le protocole d'évaluation : validation croisée temporelle, métrique principale, seuil | G3, G6, S2 | À fixer avant de comparer des modèles |
| 6 | Étudier l'effet de `Duration` | G5 | Deuxième artefact possible |
| 7 | Compléter les citations | D3 | Obligation de la licence du dataset |
| 8 | Décider de l'usage des PCAP | S3 | Conditionne une partie du plan C |

---

## 5. Points à confirmer

- **G1** repose sur une hypothèse forte mais non vérifiée côté CIRA : le type d'en-tête des PCAP CIRA n'a pas été lu, car ils n'ont pas été téléchargés. Les PCAP HKD, eux, sont bien en Ethernet.
- Les scores de la section 3 viennent d'un modèle par défaut, sans réglage ni équilibrage : ils indiquent des tendances, pas des performances finales.
