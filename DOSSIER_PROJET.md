# Dossier du projet — Détection de DNS tunneling / DoH malveillant

**Équipe :** Lahrouf Hiba · Chaira Hajar · Laasri Mahmoud · Nacir Yassir
**Sujet :** CIRA-CIC-DoHBrw-2020 — Détection de DNS tunneling / DoH malveillant
**Dernière mise à jour :** 20 décembre 2026

Ce document raconte **tout** le projet : ce que nous avons fait, **pourquoi** nous l'avons fait ainsi, et comment le tester dans des machines virtuelles. Les mots techniques sont expliqués dans le [glossaire](#glossaire) à la fin ; à la première rencontre, ils renvoient (↓) vers ce glossaire.

---

## Sommaire

1. [Le problème en une page](#1-le-problème-en-une-page)
2. [Les données utilisées](#2-les-données-utilisées)
3. [Partie A — Préparation des données](#3-partie-a--préparation-des-données)
4. [Les quatre pièges du dataset et leur correction](#4-les-quatre-pièges-du-dataset-et-leur-correction)
5. [Les variables (ce que le modèle regarde)](#5-les-variables-ce-que-le-modèle-regarde)
6. [Les modèles et leurs résultats](#6-les-modèles-et-leurs-résultats)
7. [Le test de généralisation](#7-le-test-de-généralisation)
8. [Le test en machines virtuelles](#8-le-test-en-machines-virtuelles)
9. [Installation du lab VM, pas à pas](#9-installation-du-lab-vm-pas-à-pas)
10. [Comment lancer un test](#10-comment-lancer-un-test)
11. [Problèmes rencontrés et solutions](#11-problèmes-rencontrés-et-solutions)
12. [Organisation des fichiers](#12-organisation-des-fichiers)
13. [Ce qui reste à faire](#13-ce-qui-reste-à-faire)
14. [Glossaire](#glossaire)

---

## 1. Le problème en une page

Le **DNS**(↓) sert à traduire un nom de site (`exemple.com`) en adresse IP. Normalement, ces requêtes circulent en clair. Le **DoH**(↓) (*DNS over HTTPS*) cache ces requêtes dans du trafic web chiffré (HTTPS, port 443) : personne sur le réseau ne voit quel site on consulte. C'est bon pour la vie privée.

Mais un attaquant peut détourner ce canal : au lieu de simples requêtes DNS, il fait passer **des données entières** (fichiers volés, commandes d'un logiciel malveillant) déguisées en requêtes DNS, le tout chiffré dans du DoH. C'est le **DNS tunneling**(↓). Les outils de sécurité classiques, qui lisaient le DNS en clair, ne voient plus rien.

**Question du projet :** peut-on reconnaître un tunnel caché dans du DoH chiffré, **sans déchiffrer**, uniquement à partir de la *forme* du trafic (tailles des paquets, durées, rythmes) ?

**Deux niveaux de décision :**
- **Niveau 1 :** ce trafic est-il du DoH ou du HTTPS ordinaire ?
- **Niveau 2 (le cœur du projet) :** ce DoH est-il **bénin** (navigation normale) ou **malveillant** (un tunnel) ?

**But final :** un détecteur qui fonctionne sur du vrai trafic, capturé dans nos propres machines virtuelles.

---

## 2. Les données utilisées

### CIRA-CIC-DoHBrw-2020 (dataset principal)

Produit par l'Université du Nouveau-Brunswick (Canada) en 2020. Du trafic DoH a été généré en laboratoire, bénin et malveillant, puis résumé en **statistiques de flux** par l'outil **DoHMeter**(↓). Nous utilisons les fichiers CSV (pas les PCAP(↓) bruts, trop volumineux).

Trois **outils de tunneling** y sont présents :
- **iodine**(↓) : fait passer un réseau IP complet dans le DNS.
- **dns2tcp**(↓) : fait passer une connexion TCP (par ex. SSH) dans le DNS.
- **dnscat2**(↓) : canal de commande chiffré, conçu pour les tests d'intrusion.

### DoH-Tunnel-Traffic-HKD (dataset de test externe)

Produit par l'Université d'Hokkaido (Japon) en 2021. Il contient **trois autres outils, absents de CIRA** :
- **dnstt**(↓), **tcp-over-dns**(↓), **tuns**(↓).

Il ne contient **que des tunnels**, aucun trafic bénin. Son rôle : vérifier si un modèle entraîné sur CIRA sait détecter des outils qu'il **n'a jamais vus**. C'est le test le plus sévère.

> **Pourquoi deux datasets ?** S'entraîner et se tester sur le même laboratoire donne des scores trop beaux (le modèle apprend le laboratoire, pas le tunnel). HKD, venu d'un autre labo avec d'autres outils, est un juge indépendant.

---

## 3. Partie A — Préparation des données

Objectif : passer des CSV bruts à des jeux propres, prêts pour les modèles, **sans tricher**.

Étapes réalisées (notebooks `00` et `01`) :
1. **Vérification d'intégrité** : les empreintes MD5(↓) des archives correspondent à celles publiées → fichiers intacts.
2. **Nettoyage** : suppression des lignes incalculables (flux trop courts), des doublons, des colonnes constantes. DoHMeter écrit des codes spéciaux (`-1`, `-10`) quand une statistique est impossible à calculer ; nous les traitons correctement (un `-10` d'asymétrie avec un écart-type nul devient `0`).
3. **Suppression des fuites d'information** : les adresses IP, les ports et l'horodatage(↓) sont retirés. Pourquoi ? Dans un labo, chaque classe a été capturée à une date et depuis des machines différentes. Un modèle qui voit la date devinerait la classe **sans rien comprendre au trafic**. Preuve : un modèle entraîné **seulement** sur l'horodatage classe parfaitement — c'est une fuite, donc on l'élimine.
4. **Découpage** train / validation / test (70 / 15 / 15), **avant** tout équilibrage, par ordre chronologique (on s'entraîne sur le passé, on teste sur le futur).
5. **Équilibrage** : le DoH bénin est rare (7 %). On rééquilibre **uniquement** le jeu d'entraînement (la validation et le test gardent les proportions réelles).

---

## 4. Les quatre pièges du dataset et leur correction

C'est le cœur du travail. Une première version donnait des scores presque parfaits (99 %)… parce qu'elle exploitait des **artefacts de laboratoire**, pas le comportement des tunnels. Nous avons trouvé et corrigé **quatre** pièges (notebook `02`, code dans `src/canonique.py`).

| # | Le piège | La preuve | La correction |
|---|---|---|---|
| 1 | **2 octets de trop** dans les paquets malveillants | Les tailles 54/60/66 n'existent que dans le bénin, 56/62/68 que dans le malveillant : exactement +2 octets. Cause : une interface de capture(↓) différente (en-tête « Linux cooked » de 16 octets au lieu d'Ethernet de 14). | Ramener toutes les tailles au **niveau IP**, indépendant de l'interface. |
| 2 | **Client et serveur inversés** dans ~50 % des flux longs | Après la coupure d'un flux vers 120 s, l'outil prend parfois le serveur pour la source. | Le client est **toujours** le côté qui n'utilise pas le port 443. Les temps de réponse, faussés, sont retirés. |
| 3 | **Firefox dans le train, Chrome dans le test** | Firefox a été capturé en décembre, Chrome en janvier ; l'ancien découpage par date les séparait. Le modèle apprenait « Firefox = bénin ». | Découper par **source** (navigateur ou outil), pas par date globale. |
| 4 | **Niveau 1 sans DoH bénin** en validation/test | Tout le DoH bénin tombait dans le train. | Découper par **origine** (navigateur, outil, ou HTTPS normal). |

> **Pourquoi c'est important :** sans ces corrections, le modèle « reconnaît le laboratoire CIRA » et échoue totalement sur HKD (0 % de détection). Après correction, il détecte réellement une partie des outils inconnus. **Un bon score n'a de valeur que si on a vérifié ce que le modèle regarde.**

Pour prouver l'effet : avant correction, la seule variable `PacketLengthMode`(↓) suffisait à séparer les classes (AUC(↓) 0,99). Après correction, elle ne suffit plus (0,66).

---

## 5. Les variables (ce que le modèle regarde)

Nous avons gardé **17 variables « canoniques »** : des statistiques recalculables à l'identique depuis n'importe quelle capture (donc utilisables dans nos VM), et indépendantes du laboratoire. Par familles :

- **Volume et débit** : durée du flux, nombre de paquets, octets totaux, part envoyée vs reçue, débits.
- **Tailles de paquets** : moyenne, variance, médiane, mode(↓), asymétrie(↓), coefficient de variation.
- **Rythme des paquets** : position médiane/moyenne des paquets dans le flux, régularité.

Trois **jeux de variables** sont comparés, pour mesurer l'effet de chaque artefact résiduel possible :
- `canonique` : les 17.
- `sans_os` : sans les variables de taille liées au système d'exploitation (↓ voir « empreinte OS »).
- `sans_os_ni_coupure` : sans la durée ni le volume non plus.

Les volumes et débits, très étalés, sont « aplatis » par une transformation `log1p`(↓) avant l'entraînement.

---

## 6. Les modèles et leurs résultats

Quatre familles de modèles (notebook `03`, code `src/modeles.py`) :

| Modèle | Idée | Rôle |
|---|---|---|
| **Régression logistique**(↓) | frontière droite | plancher de référence |
| **Random Forest**(↓) | forêt d'arbres de décision | référence forte sur tableaux |
| **Gradient boosting**(↓) | arbres corrigés les uns après les autres | **meilleur modèle** |
| **MLP**(↓) | petit réseau de neurones | comparaison deep learning |

**Protocole d'évaluation :** le seuil de décision est réglé sur la validation pour laisser passer **au plus 1 % de fausses alertes**(↓), puis mesuré sur le test (jamais utilisé avant). Métrique principale : le **MCC**(↓), adapté aux classes déséquilibrées.

**Résultats du meilleur modèle (gradient boosting, variables canoniques) :**

| Mesure | Valeur | Lecture |
|---|---|---|
| MCC (test) | 0,838 | bon accord global |
| AUC(↓) (test) | 0,998 | sépare très bien |
| Fausses alertes (test) | ~1 % | peu de bénin pris pour un tunnel |
| Rappel(↓) (test) | 97 % | détecte presque tous les tunnels connus |

---

## 7. Le test de généralisation

C'est le résultat central : que se passe-t-il sur des outils ou des environnements **jamais vus** ?

| Situation | Détection | Commentaire |
|---|---|---|
| tcp-over-dns (HKD, jamais vu) | ~100 % | très bien reconnu |
| dnstt (HKD, jamais vu) | ~25 % | partiellement reconnu |
| tuns (HKD, jamais vu) | instable | varie selon l'entraînement |
| iodine, dnscat2 (exclus de l'entraînement) | ~90 % | bien généralisé |
| dns2tcp (exclu de l'entraînement) | ~48 % | moitié manquée |
| **Navigateur jamais vu** | 30–60 % de **fausses alertes** | **point faible** |

**Conclusion importante :** un modèle entraîné sur CIRA détecte certains outils inconnus, mais **pas tous**, et il prend un environnement bénin inconnu pour une attaque. Autrement dit : **une VM, pour le modèle, est un environnement inconnu.** D'où la nécessité de le **calibrer** avant de l'utiliser.

**La calibration :** si on fournit au modèle ~200 flux de trafic **bénin local** (de nos VM), les fausses alertes tombent de 30-60 % à **3-6 %**, en gardant ~93 % de détection. C'est le protocole retenu pour les VM.

---

## 8. Le test en machines virtuelles

But : ne plus se fier aux seuls datasets publics, mais **générer notre propre trafic** (bénin et malveillant) et mesurer le détecteur dessus. C'est la première mesure vraiment indépendante.

### Les deux machines

Nous réutilisons deux VM de la maquette forensics (partie déjà terminée) :

| VM | Rôle dans le test | Adresse | RAM |
|---|---|---|---|
| `VM1-Attaquant` (Ubuntu) | **Client** : navigateur + outils de tunnel + capture | 192.168.56.10 | 3 Go |
| `Ubuntu 64-bit` | **Serveur** : résolveur DoH + serveurs de tunnel | 192.168.56.30 | 2 Go |

> Un **instantané**(↓) `fin-forensics-2026-12-20` a été pris sur chaque VM **avant** toute modification : on peut tout restaurer.

### Schéma de fonctionnement

```
          VM CLIENT (192.168.56.10)                    VM SERVEUR (192.168.56.30)
  ┌───────────────────────────────────┐        ┌────────────────────────────────────┐
  │  Navigateur Chromium (trafic       │        │  dnsdist  ← façade DoH (port 443)   │
  │   bénin)                           │        │     │  déchiffre le HTTPS            │
  │  Outils de tunnel (trafic          │        │     ▼                               │
  │   malveillant) :                   │        │  dnsmasq  ← DNS local (port 5300)   │
  │   iodine / dns2tcp / dnscat2 /     │        │     ├── i.tun.lab → iodined  :5301  │
  │   dnstt                            │        │     ├── d.tun.lab → dns2tcpd :5302  │
  │        │  requêtes DNS             │        │     ├── c.tun.lab → dnscat2  :5303  │
  │        ▼                           │        │     ├── t.tun.lab → dnstt    :5304  │
  │  Proxy DoH local (doh_proxy.py)    │        │     └── autres noms → DNS du NAT    │
  │   écoute 127.0.0.1:53              │        │            (navigation réelle)      │
  │        │                           │        │                                     │
  │        │   HTTPS chiffré (DoH)     │        │                                     │
  │        └───────── port 443 ────────┼───────▶│                                     │
  │                                    │        │                                     │
  │   tcpdump capture ICI (ens37)      │        │                                     │
  └───────────────────────────────────┘        └────────────────────────────────────┘
          réseau host-only VMnet2, 192.168.56.0/24, isolé (pas d'accès extérieur)
```

### Comment ça marche, en mots

1. Sur le **client**, soit le navigateur (trafic bénin), soit un outil de tunnel (trafic malveillant) produit des **requêtes DNS**.
2. Ces requêtes vont au **proxy DoH local** (notre petit script Python), qui les **chiffre en HTTPS** et les envoie au serveur sur le **port 443**. C'est exactement ce que fait un vrai client DoH.
3. Sur le **serveur**, **dnsdist**(↓) déchiffre et transmet à **dnsmasq**(↓), le DNS local.
4. dnsmasq regarde le nom :
   - un sous-domaine de tunnel (`…​.i.tun.lab`) → il l'envoie au bon **serveur de tunnel** (iodined, etc.) ;
   - un nom normal (`wikipedia.org`) → il l'envoie au DNS d'Internet (navigation réelle).
5. On **capture** avec **tcpdump**(↓) tout le trafic port 443 entre client et serveur : c'est le DoH, chiffré, exactement comme un défenseur le verrait sur le réseau.
6. Ce PCAP passe dans notre **extracteur** (`extracteur_pcap.py`) qui recalcule les 17 variables, puis dans le **détecteur** (`detecter.py`) qui dit « bénin » ou « tunnel ».

> **Choix clé :** bénin et malveillant partent de la **même VM cliente**. Sinon le modèle pourrait reconnaître la machine au lieu du tunnel — le piège n°3 en version VM.

---

## 9. Installation du lab VM, pas à pas

Tout est automatisé par les scripts de `project/vm/lab/`. Résumé de ce qui a été installé et configuré.

### Accès et préparation
- Clé SSH(↓) dédiée `doh_lab` créée et installée sur les deux VM (script `vm/donner_acces.ps1`).
- RAM ajustée, Internet (NAT(↓)) réactivé, services de la maquette forensics (Splunk, Caldera) arrêtés pour libérer de la mémoire.

### Sur le serveur (192.168.56.30)
Paquets : `dnsdist`, `dnsmasq`, `iodine`, `dns2tcp`, `ruby`, puis **Go 1.23** (pour compiler dnstt) et les dépôts `dnscat2` et `dnstt`.

Le script `serveur.sh` :
- génère un **certificat**(↓) TLS auto-signé pour le DoH ;
- configure **dnsdist** (façade DoH sur 443) et **dnsmasq** (DNS local + délégation de chaque sous-domaine à son outil) ;
- ouvre le **port 443** dans le pare-feu(↓) pour le réseau du lab ;
- démarre les quatre serveurs de tunnel (iodine, dns2tcp, dnscat2, dnstt).

```powershell
ssh -i $HOME\.ssh\doh_lab mahmoud@192.168.56.30 "cd ~/lab; bash serveur.sh setup; bash serveur.sh start"
```

### Sur le client (192.168.56.10)
Paquets : `iodine`, `dns2tcp`, `ruby`, **Go 1.23**, **Chromium** (navigateur), et les clients `dnscat2`/`dnstt` compilés.

Le script `client.sh` :
- ajoute le certificat du serveur au magasin de confiance (pour accepter le DoH) ;
- coupe **HTTP/3**(↓) (pour que le DoH reste en TCP, comme CIRA) ;
- démarre le **proxy DoH local** (`doh_proxy.py`) sur `127.0.0.1:53` et y dirige tout le DNS du système.

```powershell
ssh -i $HOME\.ssh\doh_lab mahmoud@192.168.56.10 "cd ~/lab; bash client.sh setup; bash client.sh start"
```

### Fichiers du lab

| Fichier | Rôle |
|---|---|
| `vm/lab/commun.sh` | adresses, domaines, ports (à modifier à un seul endroit) |
| `vm/lab/serveur.sh` | installe/démarre la façade DoH et les serveurs de tunnel |
| `vm/lab/client.sh` | installe/démarre le proxy DoH local |
| `vm/lab/doh_proxy.py` | proxy DoH maison (DNS local → HTTPS vers le serveur) |
| `vm/lab/scenario.sh` | joue un scénario et capture le PCAP |
| `vm/donner_acces.ps1` | crée et installe la clé SSH (à lancer sur le PC) |

---

## 10. Comment lancer un test

### Test rapide du code (sur le PC)

```powershell
.venv\Scripts\python.exe -m unittest discover tests
```

Vérifie l'extracteur PCAP, les corrections d'artefacts et les découpages (7 tests).

### Test de bout en bout (dans les VM)

1. **Capturer** du trafic (sur le client). Un flux dure jusqu'à ~2 min ; prévoir plusieurs minutes par scénario.

```powershell
ssh -i $HOME\.ssh\doh_lab mahmoud@192.168.56.10 "cd ~/lab; bash scenario.sh benin 600 ~/captures/calib_benin.pcap; bash scenario.sh benin 400 ~/captures/test_benin.pcap; bash scenario.sh iodine 400 ~/captures/test_iodine.pcap; bash scenario.sh dnstt 400 ~/captures/test_dnstt.pcap"
```

2. **Calibrer puis détecter** (sur le PC, qui a le modèle) :

```powershell
.venv\Scripts\python.exe src\detecter.py calibrer calib_benin.pcap --serveurs-doh 192.168.56.30
```

```powershell
.venv\Scripts\python.exe src\detecter.py evaluer vm_test --serveurs-doh 192.168.56.30
```

Le résultat est un tableau : pour chaque scénario, le taux de détection (ou de fausses alertes pour le bénin), avec un intervalle de confiance. **La comparaison avant / après calibration est le résultat à présenter.**

---

## 11. Problèmes rencontrés et solutions

| Problème | Solution |
|---|---|
| Le pare-feu(↓) de la maquette forensics bloquait le port 443 | Règle ufw ajoutée pour le réseau du lab (réversible) |
| **cloudflared** a supprimé sa fonction de proxy DNS (fin 2026) | Remplacé par notre propre proxy DoH en Python (`doh_proxy.py`) |
| Le proxy à connexion unique étranglait les tunnels (iodine sans réponse) | Proxy réécrit avec un **pool de 16 connexions** |
| systemd-resolved n'acheminait pas le navigateur vers le proxy | `resolv.conf` forcé sur `127.0.0.1` |
| Le Go fourni (1.18) était trop vieux pour compiler **dnstt** | Installation de Go 1.23 |
| **dnscat2** (serveur Ruby) : échec de `bundle`, puis sort sans TTY | Gems installés directement (`ruby-dev`, `ecdsa`, `salsa20`, `sha3`, `trollop`) et lancé depuis son dossier avec une entrée persistante |
| Chromium (snap) peu fiable pour générer le bénin | Générateur bénin par **rafales de résolutions réelles** (dig), Chromium en complément |
| Mémoire limitée (16 Go) | Arrêt de Splunk/Caldera, RAM des VM réduite, pas d'autre VM en même temps |

---

## 12. Organisation des fichiers

```
project/
├── DOSSIER_PROJET.md        ← ce document (compagnon technique)
├── rapport/RAPPORT.md       rapport scientifique complet (résultats, discussion, limites)
├── PLAN_PROJET.md           plan initial détaillé
├── GAP_ANALYSIS.md          analyse critique + suivi des corrections
├── PROTOCOLE_VM.md          protocole détaillé du test en VM
├── README.md                installation et ordre d'exécution
├── data/
│   ├── raw/                 données brutes (jamais modifiées)
│   ├── processed/           jeux prêts : l2_v2, l1_v2, hkd_v2 (+ résultats .csv,
│   │                        dont resultats_avances_* et resultats_vm)
│   └── FICHE_DATASET.md     fiche détaillée des données
├── notebooks/
│   ├── 00_description…      description des datasets
│   ├── 01_preparation…      préparation (version 1)
│   ├── 02_correction…       les 4 corrections d'artefacts
│   └── 03_modeles…          modèles, généralisation, calibration
├── src/
│   ├── preparation.py       chargement et nettoyage
│   ├── canonique.py         variables canoniques + corrections
│   ├── extracteur_pcap.py   PCAP → variables (pour les VM)
│   ├── modeles.py           modèles + protocole d'évaluation
│   ├── analyse_avancee.py   détection d'anomalie, intervalles de confiance, taux de base
│   ├── detecter.py          outil de détection (calibrer/detecter/evaluer)
│   ├── vm_evaluer.py        évalue le détecteur sur les captures réelles des VM
│   └── construire_v2.py     reconstruit données et résultats
├── vm/
│   ├── donner_acces.ps1     accès SSH
│   └── lab/                 commun.sh, serveur.sh, client.sh, doh_proxy.py,
│                            scenario.sh (installation et capture, voir §9)
├── tests/                   tests automatiques
├── models/                  modèles et scaler sauvegardés
└── figures/                 graphiques des notebooks
```

---

## 13. État d'avancement et suite

**Fait depuis la première version de ce dossier :**
- **dnscat2 réparé** : les quatre outils (iodine, dns2tcp, dnscat2, dnstt) tournent dans le lab.
- **Campagne de captures réelles** jouée (bénin + 4 outils), extraite et évaluée (résultats dans `rapport/RAPPORT.md` §5.4 et `data/processed/resultats_vm.csv`). Résultat clé : le modèle CIRA brut détecte les tunnels (63-96 %) mais signale 95 % du bénin de nos VM → le fossé entre CIRA et un environnement neuf est confirmé sur du trafic réel.
- **Référence détection d'anomalie**, **protocole propre avec intervalles de confiance**, **analyse du taux de base** (`src/analyse_avancee.py`).
- **Rapport scientifique complet** rédigé (`rapport/RAPPORT.md`).

**Reste à faire :**
- **Bénin plus réaliste et plus volumineux** (navigateur natif, plusieurs OS) pour tester la vraie **calibration par réentraînement** en VM — limite n°1 actuelle (le pool du proxy ne produit qu'une vingtaine de flux bénins par capture).
- **Captures longues** (plusieurs heures par outil) pour resserrer les intervalles de confiance.
- Scénarios d'**évasion** (tunnel ralenti) ; **apprentissage continu** et son empoisonnement.
- **Analyse exploratoire** (partie B) et **explicabilité** SHAP(↓) (partie E).
- **Diapositives** de soutenance.

---

## Glossaire

**Mots du domaine**

- **DNS** — annuaire d'Internet : traduit un nom (`exemple.com`) en adresse IP. Circule normalement en clair.
- **DoH (DNS over HTTPS)** — DNS caché dans du trafic web chiffré (HTTPS, port 443). Protège la vie privée, mais peut servir de cachette.
- **DNS tunneling** — technique qui fait passer des données quelconques (fichiers, commandes) à l'intérieur de requêtes DNS. Utilisé pour voler des données ou piloter un logiciel malveillant sans se faire voir.
- **HTTPS / port 443 / TLS** — le web chiffré. TLS est le chiffrement ; 443 est le port réseau habituel.
- **HTTP/3 (QUIC)** — version récente du web qui passe par UDP au lieu de TCP. On la **désactive** pour que le DoH reste en TCP, comme dans CIRA.
- **PCAP** — fichier contenant des paquets réseau capturés (une « photo » du trafic).
- **Flux** — une conversation réseau (une suite de paquets entre deux machines). Le modèle décide flux par flux.
- **Interface de capture / en-tête de liaison** — selon la façon de capturer, chaque paquet porte un petit en-tête de taille différente (Ethernet = 14 octets, « Linux cooked » = 16). C'est la cause du piège n°1.

**Les outils de tunneling**

- **iodine** — fait passer un **réseau IP complet** dans le DNS (on peut router du trafic quelconque). Présent dans CIRA.
- **dns2tcp** — fait passer une **connexion TCP** (typiquement SSH) dans le DNS. Présent dans CIRA.
- **dnscat2** — canal de **commande et contrôle** chiffré, conçu pour les tests d'intrusion. Présent dans CIRA.
- **dnstt** — outil de tunnel moderne et furtif. **Absent de CIRA** (sert au test « jamais vu »).
- **tcp-over-dns**, **tuns** — deux autres outils de tunnel, présents seulement dans HKD (test « jamais vu »).

**Outils logiciels du lab**

- **DoHMeter / DoHlyzer** — l'outil qui transforme un PCAP en statistiques de flux (les variables). CIRA et HKD l'utilisent ; notre `extracteur_pcap.py` le reproduit.
- **dnsdist** — serveur qui reçoit le DoH sur 443, le déchiffre et le transmet. C'est la « façade DoH » du serveur.
- **dnsmasq** — petit serveur DNS local qui aiguille chaque requête vers le bon outil de tunnel ou vers Internet.
- **cloudflared** — outil de Cloudflare qui servait de proxy DoH ; sa fonction a été retirée fin 2026, remplacée par notre script Python.
- **tcpdump** — outil qui capture le trafic réseau dans un PCAP.
- **NAT** — mécanisme qui donne aux VM un accès à Internet via le PC hôte.
- **SSH** — connexion à distance sécurisée à une machine (nous l'utilisons pour piloter les VM).
- **Instantané (snapshot)** — photo de l'état complet d'une VM, pour pouvoir y revenir.
- **Pare-feu (ufw)** — filtre qui autorise ou bloque des ports réseau.
- **Certificat TLS** — pièce d'identité qui permet le chiffrement HTTPS ; auto-signé ici car c'est un lab privé.

**Mots de science des données**

- **Variable / caractéristique** — une mesure décrivant un flux (durée, taille moyenne, etc.).
- **Mode / médiane / asymétrie / coefficient de variation** — façons de résumer une série de nombres (la valeur la plus fréquente ; la valeur du milieu ; si la distribution penche d'un côté ; la régularité).
- **PacketLengthMode** — la taille de paquet la plus fréquente dans un flux. C'était la variable piégée (piège n°1).
- **log1p** — transformation mathématique qui « tasse » les très grandes valeurs pour équilibrer les variables.
- **empreinte OS** — certaines tailles de paquets dépendent du système d'exploitation ; le jeu `sans_os` les retire pour ne pas en dépendre.
- **Fuite d'information** — quand une variable permet de deviner la réponse pour une mauvaise raison (ex. la date de capture). À éliminer absolument.
- **MD5** — empreinte numérique d'un fichier, pour vérifier qu'il est intact.
- **Horodatage** — la date/heure d'un flux.

**Les modèles**

- **Régression logistique** — modèle simple qui trace une frontière droite entre les classes. Sert de point de comparaison bas.
- **Random Forest (forêt aléatoire)** — vote de nombreux arbres de décision ; robuste sur les tableaux.
- **Gradient boosting** — arbres construits les uns après les autres, chacun corrigeant les erreurs du précédent. **Notre meilleur modèle.**
- **MLP (réseau de neurones)** — petit réseau de neurones, pour comparer avec le deep learning.

**Mesures de performance**

- **Rappel** — proportion des tunnels effectivement détectés (on veut qu'il soit haut).
- **Fausses alertes** — proportion du trafic bénin signalé à tort comme tunnel (on veut qu'elle soit basse).
- **Seuil** — la limite de score au-delà de laquelle on déclenche une alerte ; réglé pour tenir un budget de fausses alertes.
- **AUC** — mesure globale de la capacité à séparer les deux classes (1 = parfait, 0,5 = hasard).
- **MCC** — mesure d'accord qui reste fiable même quand une classe est rare. Notre métrique principale.
- **SHAP** — méthode qui explique quelles variables ont pesé dans une décision du modèle (prévu en partie E).
