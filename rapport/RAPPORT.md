# Détection de DNS tunneling dans le trafic DoH chiffré
### Rapport complet du projet

**Équipe :** Lahrouf Hiba · Chaira Hajar · Laasri Mahmoud · Nacir Yassir
**Datasets :** CIRA-CIC-DoHBrw-2020 (principal) · DoH-Tunnel-Traffic-HKD (test externe)
**Date :** 20 décembre 2026

> Document d'accompagnement technique : `DOSSIER_PROJET.md` (installation détaillée, glossaire des termes, schémas). Le présent rapport est le document scientifique : méthode, résultats, discussion et limites.

---

## Résumé

Nous cherchons à détecter des **tunnels DNS** cachés dans du **DoH** (DNS over HTTPS) chiffré, uniquement à partir des statistiques de flux, sans déchiffrement. Le dataset de référence (CIRA-CIC-DoHBrw-2020) donne, en apparence, des scores quasi parfaits. Notre contribution principale est d'avoir **identifié et corrigé quatre artefacts de laboratoire** qui gonflaient ces scores, puis d'avoir mesuré honnêtement ce qui reste une fois ces fuites supprimées.

Après correction, un modèle de **gradient boosting** atteint un MCC de **0,89** sur le test (IC 95 % [0,88 ; 0,90]), avec ~98 % de rappel et ~1,5 % de fausses alertes. Mais trois résultats tempèrent fortement ce chiffre : (1) la **généralisation à des outils jamais vus est très inégale** (de 22 % à 100 % de détection selon l'outil) ; (2) une **référence de détection d'anomalie échoue** sur ce problème ; (3) une **analyse du taux de base** montre qu'à l'échelle d'un vrai réseau, le détecteur produirait des milliers de fausses alertes par jour. Nous proposons un **banc d'essai en machines virtuelles** pour mesurer le détecteur sur du trafic que nous générons nous-mêmes, et une **calibration** par environnement qui ramène les fausses alertes de 30-60 % à 3-6 % sur un environnement inconnu.

---

## 1. Problème et objectifs

Le **DoH** chiffre les requêtes DNS dans du HTTPS (port 443). Un attaquant peut détourner ce canal pour faire passer un **tunnel** (exfiltration de données, commande et contrôle d'un logiciel malveillant), invisible aux outils qui lisaient le DNS en clair.

**Question :** peut-on reconnaître un tunnel caché dans du DoH chiffré, à partir de la seule *forme* du trafic (tailles de paquets, durées, rythmes) ?

**Objectifs :**
1. **Niveau 1 :** distinguer le DoH du HTTPS ordinaire.
2. **Niveau 2 (principal) :** distinguer le DoH bénin du DoH malveillant.
3. **Généralisation :** détecter des outils de tunneling jamais vus à l'entraînement.
4. Comparer des modèles, **expliquer** leurs décisions et mesurer leur **utilisabilité réelle**.

---

## 2. Données

| Dataset | Rôle | Contenu |
|---|---|---|
| **CIRA-CIC-DoHBrw-2020** | entraînement + test | DoH bénin (Firefox, Chrome) et malveillant (iodine, dns2tcp, dnscat2), résumé en statistiques de flux par DoHMeter |
| **DoH-Tunnel-Traffic-HKD** | test externe | 3 outils **absents de CIRA** (dnstt, tcp-over-dns, tuns), aucun bénin |

Le recours à deux datasets est volontaire : s'entraîner et se tester sur le même laboratoire mesure surtout la capacité à reconnaître ce laboratoire. HKD, issu d'un autre environnement et d'autres outils, est un juge indépendant.

Les PCAP de HKD nous ont servi à **valider notre propre extracteur** de variables (`src/extracteur_pcap.py`) : il reproduit les CSV publiés **sans aucun écart** sur les flux comparés. C'est ce même extracteur qui traite ensuite les captures de nos VM.

---

## 3. Méthode

### 3.1 Préparation (partie A)

Chaîne reproductible (`src/preparation.py`, `src/canonique.py`) : vérification d'intégrité (MD5), nettoyage (codes non calculables `-1`/`-10`, doublons, colonnes constantes), suppression des **fuites par identifiants** (IP, ports, horodatage — un modèle entraîné sur le seul horodatage classe parfaitement, preuve de la fuite), découpage chronologique 70/15/15 **avant** tout équilibrage, et rééquilibrage du train uniquement.

### 3.2 Les quatre artefacts corrigés (contribution principale)

Une première version atteignait 99 %… en exploitant des artefacts. Nous les avons prouvés et corrigés (notebook `02`) :

| Artefact | Preuve | Correction |
|---|---|---|
| **+2 octets** côté malveillant | tailles 54/60/66 (bénin) vs 56/62/68 (malveillant) : interface de capture différente | tailles ramenées au niveau IP |
| **Client/serveur inversés** (~50 % des flux longs) | port source = 443 après coupure de flux | client = côté sans le port 443 ; temps de réponse retirés |
| **Firefox (train) vs Chrome (test)** | Firefox capturé en décembre, Chrome en janvier | découpage par source |
| **Niveau 1 sans DoH bénin** en val/test | tout le DoH bénin dans le train | découpage par origine |

Effet mesurable : avant correction, la seule variable `PacketLengthMode` séparait les classes (AUC 0,99) ; après, elle ne suffit plus (0,66).

### 3.3 Variables

**17 variables canoniques**, recalculables depuis n'importe quelle capture et indépendantes du laboratoire : volume/débit, statistiques de tailles de paquets, rythme des paquets. Trois jeux comparés (`canonique`, `sans_os`, `sans_os_ni_coupure`) pour isoler les artefacts résiduels possibles. Les volumes/débits sont transformés par `log1p`.

### 3.4 Modèles et protocole

Quatre modèles supervisés (régression logistique, Random Forest, **gradient boosting**, MLP) et, pour la généralisation, deux **références de détection d'anomalie** entraînées **sur le bénin seul** (Isolation Forest, autoencodeur linéaire par PCA).

**Protocole propre :** le seuil de décision est fixé sur le **bénin de validation** pour un taux de fausses alertes cible, puis mesuré sur le test **jamais utilisé auparavant**. Métrique principale : **MCC**. Les métriques de test sont accompagnées d'**intervalles de confiance à 95 %** par bootstrap.

---

## 4. Résultats

### 4.1 Test CIRA (sources connues)

Gradient boosting, variables canoniques, protocole propre :

| Mesure | Valeur (IC 95 %) |
|---|---|
| MCC (test) | **0,89** [0,88 ; 0,90] |
| AUC (test) | 0,998 |
| PR-AUC (malveillant) | 0,9998 |
| Rappel (test) | 0,98 |
| Fausses alertes (test) | 0,015 |
| Rappel à 0,1 % de fausses alertes | 0,92 |

La régression logistique échoue (frontière non linéaire) ; le gradient boosting domine le Random Forest et le MLP. *(Détail : `data/processed/resultats_modeles.csv` et `resultats_avances_modeles.csv`.)*

### 4.2 Généralisation : outils jamais vus

| Outil (jamais vu) | Détection |
|---|---|
| tcp-over-dns (HKD) | ~100 % |
| dnstt (HKD) | ~51 % |
| tuns (HKD) | ~22 % (instable selon l'entraînement) |
| iodine, dnscat2 (exclus du train CIRA) | ~90 % |
| dns2tcp (exclu du train CIRA) | ~48 % |

**Lecture honnête :** le modèle détecte *certains* outils inconnus, pas tous. La détection d'un outil nouveau n'est donc **pas garantie**. C'est le résultat central, et il est en demi-teinte.

### 4.3 La détection d'anomalie ne sauve pas le problème

En théorie, modéliser le bénin seul conviendrait mieux à la détection d'inconnu. En pratique, sur ces variables :

| Modèle | MCC test | Rappel @1 % FA |
|---|---|---|
| Supervisé (gradient boosting) | 0,89 | 0,98 |
| Anomalie — Isolation Forest | ~0,00 | ~0,01 |
| Anomalie — autoencodeur (PCA) | ~0,04 | ~0,07 |

Les tunnels CIRA ne sont pas « anormaux » au sens de ces variables : ils ressemblent trop au bénin pour qu'une détection non supervisée les isole à faible taux de fausses alertes. *(Résultat négatif, mais informatif : il justifie l'approche supervisée.)*

### 4.4 Le problème du taux de base (utilisabilité réelle)

À seuil fixé pour 1 % de fausses alertes, sur un réseau fictif d'**un million de flux par jour** :

| Prévalence (tunnels / flux) | Précision | Alertes/jour | dont fausses |
|---|---|---|---|
| 1 / 100 | 40 % | ~24 000 | ~14 500 |
| 1 / 1 000 | 6 % | ~15 600 | ~14 600 |
| 1 / 10 000 | 0,7 % | ~14 700 | ~14 600 |

**Conséquence :** même un bon modèle (AUC 0,998) est **inutilisable tel quel à grande échelle** : les tunnels étant rares, l'écrasante majorité des alertes seraient fausses. C'est la limite la plus importante à présenter.

### 4.5 S'adapter à un nouvel environnement : la calibration

Sur un environnement bénin **inconnu** (un navigateur retiré de l'entraînement), le modèle brut produit **30 à 60 % de fausses alertes**. En lui fournissant ~**200 flux bénins locaux** (moitié pour réentraîner, moitié pour régler le seuil), on retombe à **3-6 %** de fausses alertes pour ~93 % de rappel. *(`src/modeles.py:simuler_calibration`, `resultats_calibration.csv`.)* C'est le principe appliqué au banc d'essai VM.

### 4.6 Niveau 1 (DoH vs HTTPS)

Après correction du découpage : MCC 0,97, AUC 0,998. Le HTTPS ordinaire est rarement pris pour du DoH ; le DoH bénin de Chrome est un peu plus souvent manqué.

---

## 5. Banc d'essai en machines virtuelles

### 5.1 But et portée

Mesurer le détecteur sur du trafic **que nous générons**, bénin et malveillant, dans un environnement qu'il n'a jamais vu. C'est un **banc d'essai contrôlé et indépendant**, une étape vers la production — **pas** une mesure de production (voir limites, §6).

### 5.2 Architecture

Deux VM réutilisées de la maquette forensics (instantané de sauvegarde pris avant toute modification) :

```
        VM CLIENT (192.168.56.10)                     VM SERVEUR (192.168.56.30)
  Navigateur (bénin) + outils de tunnel          dnsdist (façade DoH, port 443, TLS)
  (iodine/dns2tcp/dnscat2/dnstt)                        │ déchiffre
        │ requêtes DNS                                  ▼
        ▼                                         dnsmasq (DNS local)
  proxy DoH local (doh_proxy.py, 127.0.0.1:53)     ├─ *.i.tun.lab → iodined
        │ HTTPS chiffré (DoH)                         ├─ *.d.tun.lab → dns2tcpd
        └───────────── port 443 ───────────────▶     ├─ *.c.tun.lab → dnscat2
  capture tcpdump ICI (ens37)                         ├─ *.t.tun.lab → dnstt
                                                       └─ autres noms → DNS du NAT (bénin)
        réseau host-only isolé 192.168.56.0/24
```

Le trafic bénin et le trafic malveillant partent de la **même VM cliente** (sinon le modèle reconnaîtrait la machine, pas le tunnel). On capture le flux 443 chiffré, exactement comme un défenseur le verrait, puis `extracteur_pcap.py` recalcule les 17 variables et `detecter.py` classe.

### 5.3 Installation (résumé)

Tout est scripté dans `vm/lab/` (détails et commandes dans `DOSSIER_PROJET.md`). Serveur : `dnsdist`, `dnsmasq`, `iodine`, `dns2tcp`, `dnscat2` (Ruby), `dnstt` (Go 1.23), certificat TLS auto-signé, ouverture du port 443 dans le pare-feu du lab. Client : `doh_proxy.py` (proxy DoH maison), `Chromium`, clients de tunnel, HTTP/3 désactivé.

### 5.4 Résultats VM

Nous avons généré et capturé cinq scénarios (navigation bénigne + les quatre outils), extrait les flux avec notre extracteur, et appliqué le modèle **figé entraîné sur CIRA**.

| Capture | Flux extraits | Durée médiane |
|---|---|---|
| bénin | 21 | 82 s |
| iodine | 46 | 65 s |
| dns2tcp | 269 | 4 s |
| dnstt | 109 | 4 s |
| dnscat2 | 193 | 16 s |

Détection (taux de flux signalés) et fausses alertes, IC 95 % :

| Réglage | Fausses alertes (bénin) | iodine | dns2tcp | dnstt | dnscat2 |
|---|---|---|---|---|---|
| **CIRA brut** | **95 %** [86 ; 100] | 96 % | 63 % | 82 % | 84 % |
| **seuil recalibré local** | 0 % [0 ; 0] | 26 % | 3 % | 0 % | 0 % |

**Lecture.** C'est le résultat le plus instructif du projet, et il est sévère :
- Le modèle figé **détecte bien les tunnels** (63-96 %), y compris dnstt et dnscat2 dans un environnement nouveau.
- Mais il signale aussi **95 % du trafic bénin** : dans notre environnement (jamais vu), il classe presque tout comme malveillant. C'est la confirmation empirique, sur du trafic réel, du problème de généralisation et du **fossé de domaine** entre CIRA et un autre environnement.
- **Recalibrer le seul seuil** supprime les fausses alertes mais **fait s'effondrer la détection** : le trafic bénin de nos VM obtient, sous le modèle CIRA, des scores aussi élevés que les tunnels, si bien qu'aucun seuil ne sépare les deux.

**Cause.** Le bénin de nos VM passe par notre proxy DoH (et non par le DoH natif d'un navigateur) : sa *forme* diffère de celle du bénin de CIRA. Le modèle, qui n'a vu que deux navigateurs d'un seul laboratoire, ne la reconnaît pas. Un simple réglage de seuil ne suffit pas ; il faudrait un **réentraînement avec un volume suffisant de bénin local** (recette des ~200 flux du §4.5). Or notre proxy, à cause de son pool de connexions, ne produit qu'une vingtaine de flux bénins par capture : lever cette limite (trafic bénin plus varié, navigateur natif) est la prochaine étape.

**Conclusion du banc d'essai.** La chaîne complète fonctionne (génération → capture → extraction → décision), et le test indépendant **confirme la thèse du rapport** : un modèle appris sur un laboratoire ne se transporte pas tel quel. Il détecte les tunnels, mais au prix de fausses alertes massives tant qu'il n'est pas réentraîné sur l'environnement cible.

---

## 6. Discussion et limites

Nous présentons ce travail avec ses faiblesses, car les cacher serait contraire à sa démarche même.

1. **Diversité du bénin insuffisante.** Le bénin de CIRA ne vient que de deux navigateurs, un seul laboratoire. L'étude de calibration ne retire qu'un navigateur : la preuve de généralisation à un vrai réseau (dizaines d'applications, plusieurs OS) reste limitée.
2. **Généralisation inégale.** La détection d'outils inconnus va de 22 % à 100 %. Un attaquant utilisant un outil « favorable » passerait.
3. **Taux de base.** À l'échelle réelle, le détecteur seul noie l'analyste sous les fausses alertes (§4.4). Il doit être un filtre parmi d'autres, pas une alarme autonome.
4. **Latence de détection.** Un flux n'est jugé qu'une fois terminé (jusqu'à ~2 min) : trop lent pour bloquer un canal de commande en temps réel.
5. **Réalisme du banc VM.** Le bénin des VM passe par notre proxy DoH, pas par le DoH natif d'un navigateur ; il ne reproduit ni la diversité ni les taux réalistes d'un vrai réseau.
6. **Réserve de protocole.** Le réglage du point de fonctionnement a d'abord été observé sur les mêmes données de test lors de l'exploration ; le protocole propre (§3.4) a été refait pour corriger ce biais, mais une partie de la conception reste informée par ces observations.

---

## 7. Conclusion et perspectives

Ce projet livre une **étude méthodologique rigoureuse** : la mise au jour et la correction de quatre fuites font passer des scores illusoires de 99 % à des résultats **honnêtes mais modestes**. Le message central est que la détection de tunnels DoH par statistiques de flux **fonctionne sur le connu, généralise mal à l'inconnu, et n'est pas déployable seule à grande échelle** sans calibration et sans l'intégrer à d'autres signaux.

**Perspectives :**
- Captures VM longues et variées (dont un troisième environnement, autre OS) pour des intervalles de confiance serrés.
- Scénarios d'**évasion** (tunnel ralenti) pour mesurer la robustesse.
- **Apprentissage continu** par environnement (recalibration + réentraînement incrémental) et étude de son **empoisonnement** par un tunnel lent.
- Explicabilité **SHAP** du meilleur modèle (partie E) et analyse des erreurs.

---

## Annexes

- **Reproductibilité :** `README.md` (installation, ordre d'exécution), `requirements.txt`, tests `python -m unittest discover tests`.
- **Code :** `src/` (préparation, variables canoniques, extracteur PCAP, modèles, analyses, détecteur). Reconstruction : `src/construire_v2.py`, `src/analyse_avancee.py`.
- **Données :** `data/processed/` (`l2_v2`, `l1_v2`, `hkd_v2`, résultats `.csv`), fiche `data/FICHE_DATASET.md`.
- **Lab VM :** `vm/lab/`, protocole `PROTOCOLE_VM.md`.
- **Glossaire** des termes (DoH, iodine, dns2tcp, dnscat2, dnstt, tuns, tcp-over-dns, dnsdist, dnsmasq, MCC, AUC…) : `DOSSIER_PROJET.md`.
