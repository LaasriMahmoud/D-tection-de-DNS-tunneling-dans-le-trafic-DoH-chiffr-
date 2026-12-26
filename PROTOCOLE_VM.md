# Protocole de test en machines virtuelles

But : mesurer le détecteur sur du trafic DoH que nous générons nous-mêmes, bénin **et** malveillant, dans un environnement qu'il n'a jamais vu.

> À n'utiliser que dans un réseau isolé qui nous appartient.

## 1. Ce que les mesures imposent

| Constat (notebook 03) | Conséquence pour les VM |
|---|---|
| Un client jamais vu déclenche 30 à 60 % de fausses alertes | **Calibrer** avec du trafic bénin des VM avant tout test |
| 200 flux bénins locaux avec réentraînement ramènent ce taux à 3-6 % | Prévoir au moins 200 flux bénins de calibration, plus un jeu de test séparé |
| Les outils jamais vus sont détectés très inégalement (25 % pour dnstt, 99,9 % pour tcp-over-dns) | Tester plusieurs outils, et donner les résultats **par outil** |
| Les variables viennent du TCP sur le port 443 | Désactiver HTTP/3 (QUIC), qui passe en UDP et serait invisible |

## 2. Architecture

```
┌──────────────┐     ┌──────────────┐     ┌──────────────────────┐
│ VM Client    │ DoH │ VM Résolveur │ DNS │ VM Serveur de tunnel │
│ navigateurs, ├────►│ DoH (443/TCP)├────►│ iodined, dnscat2,    │
│ clients de   │     │ + DNS        │     │ dns2tcpd             │
│ tunnel + DoH │     └──────┬───────┘     └──────────────────────┘
└──────┬───────┘            │ accès Internet : phase bénigne seulement
       └── capture tcpdump sur la VM Client (ou une VM sonde en mode promiscuité)
```

| VM | Rôle | Ressources indicatives |
|---|---|---|
| Client (Linux) | Navigation automatisée, clients de tunnel, proxy DNS local vers DoH | 2 vCPU, 4 Go |
| Résolveur | Serveur DoH sur 443/TCP, délègue `tunnel.lab` au serveur de tunnel | 1 vCPU, 1 Go |
| Serveur de tunnel | Serveurs iodine, dnscat2, dns2tcp | 1 vCPU, 1 Go |
| Client 2 (optionnel, Windows) | Tester un autre système : il change la taille des ACK | 2 vCPU, 4 Go |

- Réseau interne à l'hyperviseur. Le domaine `tunnel.lab` n'existe que dans le résolveur : aucun domaine public n'est nécessaire.
- Les outils de tunnel parlent DNS, pas DoH. Comme dans CIRA, un **proxy local** sur la VM Client convertit leurs requêtes en DoH vers le résolveur.

## 3. Réglages avant capture

Sur la VM Client (`eth0` à adapter), pour que les paquets capturés aient leur taille réelle sur le réseau :

```bash
sudo ethtool -K eth0 tso off gso off gro off lro off
```

- Firefox : `network.http.http3.enable = false` ; Chrome : option `--disable-quic`. Configurer le DoH vers le résolveur, sans repli en DNS classique.
- Synchroniser l'heure des VM.

Capture (un fichier par scénario, **jamais deux sources mélangées**, c'est ce qui donne l'étiquette) :

```bash
sudo tcpdump -i eth0 -s 128 -w benin_firefox_01.pcap 'tcp port 443 and host IP_RESOLVEUR'
```

`-s 128` suffit : seuls les en-têtes sont lus. L'interface peut être Ethernet ou `any`, les variables sont identiques (vérifié par les tests).

## 4. Scénarios

| Jeu | Contenu | Minimum |
|---|---|---|
| Calibration bénigne | Firefox et Chrome, navigation variée | 200 flux |
| Test bénin | **Autre jour**, autres sites | 300 flux |
| Outils connus | iodine, dnscat2, dns2tcp : repos, shell, transfert de fichier | 100 flux par outil |
| Outil inconnu | dnstt ou autre outil absent de CIRA | 100 flux |
| Évasion (optionnel) | Tunnel ralenti (une requête toutes les 5, 30, 60 s) | 100 flux |

Un flux dure au plus 120 s environ. Un tunnel permanent donne donc près de 30 flux par heure : compter 3 à 4 h par outil, ou le relancer régulièrement.

Rangement : `benin_calibration/` à part, puis `vm_test/benin/`, `vm_test/iodine/`, `vm_test/dnscat2/`...

## 5. Exécution

Depuis `project/`, avec l'environnement `.venv` activé :

```powershell
python src/detecter.py evaluer vm_test --serveurs-doh IP_RESOLVEUR --modele models/detecteur_cira.joblib --sortie vm_avant.csv
```

```powershell
python src/detecter.py calibrer benin_calibration/a.pcap benin_calibration/b.pcap --serveurs-doh IP_RESOLVEUR
```

```powershell
python src/detecter.py evaluer vm_test --serveurs-doh IP_RESOLVEUR --sortie vm_apres.csv
```

La comparaison **avant / après calibration** est un résultat à présenter. Chaque taux est donné avec son intervalle de confiance à 95 %.

## 6. Règles pour un résultat honnête

1. Ne jamais calibrer avec une capture de `vm_test/`.
2. Fixer le modèle et le seuil **avant** de regarder les résultats du test. Si on change ensuite quelque chose, refaire des captures de test.
3. Objectifs fixés d'avance (à valider en équipe) : fausses alertes ≤ 5 %, détection ≥ 90 % sur les outils connus. Aucun objectif sur l'outil inconnu : on mesure.
4. Garder tous les PCAP et noter date, versions, commandes et débit de chaque scénario.
5. Si bénin et tunnels viennent de systèmes différents, le modèle peut reconnaître le système : lancer les deux **depuis la même VM**.

## 7. Limites connues

- HTTP/3, DNS over TLS et le DoH mélangé à d'autres sites sur la même adresse IP ne sont pas couverts.
- Un flux est jugé une fois terminé : la détection arrive jusqu'à 2 minutes après le début.
- La latence entre VM est presque nulle, alors que CIRA passait par Internet. Pour s'en rapprocher : `tc qdisc add dev eth0 root netem delay 20ms 5ms`, et tester avec et sans.
