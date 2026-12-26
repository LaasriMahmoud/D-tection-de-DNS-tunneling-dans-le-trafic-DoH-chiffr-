"""Textes du notebook 00, écrits à partir des sorties de l'exécution."""

INTERP = {
"fichiers": r"""
**Description.** Neuf fichiers CSV, tous avec **35 colonnes** :
- les quatre fichiers `total/` sont ceux du projet : **269 643** flux DoH et **897 493** flux HTTPS ordinaires au niveau 1, **19 807** flux bénins et **249 836** malveillants au niveau 2 ;
- les fichiers **par outil** et **par navigateur** redécoupent les mêmes flux. Leur dernière colonne est `DoH` (vrai ou faux) au lieu de `Label`.

Le plus gros fichier, `l1-nondoh.csv`, pèse 471 Mo.
""",

"recoupements": r"""
**Description.** Les fichiers sont cohérents entre eux : le DoH du niveau 1 est exactement la somme du bénin et du malveillant du niveau 2, et les fichiers des navigateurs contiennent exactement le non-DoH plus le DoH bénin. Seule exception : les trois fichiers par outil contiennent **133 flux de plus** que `l2-malicious.csv` (249 969 contre 249 836). Nous utilisons `l2-malicious.csv` comme référence et les fichiers par outil seulement pour retrouver l'outil de chaque flux (ils le retrouvent pour 100 % des flux).
""",

"colonnes": r"""
**Description.** Les 35 colonnes se répartissent en :
- **5 identifiants** (adresses IP, ports, horodatage) : ils décrivent la capture, pas le comportement du flux, et seront exclus des modèles ;
- **29 variables statistiques**, soit la durée, 4 variables de volume et débit, et 8 statistiques (variance, écart-type, moyenne, médiane, mode, deux asymétries, coefficient de variation) pour chacune des trois mesures : **taille des paquets**, **instant des paquets** et **temps de réponse** ;
- **1 étiquette**.

Deux précisions importantes, vérifiées dans le code de DoHMeter :
- les variables `PacketTime*` portent sur l'**instant** de chaque paquet mesuré **depuis le début du flux**, et non sur le temps écoulé entre deux paquets. Par exemple, si les paquets sont répartis régulièrement sur 120 s, leur médiane vaut environ 60 s ;
- la taille d'un paquet est celle de la **trame complète capturée** : elle dépend donc aussi de l'en-tête ajouté par l'interface de capture.
""",

"classes": r"""
**Description.**
- **Niveau 1** : 1 167 136 flux, dont **23,1 % de DoH** et 76,9 % de HTTPS ordinaire.
- **Niveau 2** : le DoH bénin ne représente que **7,35 %** des flux. Le malveillant est dominé par **dns2tcp** (167 486 flux, 62,1 % du niveau 2), devant iodine (46 580) et dnscat2 (35 770).
- **Navigateurs** : Firefox fournit l'essentiel du DoH bénin (16 273 flux contre 3 534 pour Chrome), mais Chrome fournit plus de trafic ordinaire (541 930 contre 355 563).
""",

"serveurs": r"""
**Description.** Les quatre résolveurs DoH publics sont présents dans les deux classes, mais dans des proportions très différentes : **Quad9** reçoit 138 508 flux dns2tcp (83 % de cet outil) et seulement 2 947 flux bénins, tandis que **Google** reçoit plus de la moitié du bénin (10 632 flux). Environ 49 000 flux ont pour destination une machine du laboratoire, surtout pour dnscat2 et iodine.

Peu de machines ont servi : 10 adresses sources pour le bénin, 14 pour le malveillant. Le port 443 domine dans les deux classes ; les autres ports correspondent aux flux enregistrés dans le sens inverse (du serveur vers le client).
""",

"dates": r"""
**Description.** Chaque classe et chaque outil a été capturé à **une période différente**, sans chevauchement :
- le bénin sur 13 jours, du 9 décembre 2019 au 14 janvier 2020 ;
- iodine du 18 au 23 mars 2020, dnscat2 du 23 au 29 mars, dns2tcp du 30 mars au 1er avril.

Au niveau 1, le HTTPS ordinaire s'arrête le 14 janvier 2020 alors que le DoH continue jusqu'au 1er avril. C'est pourquoi l'horodatage permet à lui seul de deviner la classe (voir notebook 01, étape A.4).
""",

"stats": r"""
**Description.** Quelques ordres de grandeur sur le niveau 2 :
- **Durée** : médiane de 34 s, maximum de 179 s. Les flux bénins sont très courts (médiane de 4 s), alors que ceux de dnscat2 et iodine durent presque tous environ **120 s**, la durée à laquelle l'outil d'extraction semble découper les connexions longues.
- **Volumes** : très asymétriques (asymétrie de 8,4 à 8,7) ; quelques flux dépassent 7 Mo alors que la médiane est inférieure à 5 Ko.
- **Taille des paquets** : médiane des moyennes autour de 220 octets ; le **mode** vaut 66 octets pour le bénin et **68** pour les trois outils malveillants.
- **Instant des paquets** : pour dnscat2 et iodine, la médiane vaut environ 56 à 58 s, soit la moitié de 120 s : les paquets sont répartis tout au long du flux. Pour le bénin et dns2tcp, elle est inférieure à 0,2 s : la plupart des paquets arrivent juste au début.
- **Temps de réponse** : environ 15 ms en médiane, quelle que soit la classe.

Les minimums à -1 et -10 ne sont pas de vraies valeurs (partie 9).
""",

"qualite": r"""
**Description.**
- **Aucun doublon exact** : les identifiants rendent chaque ligne unique.
- Mais sans les identifiants, de nombreux flux ont exactement les mêmes variables, surtout dans le HTTPS ordinaire : **143 933 doublons** (16 %).
- Les **codes -10** (asymétrie impossible à calculer, car l'écart-type est nul) sont très fréquents : 295 559 lignes du non-DoH, 3 605 du DoH bénin.
- Les **codes -1** et les **valeurs manquantes** concernent les mêmes lignes : les flux sans réponse ou de durée nulle (61 bénins, 283 malveillants).
- Aucune colonne n'est constante.

Le traitement de ces cas est détaillé dans le notebook 01.
""",

"hkd": r"""
**Description.**
- L'archive HKD (509 Mo) contient surtout des **captures PCAP** (près de 800 Mo une fois décompressées) et des **CSV** extraits par DoHLyzer, avec **exactement les mêmes 35 colonnes que CIRA**.
- Les **5 258 flux réels** se répartissent en 2 304 dnstt, 1 502 tcp-over-dns et 1 452 tuns, capturés successivement du 27 octobre au 4 novembre 2021.
- Le fichier « augmenté » annonce 105 160 flux, mais ne contient que **5 258 profils distincts** : chaque flux réel y est recopié 20 fois.
- Seules deux machines (192.168.11.12 et 192.168.11.16) apparaissent.
- HKD ne contient **aucun trafic bénin**.

Par rapport aux tunnels de CIRA, les flux HKD sont plus longs (environ 90 à 120 s) et transportent plus d'octets. Leur mode de taille de paquet vaut **66**, comme le bénin de CIRA, et non 68 comme le malveillant de CIRA.
""",

"resume": r"""
**En résumé.**
- Le projet s'appuie sur **1 167 136 flux CIRA** (niveau 1), dont **269 643 flux DoH** pour la tâche principale (niveau 2), et sur **5 258 flux HKD** pour tester la généralisation.
- Chaque flux est décrit par **29 variables statistiques** calculées par le même outil, ce qui rend les deux datasets compatibles.
- Trois particularités guident la suite du projet : le **fort déséquilibre** (7,35 % de bénin au niveau 2), les **périodes de capture séparées** pour chaque classe, et les **différences liées à la capture** (taille des paquets, durée plafonnée).
""",
}
