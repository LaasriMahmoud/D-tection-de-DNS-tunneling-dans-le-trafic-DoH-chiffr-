"""Interprétations du notebook 01, écrites à partir des sorties de l'exécution."""

INTERP = {
"A1": r"""
**Interprétation.** Les trois archives ont la même empreinte MD5 que celle publiée avec le dataset : les fichiers sont complets et intacts. Nous utilisons les quatre fichiers de `total/` (niveaux 1 et 2) et les trois fichiers `par_outil/` pour retrouver l'outil de chaque flux malveillant. Les dossiers `Separate/` (un CSV par capture) ne sont pas extraits pour l'instant.
""",

"A2": r"""
**Interprétation.** Le niveau 2 contient **269 643 flux** décrits par 29 variables statistiques, réparties en quatre familles : volume et débit (5), tailles de paquets (8), instants des paquets depuis le début du flux (8) et temps entre requête et réponse (8).

- Le DoH bénin ne représente que **7,35 %** des flux (19 807). Le malveillant est dominé par **dns2tcp** (62,1 % du total), devant iodine (17,3 %) et dnscat2 (13,3 %).
- Chaque classe, et même chaque outil, a été capturé sur **sa propre période**, sans aucun chevauchement : le bénin du 9 décembre 2019 au 14 janvier 2020, iodine du 18 au 23 mars 2020, dnscat2 du 23 au 29 mars, dns2tcp du 30 mars au 1er avril. La date d'un flux suffit donc à deviner sa classe et son outil (voir A.4).
""",

"A3a": r"""
**Interprétation.** 14 colonnes contiennent des codes ou des valeurs manquantes. Deux cas :

- **-10 dans les asymétries** : dans 100 % des cas (4 956, 170 et 4 351 valeurs), l'écart-type correspondant vaut 0. Toutes les valeurs du flux sont alors identiques et l'asymétrie, qui divise par l'écart-type, ne peut pas être calculée. On peut la remplacer par 0 sans perdre d'information.
- **-1 et NaN** : ils concernent des flux de durée nulle (débits -1) ou sans aucune paire requête / réponse (statistiques de temps de réponse). Ce sont de vraies informations manquantes.

Ces lignes représentent **18,2 % du DoH bénin** contre 2,1 % du malveillant. Les supprimer toutes aurait retiré près d'un cinquième de la classe déjà minoritaire : on corrige donc les -10 et on ne supprime que les lignes vraiment incomplètes.
""",

"A3b": r"""
**Interprétation.** Après correction des -10, seules **344 lignes** gardent une statistique non calculable (61 bénignes, 283 malveillantes) : ce sont les flux sans réponse, qui incluent les 170 flux de durée nulle. Les **doublons** touchent surtout le bénin : 623 flux bénins (3,1 %) contre 15 malveillants. Aucun flux n'apparaît dans les deux classes avec les mêmes valeurs, et aucune colonne n'est constante.

Il reste **268 661 flux** : 19 123 bénins (7,1 %) et 249 538 malveillants.
""",

"A4": r"""
**Interprétation.** La fuite est massive :

- l'adresse **9.9.9.11** (un serveur Quad9) reçoit 150 868 flux malveillants et **aucun** bénin, qui utilise 9.9.9.9. Les machines 192.168.20.144 et 192.168.20.204 à .206 n'envoient que du malveillant ;
- un Random Forest qui ne voit **que l'horodatage** classe parfaitement tous les flux (exactitude équilibrée 1,000), puisque les classes ont été capturées à des dates différentes. L'IP source seule donne 0,98 et l'IP de destination seule 0,89. Seuls les ports n'apportent presque rien (0,57), le port 443 étant commun aux deux classes.

Ces colonnes décrivent le montage du laboratoire, pas le comportement du flux : sur un autre réseau, à une autre date, elles n'auraient plus aucun sens. Elles sont donc **exclues** des variables. Ce test montre aussi qu'un score parfait sur ce dataset ne prouve rien tant qu'on n'a pas vérifié ce que le modèle utilise.
""",

"A6": r"""
**Interprétation.** Les deux découpages ont les mêmes effectifs : 188 061 flux d'entraînement, 40 299 de validation et 40 301 de test, avec les mêmes proportions de classes et d'outils.

La différence est dans le contenu. Avec le découpage aléatoire, la moitié des flux du test (51 %) a un voisin quasi identique dans le train (distance inférieure à 0,05), et 81 % sont à moins de 0,2 ; la distance médiane est de **0,046**. Avec le découpage temporel, la médiane monte à **0,167** et un groupe de flux du test est nettement éloigné de tout ce que le train contient (le pic à droite de la figure) : ce sont des flux capturés plus tard, au comportement un peu différent.

Le découpage aléatoire évalue donc surtout la capacité à reconnaître des flux déjà presque vus ; le découpage **temporel**, plus exigeant, est retenu comme découpage principal. L'écart de score entre les deux sera mesuré en partie D.
""",

"A7": r"""
**Interprétation.** Le train temporel contient 13 386 flux bénins pour 174 675 malveillants (7,1 % de bénin), et la validation garde la même proportion.

Toutes les méthodes donnent des scores très élevés (F1 macro entre 0,994 et 0,998) : même sans équilibrage, ce modèle reconnaît presque parfaitement les deux classes. C'est un premier signe que la tâche est facile sur ce dataset, ce qui renforce l'intérêt du test de généralisation (A.9, partie D).

Le **sous-échantillonnage** obtient les meilleurs résultats : F1 bénin 0,9955, rappel bénin 1,000 et MCC 0,9952, en s'entraînant sur seulement 26 772 flux. SMOTE suit (MCC 0,9940). La pondération des classes fait ici légèrement moins bien que l'absence d'équilibrage (0,9874 contre 0,9885). Les écarts restent faibles (moins de 0,01 de MCC) et ne portent que sur un jeu de validation : la méthode retenue (meilleur MCC, enregistrée dans `config_l2.json`) sera reconfirmée avec les modèles de la partie C.
""",

"A8": r"""
**Interprétation.**

- **15 variables** sont passées en `log1p` : celles qui sont positives et très asymétriques (asymétrie supérieure à 2), en premier lieu les débits (176 et 94) et les volumes d'octets. Les asymétries et coefficients de variation, déjà proches d'une distribution symétrique ou pouvant être négatifs, ne sont pas transformés.
- **5 variables redondantes** sont retirées. La variance et l'écart-type d'une même grandeur ont une corrélation de rang de 1, puisque l'un est la racine de l'autre : on garde la variance. `PacketTimeMean` suit de très près la dispersion des temps (0,963) et `FlowBytesReceived` suit `FlowBytesSent` (0,957), un tunnel renvoyant à peu près autant qu'il envoie.
- Il reste **24 variables finales**, dont 13 transformées par `log1p` (deux des 15 variables asymétriques font partie des variables retirées). Après standardisation, le train a une moyenne de 0 et un écart-type de 1 ; la validation a une moyenne de 0,11, ce qui est attendu puisque le scaler n'a pas été réajusté sur elle.
""",

"A9a": r"""
**Interprétation.** Le fichier augmenté contient 105 160 flux, mais seulement **5 258 profils distincts** : chaque flux réel y est simplement recopié 20 fois. Ces copies n'apportent aucune information et multiplieraient artificiellement le poids de chaque flux dans les scores. Nous utilisons donc uniquement les **5 258 flux réels** : 2 304 dnstt, 1 502 tcp-over-dns et 1 452 tuns, capturés du 27 octobre au 4 novembre 2021. Les colonnes sont exactement celles de CIRA, ce qui permet d'appliquer le même traitement sans réextraire les variables des PCAP.

HKD ne contient **que des tunnels**, aucun trafic bénin. Il mesurera le taux de détection des outils inconnus ; les fausses alertes, elles, seront mesurées sur le test CIRA.
""",

"A9b": r"""
**Interprétation.** Le nettoyage ne supprime aucun flux HKD : les variables sont complètes et sans doublon (le seul code -10 correspondait à un écart-type nul et a été remplacé par 0). Après transformation avec le scaler du train CIRA, il n'y a aucune valeur manquante.

En revanche, HKD est **très éloigné** de tout ce que contient CIRA :
- les flux HKD durent beaucoup plus longtemps (médiane de 90 s pour dnstt et environ 120 s pour tcp-over-dns et tuns, contre 34 s pour les tunnels CIRA), transportent plus d'octets, et leurs paquets sont répartis sur toute la durée du flux (médiane des instants des paquets de 23 à 61 s depuis le début du flux, contre 0,14 s pour les tunnels CIRA, dont la plupart des paquets arrivent juste au début) ;
- tcp-over-dns et tuns sont très réguliers : presque tous leurs flux durent environ 120 s, avec des volumes quasi constants ;
- **aucun** flux HKD n'a de voisin à moins de 0,2 dans le train CIRA, alors que c'est le cas de 52 % du test CIRA. La distance médiane va de 1,07 (tuns) à 2,06 (tcp-over-dns), contre 0,16 pour le test CIRA.

Le test HKD mélange donc deux difficultés : des **outils nouveaux** et un **autre environnement de capture** (autre laboratoire, 2021, serveur DoH et proxy différents). Un échec sur HKD ne pourra pas être attribué aux seuls outils ; il faudra le dire en partie D. Les auteurs de HKD ont eux-mêmes observé que leur modèle entraîné sur CIRA classait presque tous ces flux comme du DoH normal.
""",

"A10": r"""
**Interprétation.** Toutes les vérifications de la checklist A.11 sont validées, y compris pour le jeu externe HKD. Les jeux prêts pour les modèles sont dans `data/processed/` et le scaler dans `models/`. La partie A est terminée.
""",

"L1": r"""
**Interprétation.** Le niveau 1 compte **1 167 136 flux** (269 643 DoH, 897 493 HTTPS non-DoH). Il a le même problème de dates : le HTTPS non-DoH s'arrête le 14 janvier 2020, alors que le DoH continue jusqu'au 1er avril avec la partie malveillante. Tout flux postérieur au 14 janvier est donc du DoH, et l'horodatage est exclu ici aussi.

Le nettoyage retire 8 028 lignes incomplètes, et surtout **139 353 doublons de HTTPS non-DoH** (15,5 % de cette classe). 326 profils de flux identiques apparaissaient dans les deux classes ; les 652 lignes correspondantes sont retirées, car aucun modèle ne pourrait les classer. Il reste **1 018 465 flux** : 268 335 DoH et 750 130 non-DoH.
""",
}
