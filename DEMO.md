# Fiche de démonstration — jour de la soutenance

Objectif : montrer le détecteur **en action, en temps réel**, sur du trafic DoH
généré par le banc d'essai en machines virtuelles.

## Avant la soutenance (à préparer au calme)

1. **Démarrer les deux VM** (cliente `192.168.56.10`, serveur `192.168.56.30`).
2. **Monter le lab** :
   ```powershell
   ssh -i $HOME\.ssh\doh_lab mahmoud@192.168.56.30 "cd ~/lab; bash serveur.sh setup; bash serveur.sh start"
   ssh -i $HOME\.ssh\doh_lab mahmoud@192.168.56.10 "cd ~/lab; bash client.sh setup; bash client.sh start"
   ```
3. **Vérifier la résolution DoH** côté client (doit répondre via le proxy) :
   ```powershell
   ssh -i $HOME\.ssh\doh_lab mahmoud@192.168.56.10 "dig @127.0.0.1 example.com +short"
   ```
4. **Lancer le dashboard** (depuis la racine du projet) :
   ```powershell
   .venv\Scripts\streamlit run src/dashboard.py
   ```
   Il s'ouvre dans le navigateur (http://localhost:8501).

## Pendant la démonstration (ordre conseillé)

1. **Le rapport PDF** (`rapport_latex/main.pdf`) — table des matières, résumé : poser le sujet et l'ampleur (2 min).
2. **Le notebook 02** (correction des artefacts) — la preuve des 4 fuites et le passage de 99 % illusoire à un score honnête (3 min).
3. **Le dashboard temps réel** — le moment fort (4–5 min) :
   - cliquer **▶ Démarrer** (capture continue sur la VM) ;
   - cliquer **🌀 benin** : les flux arrivent, la plupart restent « Normal » ;
   - cliquer **🌀 iodine** (ou **dnscat2**) : les flux « Tunnel » apparaissent en rouge, le taux de signalement monte.
   - Commenter honnêtement : sur cet environnement **jamais vu**, le modèle brut signale aussi une part du bénin — c'est le **fossé de domaine** démontré dans le rapport, et la raison de la calibration.
4. **Le dépôt GitHub** — projet versionné et partagé avec l'équipe (1 min).

## Points à dire (lucidité = force du projet)

- Le modèle **détecte bien les tunnels** (63–96 % selon l'outil), y compris des outils nouveaux.
- Il **signale aussi du bénin** dans un environnement neuf : non déployable seul sans **réentraînement/calibration** locale.
- Un flux n'est jugé qu'une fois **terminé** (coupure ~120 s) : le « temps réel » est un **quasi temps réel**.

## En cas de pépin

- VM éteintes / lab non monté → le dashboard affiche « En attente de trafic » : refaire les étapes 1–3.
- Pas de trafic bénin → relancer **🌀 benin** ; Chromium est « best effort », les rafales `dig` suffisent.
- Démo sans VM possible de secours : montrer les **captures d'écran du chapitre 9** du rapport (résultats réels déjà obtenus).
