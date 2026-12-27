# Détection de DNS tunneling / DoH malveillant

Équipe : Lahrouf Hiba · Chaira Hajar · Laasri Mahmoud · Nacir Yassir

## Installation

```powershell
python -m venv .venv
```

```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Données brutes, à placer dans `data/raw/` : CIRA-CIC-DoHBrw-2020 (formulaire du CIC, `CSVs.zip`) et DoH-Tunnel-Traffic-HKD (université d'Hokkaido). Détails dans `data/FICHE_DATASET.md`.

## Ordre d'exécution

| Étape | Commande / fichier |
|---|---|
| 1. Description et première préparation | notebooks 00 et 01 |
| 2. Données corrigées | `python src/construire_v2.py donnees` |
| 3. Résultats des modèles | `python src/construire_v2.py resultats` |
| 4. Notebooks 02 et 03 | `python build_02_03.py`, depuis `notebooks/` |
| 5. Modèle de détection | `python src/detecter.py entrainer` |
| 6. Tests | `python -m unittest discover tests` |
| 7. Test en VM | `PROTOCOLE_VM.md` |

Les notebooks sont **générés** par les fichiers `build_*.py` : modifier ces fichiers, pas les notebooks.

## Dashboard temps réel (démo)

Tableau de bord web qui applique le modèle **en direct** sur le trafic généré par le banc d'essai (voir `DEMO.md` pour la procédure complète) :

```powershell
.venv\Scripts\streamlit run src/dashboard.py
```

Prérequis : lab démarré sur les deux VM et clé SSH `~/.ssh/doh_lab` en place. Depuis la barre latérale : **Démarrer** la capture, puis **Générer du trafic** (bénin / iodine / dns2tcp / dnscat2 / dnstt). Les KPI, graphiques et le tableau des flux se mettent à jour automatiquement.

## Quelles données utiliser ?

Pour les modèles : `l2_v2`, `l1_v2` et `hkd_v2`. Les anciens fichiers (`l2_train`, `l2_val`, `l2_test`, `l2_propre`, `l1_propre`, `hkd_test`, `hkd_propre`) contiennent les artefacts décrits dans le notebook 02 et ne servent plus qu'à la comparaison.
