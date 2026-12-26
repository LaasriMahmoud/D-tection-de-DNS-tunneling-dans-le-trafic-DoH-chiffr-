"""Préparation du dataset CIRA-CIC-DoHBrw-2020 (partie A du plan).

Chaque fonction fait une seule étape et renvoie aussi de quoi remplir le journal de nettoyage,
pour que le notebook et le rapport utilisent exactement les mêmes chiffres.
"""
from pathlib import Path

import numpy as np
import pandas as pd

COLONNES_ID = ["SourceIP", "DestinationIP", "SourcePort", "DestinationPort", "TimeStamp"]
OUTILS = ["dns2tcp", "dnscat2", "iodine"]
# Valeurs écrites par DoHMeter quand une statistique ne peut pas être calculée
CODE_NON_CALCULABLE = -1
CODE_ASYMETRIE_IMPOSSIBLE = -10


# ───────────────────────── Chargement ─────────────────────────
def charger_niveau2(dossier_csv: Path) -> pd.DataFrame:
    """DoH bénin + DoH malveillant, avec l'outil de tunneling de chaque flux malveillant."""
    benin = pd.read_csv(dossier_csv / "total" / "l2-benign.csv")
    malveillant = pd.read_csv(dossier_csv / "total" / "l2-malicious.csv")

    # L'outil n'est pas dans l2-malicious.csv : on le retrouve dans les fichiers par outil
    par_outil = pd.concat([
        pd.read_csv(dossier_csv / "par_outil" / "CSVs" / o / "all.csv", usecols=COLONNES_ID).assign(outil=o)
        for o in OUTILS
    ]).drop_duplicates(COLONNES_ID)
    malveillant = malveillant.merge(par_outil, on=COLONNES_ID, how="left", validate="one_to_one")
    assert malveillant["outil"].notna().all(), "flux malveillants sans outil identifié"

    benin["outil"] = "aucun"
    df = pd.concat([benin, malveillant], ignore_index=True)
    df["label"] = (df["Label"] == "Malicious").astype(int)
    return df


def charger_niveau1(dossier_csv: Path) -> pd.DataFrame:
    """DoH (bénin et malveillant) contre HTTPS non-DoH."""
    df = pd.concat([pd.read_csv(dossier_csv / "total" / "l1-doh.csv"),
                    pd.read_csv(dossier_csv / "total" / "l1-nondoh.csv")], ignore_index=True)
    df["label"] = (df["Label"] == "DoH").astype(int)
    return df


def charger_hkd(dossier_hkd: Path) -> pd.DataFrame:
    """DoH-Tunnel-Traffic-HKD : flux réels (48 h par outil), sans le fichier augmenté.

    Le fichier Total-48h-Augmentation.csv contient chaque flux réel recopié 20 fois :
    il n'apporte aucune information nouvelle et gonflerait artificiellement les scores.
    """
    df = pd.read_csv(dossier_hkd / "DoH-CSVs" / "DoH-CSVs-48h" / "Total-48h.csv")
    df["outil"] = df["Label"]            # dnstt, tcp-over-dns ou tuns
    df["Label"] = "Malicious"            # tous les flux HKD sont des tunnels
    df["label"] = 1
    return df


def appliquer_transformation(df: pd.DataFrame, config: dict, scaler) -> pd.DataFrame:
    """Applique à de nouvelles données exactement la transformation apprise sur le train CIRA."""
    X = df[config["variables_finales"]].copy()
    for c in config["variables_log1p"]:
        X[c] = np.log1p(X[c])
    return pd.DataFrame(scaler.transform(X), columns=config["variables_finales"], index=df.index)


def colonnes_variables(df: pd.DataFrame) -> list:
    """Les variables statistiques du flux : tout sauf identifiants et étiquettes."""
    exclues = set(COLONNES_ID) | {"Label", "label", "outil", "split_temporel", "split_aleatoire"}
    return [c for c in df.columns if c not in exclues]


# ───────────────────────── Nettoyage ─────────────────────────
def nettoyer(df: pd.DataFrame):
    """Applique les étapes de nettoyage et renvoie (df_nettoyé, journal)."""
    journal = []

    def noter(etape, avant, apres):
        journal.append({"Étape": etape,
                        "Lignes avant": len(avant), "Lignes après": len(apres),
                        **{f"Supprimées ({n})": int((avant["Label"] == n).sum() - (apres["Label"] == n).sum())
                           for n in sorted(avant["Label"].unique())}})

    variables = colonnes_variables(df)

    # 1. Asymétrie impossible (-10) : elle n'apparaît que si l'écart-type est nul,
    #    c'est-à-dire si toutes les valeurs sont égales ; l'asymétrie vaut alors 0 par convention.
    paires = {"PacketLength": "PacketLengthStandardDeviation",
              "PacketTime": "PacketTimeStandardDeviation",
              "ResponseTimeTime": "ResponseTimeTimeStandardDeviation"}
    df = df.copy()
    for prefixe, ecart_type in paires.items():
        for col in (f"{prefixe}SkewFromMedian", f"{prefixe}SkewFromMode"):
            masque = df[col] == CODE_ASYMETRIE_IMPOSSIBLE
            corrigeables = masque & (df[ecart_type] == 0)
            df.loc[corrigeables, col] = 0.0
    journal.append({"Étape": "Asymétrie -10 avec écart-type nul remplacée par 0",
                    "Lignes avant": len(df), "Lignes après": len(df)})

    # 2. Lignes avec une statistique non calculable restante (-1, -10) ou manquante (NaN)
    avant = df
    invalide = df[variables].isin([CODE_NON_CALCULABLE, CODE_ASYMETRIE_IMPOSSIBLE]).any(axis=1)
    invalide |= df[variables].isnull().any(axis=1)
    invalide |= np.isinf(df[variables]).any(axis=1)
    df = df[~invalide]
    noter("Statistiques non calculables (-1, -10, NaN, inf)", avant, df)

    # 3. Doublons : mêmes valeurs pour toutes les variables (identifiants exclus)
    avant = df
    df = df.drop_duplicates(subset=variables + ["label"])
    noter("Doublons sur les variables", avant, df)

    # 4. Flux qui apparaîtraient dans les deux classes avec exactement les mêmes variables
    avant = df
    conflits = df.duplicated(subset=variables, keep=False)
    df = df[~conflits]
    noter("Mêmes variables, classes différentes", avant, df)

    # 5. Colonnes constantes
    constantes = [c for c in variables if df[c].nunique() <= 1]
    df = df.drop(columns=constantes)
    journal.append({"Étape": f"Colonnes constantes supprimées : {constantes or 'aucune'}",
                    "Lignes avant": len(df), "Lignes après": len(df)})

    return df.reset_index(drop=True), pd.DataFrame(journal).fillna(0)


# ───────────────────────── Découpage ─────────────────────────
def decoupage_temporel(df: pd.DataFrame, groupes, parts=(0.70, 0.15, 0.15)) -> pd.Series:
    """Dans chaque groupe (classe, outil…), les premiers flux dans le temps vont au train,
    les suivants à la validation, les derniers au test."""
    split = pd.Series(index=df.index, dtype="object")
    temps = pd.to_datetime(df["TimeStamp"])
    for _, g in df.groupby(groupes):
        ordre = temps.loc[g.index].sort_values(kind="stable").index
        n = len(ordre)
        fin_train, fin_val = int(n * parts[0]), int(n * (parts[0] + parts[1]))
        split.loc[ordre[:fin_train]] = "train"
        split.loc[ordre[fin_train:fin_val]] = "val"
        split.loc[ordre[fin_val:]] = "test"
    return split


def decoupage_aleatoire(df: pd.DataFrame, strate, parts=(0.70, 0.15, 0.15), graine=42) -> pd.Series:
    """Découpage aléatoire stratifié, pour comparaison avec le découpage temporel."""
    from sklearn.model_selection import train_test_split
    idx_train, idx_reste = train_test_split(df.index, train_size=parts[0], stratify=strate, random_state=graine)
    idx_val, idx_test = train_test_split(idx_reste, test_size=parts[2] / (parts[1] + parts[2]),
                                         stratify=strate.loc[idx_reste], random_state=graine)
    split = pd.Series(index=df.index, dtype="object")
    split.loc[idx_train], split.loc[idx_val], split.loc[idx_test] = "train", "val", "test"
    return split


# ───────────────────────── Transformation ─────────────────────────
def colonnes_log(df_train: pd.DataFrame, variables, seuil_asymetrie=2.0) -> list:
    """Variables positives et très asymétriques, auxquelles on applique log1p."""
    return [c for c in variables
            if df_train[c].min() >= 0 and abs(df_train[c].skew()) > seuil_asymetrie]


def paires_redondantes(df_train: pd.DataFrame, variables, seuil=0.95) -> pd.DataFrame:
    """Paires de variables dont la corrélation (Spearman) dépasse le seuil."""
    corr = df_train[variables].corr(method="spearman").abs()
    haut = corr.where(np.triu(np.ones(corr.shape, dtype=bool), k=1))
    paires = haut.stack().reset_index()
    paires.columns = ["Variable 1", "Variable 2", "Corrélation"]
    return paires[paires["Corrélation"] > seuil].sort_values("Corrélation", ascending=False)
