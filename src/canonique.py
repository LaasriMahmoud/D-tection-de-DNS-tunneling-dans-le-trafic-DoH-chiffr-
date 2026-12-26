"""Variables canoniques : indépendantes de l'interface de capture et du sens d'ouverture du flux.

Corrige quatre défauts des CSV CIRA et de la première préparation (preuves dans le notebook 02) :
1. en-tête de capture : 14 octets pour le bénin, 16 pour le malveillant -> tailles au niveau IP ;
2. sens inversé (SourcePort = 443) après la coupure d'un flux -> client = côté sans le port 443 ;
3. découpage du niveau 1 qui ne laissait que du DoH malveillant en validation et en test ;
4. découpage du niveau 2 qui mettait Firefox dans le train et Chrome dans le test.

`variables_canoniques` s'applique aussi bien aux CSV CIRA corrigés qu'à la sortie de
`extracteur_pcap.extraire` (captures HKD ou VM).
"""
from pathlib import Path

import numpy as np
import pandas as pd

import preparation as prep

ENTETE_BENIN, ENTETE_MALVEILLANT = 14, 16   # Ethernet, Linux cooked (SLL)
ACK_COMPLETE, ACK_REEL = 46, 40             # ACK de 40 octets complété à 46 par Ethernet

# Dépendent des options TCP du système d'exploitation (ACK de 40 ou 52 octets)
DEPENDANTES_OS = ["PacketLengthMedian", "PacketLengthMode", "PacketLengthSkewFromMedian", "PacketLengthSkewFromMode"]
# Dépendent de la durée de la session et de la coupure à 120 s de l'extracteur
DEPENDANTES_COUPURE = ["Duration", "NbPaquets", "OctetsTotal"]

TOUTES = ["Duration", "NbPaquets", "OctetsTotal", "PartEnvoyee", "DebitOctets", "DebitPaquets",
          "PacketLengthMean", "PacketLengthVariance", "PacketLengthCoefficientofVariation", *DEPENDANTES_OS,
          "PacketTimeMedianRelative", "PacketTimeMeanRelative", "PacketTimeCoefficientofVariation",
          "PacketTimeSkewFromMedian"]
JEUX = {
    "canonique": TOUTES,
    "sans_os": [v for v in TOUTES if v not in DEPENDANTES_OS],
    "sans_os_ni_coupure": [v for v in TOUTES if v not in DEPENDANTES_OS + DEPENDANTES_COUPURE],
}
A_LOGGER = ["Duration", "NbPaquets", "OctetsTotal", "DebitOctets", "DebitPaquets",
            "PacketLengthMean", "PacketLengthVariance", "PacketLengthMedian", "PacketLengthMode"]


def corriger_csv(df: pd.DataFrame, entete) -> pd.DataFrame:
    """CSV DoHMeter -> tailles IP et sens client / serveur. `entete` : octets de liaison par flux."""
    df = df.copy()
    total = df["FlowBytesSent"] + df["FlowBytesReceived"]
    n = (total / df["PacketLengthMean"]).round()
    for c in ("PacketLengthMean", "PacketLengthMedian", "PacketLengthMode"):
        df[c] = df[c] - entete
    for c in ("PacketLengthMedian", "PacketLengthMode"):
        df[c] = df[c].where(df[c] != ACK_COMPLETE, ACK_REEL)
    # Le nombre de paquets par sens n'est pas publié : on le suppose égal (erreur mesurée sur HKD)
    envoye = (df["FlowBytesSent"] - entete * n / 2).clip(lower=0)
    recu = (df["FlowBytesReceived"] - entete * n / 2).clip(lower=0)
    inverse = (df["SourcePort"] == 443) & (df["DestinationPort"] != 443)
    df["FlowBytesSent"] = envoye.where(~inverse, recu)
    df["FlowBytesReceived"] = recu.where(~inverse, envoye)
    df["NbPaquets"] = n
    df["OctetsTotal"] = total - entete * n          # exact
    return df


def variables_canoniques(df: pd.DataFrame) -> pd.DataFrame:
    """Calcule les variables finales. Les flux de durée nulle donnent des NaN (non classables)."""
    X = pd.DataFrame(index=df.index)
    duree = df["Duration"].where(df["Duration"] > 0)
    total = df["OctetsTotal"] if "OctetsTotal" in df else df["FlowBytesSent"] + df["FlowBytesReceived"]
    X["Duration"], X["NbPaquets"], X["OctetsTotal"] = duree, df["NbPaquets"], total
    X["PartEnvoyee"] = df["FlowBytesSent"] / (df["FlowBytesSent"] + df["FlowBytesReceived"])
    X["DebitOctets"], X["DebitPaquets"] = total / duree, df["NbPaquets"] / duree
    X["PacketLengthMean"], X["PacketLengthVariance"] = df["PacketLengthMean"], df["PacketLengthVariance"]
    ecart = np.sqrt(df["PacketLengthVariance"])
    X["PacketLengthCoefficientofVariation"] = ecart / df["PacketLengthMean"]
    X["PacketLengthMedian"], X["PacketLengthMode"] = df["PacketLengthMedian"], df["PacketLengthMode"]
    sur = ecart.where(ecart > 0)
    X["PacketLengthSkewFromMedian"] = (3 * (df["PacketLengthMean"] - df["PacketLengthMedian"]) / sur).fillna(0)
    X["PacketLengthSkewFromMode"] = ((df["PacketLengthMean"] - df["PacketLengthMode"]) / sur).fillna(0)
    X["PacketTimeMedianRelative"] = df["PacketTimeMedian"] / duree
    X["PacketTimeMeanRelative"] = df["PacketTimeMean"] / duree
    X["PacketTimeCoefficientofVariation"] = df["PacketTimeCoefficientofVariation"]
    X["PacketTimeSkewFromMedian"] = df["PacketTimeSkewFromMedian"].replace(prep.CODE_ASYMETRIE_IMPOSSIBLE, 0.0)
    return X[TOUTES].replace([np.inf, -np.inf], np.nan)


def navigateur(df: pd.DataFrame) -> pd.Series:
    """Firefox a été capturé en décembre 2019, Chrome en janvier 2020 (vérifié avec par_navigateur/)."""
    return pd.Series(np.where(pd.to_datetime(df["TimeStamp"]) < "2020-01-01", "firefox", "chrome"), index=df.index)


def _finaliser(df, infos):
    """Variables + informations, sans lignes incomplètes, doublons ni conflits. Renvoie (table, journal)."""
    t = pd.concat([variables_canoniques(df), df[infos]], axis=1)
    journal = [("Départ", len(t))]
    t = t.dropna(subset=TOUTES)
    journal.append(("Durée nulle (non classable)", len(t)))
    t = t.drop_duplicates(TOUTES + ["label"])
    journal.append(("Doublons", len(t)))
    t = t[~t.duplicated(TOUTES, keep=False)]
    journal.append(("Mêmes variables, classes différentes", len(t)))
    return t.reset_index(drop=True), pd.DataFrame(journal, columns=["Étape", "Lignes restantes"])


def preparer_niveau2(dossier_csv: Path):
    df = prep.charger_niveau2(dossier_csv)
    df = corriger_csv(df, np.where(df["label"] == 1, ENTETE_MALVEILLANT, ENTETE_BENIN))
    df["source"] = df["outil"].where(df["label"] == 1, navigateur(df))
    t, journal = _finaliser(df, ["TimeStamp", "label", "outil", "source"])
    t["split"] = prep.decoupage_temporel(t, ["source"])
    return t, journal


def preparer_niveau1(dossier_csv: Path):
    """DoH contre non-DoH. Découpage temporel par origine : navigateur ou outil."""
    doh = prep.charger_niveau2(dossier_csv)
    doh["origine"] = doh["outil"].where(doh["label"] == 1, "doh_" + navigateur(doh))
    non = pd.read_csv(dossier_csv / "total" / "l1-nondoh.csv")
    non["origine"] = "nondoh_" + navigateur(non)
    df = pd.concat([doh, non], ignore_index=True)
    df["label"] = (~df["origine"].str.startswith("nondoh")).astype(int)
    malveillant = df["origine"].isin(prep.OUTILS)
    df = corriger_csv(df, np.where(malveillant, ENTETE_MALVEILLANT, ENTETE_BENIN))
    t, journal = _finaliser(df, ["TimeStamp", "label", "origine"])
    t["split"] = prep.decoupage_temporel(t, ["origine"])
    return t, journal


def preparer_pcap(chemin, label=None, outil=None):
    """Capture HKD ou VM -> variables canoniques (les flux non classables sont retirés)."""
    from extracteur_pcap import extraire
    brut = extraire(chemin)
    if not len(brut):
        return pd.DataFrame(columns=prep.COLONNES_ID + TOUTES)
    t = pd.concat([brut[prep.COLONNES_ID], variables_canoniques(brut)], axis=1).dropna(subset=TOUTES)
    if label is not None:
        t["label"], t["outil"] = label, outil
    return t.reset_index(drop=True)


def transformer(X: pd.DataFrame) -> pd.DataFrame:
    """log1p des volumes et débits (aucun paramètre appris)."""
    X = X.copy()
    for c in A_LOGGER:
        if c in X:
            X[c] = np.log1p(X[c])
    return X
