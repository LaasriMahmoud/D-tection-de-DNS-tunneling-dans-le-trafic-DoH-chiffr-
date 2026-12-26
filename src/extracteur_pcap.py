"""Extraction des variables de flux depuis un PCAP, avec les mêmes définitions que DoHLyzer / DoHMeter.

Deux usages :
- mode "dohlyzer"  : reproduit les CSV publiés (taille de la trame, sens donné par le premier paquet).
                     Sert à VALIDER l'extracteur contre les CSV de référence de HKD.
- mode "canonique" : taille au niveau IP (indépendante de l'interface de capture) et client = côté
                     qui n'utilise pas le port 443. C'est le mode utilisé pour les modèles et les VM.

Aucune dépendance hors numpy / pandas. Lit les formats pcap et pcapng.

    python src/extracteur_pcap.py capture.pcap flux.csv
"""
import argparse
import struct
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

INACTIVITE = 40.0      # s sans paquet : le paquet suivant ouvre un nouveau flux
DUREE_MAX = 120.0      # s : au-delà, le flux est écrit et un nouveau commence
DUREE_PURGE = 90.0     # s : durée à partir de laquelle une purge écrit aussi les autres flux
PAQUETS_PURGE = 10_000
PORT_DOH = 443

# Taille de l'en-tête de liaison selon le type de capture (DLT)
LIAISONS = {1: 14, 113: 16, 276: 20, 0: 4, 108: 4, 101: 0, 12: 0, 14: 0, 228: 0, 229: 0}


# ───────────────────────── Lecture des fichiers ─────────────────────────
def _lire_pcap(f, entete):
    magie = entete[:4]
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
               b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
    ordre, unite = formats[magie]
    liaison = struct.unpack(ordre + "I", (entete + f.read(20))[20:24])[0] & 0xFFFF
    s = struct.Struct(ordre + "IIII")
    while True:
        h = f.read(16)
        if len(h) < 16:
            return
        sec, frac, capture, reel = s.unpack(h)
        donnees = f.read(capture)
        if len(donnees) < capture:      # capture interrompue
            return
        yield sec + frac / unite, donnees, reel, liaison


def _lire_pcapng(f):
    f.seek(0)
    ordre, interfaces = "<", []
    while True:
        h = f.read(8)
        if len(h) < 8:
            return
        if h[:4] == b"\x0a\x0d\x0d\x0a":            # nouvelle section
            bom = f.read(4)
            ordre = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            longueur = struct.unpack(ordre + "I", h[4:])[0]
            f.read(longueur - 12)
            interfaces = []
            continue
        type_bloc, longueur = struct.unpack(ordre + "II", h)
        corps = f.read(longueur - 8)
        if len(corps) < longueur - 8:
            return
        if type_bloc == 1:                           # description d'interface
            liaison, unite, p = struct.unpack(ordre + "H", corps[:2])[0], 1e6, 8
            while p + 4 <= len(corps) - 4:
                code, n = struct.unpack(ordre + "HH", corps[p:p + 4])
                if code == 0:
                    break
                if code == 9:                        # if_tsresol
                    r = corps[p + 4]
                    unite = 2.0 ** (r & 0x7F) if r & 0x80 else 10.0 ** r
                p += 4 + (n + 3) // 4 * 4
            interfaces.append((liaison, unite))
        elif type_bloc == 6:                         # paquet
            i, haut, bas, capture, reel = struct.unpack(ordre + "IIIII", corps[:20])
            liaison, unite = interfaces[i]
            yield ((haut << 32) | bas) / unite, corps[20:20 + capture], reel, liaison


def lire_paquets(chemin):
    """Produit (temps, ip_src, port_src, ip_dst, port_dst, taille_trame, taille_ip) pour le TCP/443."""
    with open(chemin, "rb", buffering=1 << 20) as f:
        entete = f.read(4)
        flux = _lire_pcapng(f) if entete == b"\x0a\x0d\x0d\x0a" else _lire_pcap(f, entete)
        for t, d, reel, liaison in flux:
            if liaison not in LIAISONS:
                raise ValueError(f"Type de capture non géré : DLT {liaison}")
            o = LIAISONS[liaison]
            if liaison == 1:
                while d[o - 2:o] in (b"\x81\x00", b"\x88\xa8"):   # VLAN
                    o += 4
            if len(d) < o + 20:
                continue
            version = d[o] >> 4
            if version == 4:
                if d[o + 9] != 6 or ((d[o + 6] << 8 | d[o + 7]) & 0x1FFF):
                    continue
                tcp, src, dst = o + (d[o] & 15) * 4, d[o + 12:o + 16], d[o + 16:o + 20]
                # Longueur 0 : segmentation déléguée à la carte réseau (TSO), on prend la trame
                taille_ip = (d[o + 2] << 8 | d[o + 3]) or reel - o
            elif version == 6:
                if d[o + 6] != 6:
                    continue
                tcp, src, dst = o + 40, d[o + 8:o + 24], d[o + 24:o + 40]
                taille_ip = (d[o + 4] << 8 | d[o + 5]) + 40
            else:
                continue
            if len(d) < tcp + 4:
                continue
            ps, pd_ = d[tcp] << 8 | d[tcp + 1], d[tcp + 2] << 8 | d[tcp + 3]
            if ps == PORT_DOH or pd_ == PORT_DOH:
                yield t, src, ps, dst, pd_, reel, taille_ip


# ───────────────────────── Statistiques d'un flux ─────────────────────────
def _stats(x, prefixe):
    """Mêmes définitions et mêmes codes (-1, -10) que DoHMeter."""
    noms = ["Variance", "StandardDeviation", "Mean", "Median", "Mode",
            "SkewFromMedian", "SkewFromMode", "CoefficientofVariation"]
    if len(x) == 0:
        valeurs = [-1.0] * 8
    else:
        a = np.asarray(x, dtype=float)
        var, moy, med = a.var(), a.mean(), np.median(a)
        compte = Counter(x)
        plus = max(compte.values())
        mode = min(v for v, n in compte.items() if n == plus)
        e = np.sqrt(var)
        valeurs = [var, e, moy, med, mode,
                   3 * (moy - med) / e if e else -10.0, (moy - mode) / e if e else -10.0,
                   e / moy if moy else -1.0]
    return {prefixe + n: v for n, v in zip(noms, valeurs)}


class _Flux:
    __slots__ = ("cle", "t", "taille", "aller")

    def __init__(self, cle):
        self.cle, self.t, self.taille, self.aller = cle, [], [], []

    def variables(self, canonique):
        ip_s, p_s, ip_d, p_d = self.cle
        aller = np.array(self.aller)
        if canonique and p_s == PORT_DOH and p_d != PORT_DOH:
            ip_s, p_s, ip_d, p_d, aller = ip_d, p_d, ip_s, p_s, ~aller
        taille, t = np.array(self.taille), np.array(self.t)
        duree = float(t.max() - t.min())
        envoye, recu = int(taille[aller].sum()), int(taille[~aller].sum())
        reponse = (aller[:-1] & ~aller[1:]).nonzero()[0]
        # arrondi à la microseconde : précision réelle des horodatages
        rep = np.round(t[reponse + 1] - t[reponse], 6).tolist()
        ip = lambda b: ".".join(map(str, b)) if len(b) == 4 else b.hex(":", 2)
        return {"SourceIP": ip(ip_s), "DestinationIP": ip(ip_d), "SourcePort": p_s, "DestinationPort": p_d,
                "TimeStamp": t[0], "Duration": duree,
                "FlowBytesSent": envoye, "FlowSentRate": envoye / duree if duree else -1.0,
                "FlowBytesReceived": recu, "FlowReceivedRate": recu / duree if duree else -1.0,
                **_stats(taille.tolist(), "PacketLength"),
                **_stats(np.round(t - t[0], 6).tolist(), "PacketTime"),
                **_stats(rep, "ResponseTimeTime"), "NbPaquets": len(t)}


# ───────────────────────── Assemblage des flux ─────────────────────────
def extraire(chemin, mode="canonique") -> pd.DataFrame:
    """Un PCAP -> un tableau de flux (mêmes colonnes que CIRA)."""
    assert mode in ("canonique", "dohlyzer")
    canonique = mode == "canonique"
    actifs, lignes = {}, []

    def purger(maintenant):
        for k in list(actifs):
            f = actifs[k]
            if maintenant is None or maintenant - f.t[-1] > INACTIVITE or f.t[-1] - f.t[0] > DUREE_PURGE:
                lignes.append(f.variables(canonique))
                del actifs[k]

    for n, (t, src, ps, dst, pd_, trame, ip) in enumerate(lire_paquets(chemin), 1):
        rang, aller = 0, True
        cle = (src, ps, dst, pd_)
        f = actifs.get((cle, 0))
        if f is None:
            inverse = (dst, pd_, src, ps)
            f = actifs.get((inverse, 0))
            if f is not None:
                cle, aller = inverse, False
        if f is None:
            f = actifs[(cle, 0)] = _Flux(cle)
        else:
            attente = INACTIVITE
            while t - f.t[-1] > attente:
                rang += 1
                attente += INACTIVITE
                suivant = actifs.get((cle, rang))
                if suivant is None:
                    f = actifs[(cle, rang)] = _Flux(cle)
                    break
                f = suivant
        f.t.append(t)
        f.taille.append(ip if canonique else trame)
        f.aller.append(aller)
        if n % PAQUETS_PURGE == 0 or f.t[-1] - f.t[0] > DUREE_MAX:
            purger(t)
    purger(None)
    df = pd.DataFrame(lignes)
    if len(df):
        df = df.sort_values("TimeStamp", kind="stable").reset_index(drop=True)
        df["TimeStamp"] = pd.to_datetime(df["TimeStamp"], unit="s")
    return df


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="PCAP -> variables de flux")
    p.add_argument("pcap", type=Path)
    p.add_argument("csv", type=Path)
    p.add_argument("--mode", choices=["canonique", "dohlyzer"], default="canonique")
    a = p.parse_args()
    res = extraire(a.pcap, a.mode)
    res.to_csv(a.csv, index=False)
    print(f"{len(res)} flux écrits dans {a.csv}")
