"""python -m unittest discover tests"""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE / "src"))
import canonique as can
import modeles as mod
from extracteur_pcap import extraire

C, S = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 53])


def paquet(aller, charge):
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40 + charge, 1, 0x4000, 64, 6, 0, *((C, S) if aller else (S, C)))
    ports = (50000, 443) if aller else (443, 50000)
    return ip + struct.pack(">HHIIBBHHH", *ports, 1, 1, 0x50, 0x10, 1000, 0, 0) + b"x" * charge


def ecrire(chemin, paquets, liaison=1, ng=False):
    """paquets : (temps, aller, charge)."""
    tete = {1: b"\0" * 12 + b"\x08\x00", 113: b"\0" * 14 + b"\x08\x00", 101: b""}[liaison]
    with open(chemin, "wb") as f:
        if ng:
            f.write(struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28))
            f.write(struct.pack("<IIHHII", 1, 20, liaison, 0, 0, 20))
        else:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, liaison))
        for t, aller, charge in paquets:
            d = tete + paquet(aller, charge)
            if liaison == 1:
                d = d.ljust(60, b"\0")                # bourrage Ethernet
            us = round(t * 1e6)
            if ng:
                b = d.ljust((len(d) + 3) // 4 * 4, b"\0")
                f.write(struct.pack("<IIIIIII", 6, 32 + len(b), 0, us >> 32, us & 0xFFFFFFFF, len(d), len(d))
                        + b + struct.pack("<I", 32 + len(b)))
            else:
                f.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(d), len(d)) + d)


ECHANGE = [(1000 + i * 0.1, i % 2 == 0, [0, 120, 0, 480][i % 4]) for i in range(40)]


class Extracteur(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def variables(self, paquets, **k):
        ecrire(self.d / "a.pcap", paquets, **k)
        return can.variables_canoniques(extraire(self.d / "a.pcap"))

    def test_independant_de_l_interface(self):
        ref = self.variables(ECHANGE, liaison=1)
        for k in ({"liaison": 113}, {"liaison": 101}, {"liaison": 1, "ng": True}):
            pd.testing.assert_frame_equal(ref, self.variables(ECHANGE, **k))

    def test_sens_client_serveur(self):
        """Le premier paquet vient du serveur : le client doit rester la source."""
        ecrire(self.d / "b.pcap", ECHANGE[1:])
        f = extraire(self.d / "b.pcap").iloc[0]
        self.assertEqual((f["SourceIP"], f["DestinationPort"]), ("10.0.0.1", 443))

    def test_inactivite_ouvre_un_flux(self):
        self.assertEqual(len(self.variables(ECHANGE + [(t + 100, a, c) for t, a, c in ECHANGE])), 2)

    def test_correction_csv_egale_pcap(self):
        """Corriger la sortie DoHLyzer d'une capture SLL redonne les tailles du PCAP."""
        ecrire(self.d / "c.pcap", ECHANGE, liaison=113)
        brut = extraire(self.d / "c.pcap", mode="dohlyzer")
        a = can.variables_canoniques(can.corriger_csv(brut, 16))
        pd.testing.assert_frame_equal(a, can.variables_canoniques(extraire(self.d / "c.pcap")), check_dtype=False)


class Donnees(unittest.TestCase):
    def test_decoupages(self):
        for nom, col in (("l2_v2", "source"), ("l1_v2", "origine")):
            t = pd.read_parquet(RACINE / "data" / "processed" / f"{nom}.parquet", columns=[col, "split"])
            self.assertTrue((pd.crosstab(t[col], t["split"]) > 0).all().all(), nom)

    def test_aucun_artefact_d_entete(self):
        t = pd.read_parquet(RACINE / "data" / "processed" / "l2_v2.parquet", columns=["PacketLengthMode", "label"])
        for y in (0, 1):
            modes = set(t.loc[t["label"] == y, "PacketLengthMode"])
            self.assertTrue({40, 52} <= modes)
            self.assertFalse({42, 46, 54} & modes)

    def test_seuil_plancher(self):
        self.assertEqual(mod.seuil_fausses_alertes(np.zeros(100)), 0.5)


if __name__ == "__main__":
    unittest.main()
