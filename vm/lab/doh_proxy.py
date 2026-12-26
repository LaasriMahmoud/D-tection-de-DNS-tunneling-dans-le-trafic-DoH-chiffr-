#!/usr/bin/env python3
"""Proxy DoH local pour le lab (remplace cloudflared proxy-dns, retiré fin 2026).

Écoute les requêtes DNS en UDP sur 127.0.0.1:53 et les transmet au serveur DoH
en HTTPS POST (RFC 8484, content-type application/dns-message), connexion TCP 443
réutilisée en keep-alive. C'est ce trafic 443 que l'on capture.

    sudo python3 doh_proxy.py --upstream https://192.168.56.30/dns-query --ca ~/doh.crt

Bibliothèque standard uniquement.
"""
import argparse
import http.client
import queue
import socket
import ssl
import threading
import time
from urllib.parse import urlparse

TIMEOUT = 5.0          # s par requête HTTPS
IDLE_MAX = 8.0         # s : au-delà, on considère la connexion keep-alive comme morte
ESSAIS = 3
POOL = 16              # connexions en parallèle : un tunnel (iodine…) garde plusieurs requêtes en vol


class _Conn:
    """Une connexion HTTPS, reconstruite sur erreur ou après inactivité."""

    def __init__(self, hote, port, chemin, ctx):
        self.hote, self.port, self.chemin, self.ctx = hote, port, chemin, ctx
        self.conn, self.dernier = None, 0.0

    def _fermer(self):
        try:
            self.conn.close()
        except Exception:
            pass
        self.conn = None

    def resoudre(self, requete, entetes):
        if self.conn is not None and time.monotonic() - self.dernier > IDLE_MAX:
            self._fermer()
        for essai in range(ESSAIS):
            try:
                if self.conn is None:
                    self.conn = http.client.HTTPSConnection(self.hote, self.port, context=self.ctx, timeout=TIMEOUT)
                self.conn.request("POST", self.chemin, body=requete, headers=entetes)
                rep = self.conn.getresponse()
                corps = rep.read()
                if rep.status != 200:
                    raise OSError(f"HTTP {rep.status}")
                self.dernier = time.monotonic()
                return corps
            except (OSError, http.client.HTTPException):
                self._fermer()
                if essai == ESSAIS - 1:
                    raise


class ClientDoH:
    """Pool de connexions HTTPS : donne du débit aux outils de tunnel (requêtes concurrentes)."""

    def __init__(self, url, ca):
        u = urlparse(url)
        self.hote, self.port, self.chemin = u.hostname, u.port or 443, u.path or "/dns-query"
        ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
        self.libres = queue.Queue()
        for _ in range(POOL):
            self.libres.put(_Conn(self.hote, self.port, self.chemin, ctx))

    def resoudre(self, requete: bytes) -> bytes:
        entetes = {"content-type": "application/dns-message", "accept": "application/dns-message"}
        c = self.libres.get()
        try:
            return c.resoudre(requete, entetes)
        finally:
            self.libres.put(c)


def servir(adresse, port, client):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((adresse, port))
    print(f"proxy DoH à l'écoute sur {adresse}:{port} -> {client.hote}:{client.port}{client.chemin}", flush=True)

    def traiter(requete, origine):
        try:
            srv.sendto(client.resoudre(requete), origine)
        except Exception as e:
            print("erreur:", e, flush=True)

    while True:
        requete, origine = srv.recvfrom(4096)
        threading.Thread(target=traiter, args=(requete, origine), daemon=True).start()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--upstream", required=True)
    p.add_argument("--ca")
    p.add_argument("--address", default="127.0.0.1")
    p.add_argument("--port", type=int, default=53)
    a = p.parse_args()
    servir(a.address, a.port, ClientDoH(a.upstream, a.ca))
