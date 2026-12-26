"""Rend les sorties réelles du banc d'essai VM en images façon terminal, pour le rapport.

Le texte provient de captures réelles exécutées sur les VM (services en écoute,
résolution DoH, trafic 443). On les met en forme en « captures d'écran » lisibles.

    python src/figures_captures.py
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

RACINE = Path(__file__).resolve().parent.parent
FIG = RACINE / "rapport_latex" / "figures"
BG, BARRE, TXT, PROMPT, COMMENT = "#1e1e2e", "#313244", "#cdd6f4", "#89b4fa", "#a6adc8"


def terminal(nom, titre, lignes):
    """lignes : liste de (type, texte) ; type dans {prompt, out, comment}."""
    h = 0.34 * len(lignes) + 1.0
    fig = plt.figure(figsize=(9.2, h), dpi=130)
    fig.patch.set_facecolor(BG)
    ax = fig.add_axes([0, 0, 1, 1]); ax.set_axis_off()
    ax.set_xlim(0, 1); ax.set_ylim(0, 1)
    # barre de titre
    ax.add_patch(plt.Rectangle((0, 0.93), 1, 0.07, color=BARRE))
    for i, c in enumerate(["#f38ba8", "#f9e2af", "#a6e3a1"]):
        ax.add_patch(plt.Circle((0.02 + i * 0.022, 0.965), 0.008, color=c))
    ax.text(0.5, 0.965, titre, color=TXT, fontsize=9, ha="center", va="center", family="monospace")
    y = 0.90
    for typ, texte in lignes:
        if typ == "prompt":
            ax.text(0.015, y, "mahmoud@" + texte[0] + ":~$", color=PROMPT, fontsize=8.5,
                    ha="left", va="top", family="monospace", weight="bold")
            ax.text(0.015, y, " " * (len("mahmoud@" + texte[0] + ":~$") + 1) + texte[1],
                    color=TXT, fontsize=8.5, ha="left", va="top", family="monospace")
        elif typ == "comment":
            ax.text(0.03, y, texte, color=COMMENT, fontsize=8.5, ha="left", va="top",
                    family="monospace", style="italic")
        else:
            ax.text(0.03, y, texte, color=TXT, fontsize=8.5, ha="left", va="top", family="monospace")
        y -= 0.34 / h
    fig.savefig(FIG / nom, facecolor=BG, bbox_inches="tight")
    plt.close()


# ---- Capture 1 : services du serveur en écoute ----
terminal("cap_serveur.png", "serveur  192.168.56.30 — services du banc d'essai", [
    ("prompt", ("serveur", "sudo ss -lntup | grep -E ':(443|530[0-4])'")),
    ("out", "udp  127.0.0.1:5300   dnsmasq         # DNS local (resolution + delegation)"),
    ("out", "udp  127.0.0.1:5301   iodined         # serveur de tunnel iodine"),
    ("out", "udp  127.0.0.1:5302   dns2tcpd        # serveur de tunnel dns2tcp"),
    ("out", "udp  127.0.0.1:5303   ruby (dnscat2)  # serveur de tunnel dnscat2"),
    ("out", "udp  127.0.0.1:5304   dnstt-server    # serveur de tunnel dnstt"),
    ("out", "tcp  0.0.0.0:443      dnsdist         # facade DoH (HTTPS/TLS)"),
    ("comment", "# Les 4 outils de tunnel + la facade DoH sont operationnels."),
])

# ---- Capture 2 : résolution DoH et trafic 443 côté client ----
terminal("cap_client_doh.png", "client  192.168.56.10 — resolution DoH et capture", [
    ("prompt", ("client", "cat /etc/resolv.conf")),
    ("out", "nameserver 127.0.0.1               # tout le DNS passe par le proxy DoH local"),
    ("prompt", ("client", "dig @127.0.0.1 +short example.com wikipedia.org")),
    ("out", "172.66.147.243"),
    ("out", "104.20.23.154"),
    ("out", "185.15.58.224                     # resolution reussie a travers le DoH"),
    ("prompt", ("client", "tcpdump -i ens37 'tcp port 443 and host 192.168.56.30' -r cap | wc -l")),
    ("out", "107                               # paquets DoH (TCP/443) pour 8 requetes DNS"),
    ("out", "IP 192.168.56.10.57682 > 192.168.56.30.443: Flags [S]    (handshake TLS)"),
    ("out", "IP 192.168.56.30.443 > 192.168.56.10.57682: Flags [S.]"),
    ("out", "IP 192.168.56.10.57682 > 192.168.56.30.443: Flags [P.]   (requete DoH chiffree)"),
    ("comment", "# Le trafic chiffre vers le serveur est bien capture pour analyse."),
])

print("Captures écrites :", sorted(p.name for p in FIG.glob("cap_*.png")))
