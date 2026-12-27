"""Tableau de bord temps réel du détecteur de DNS tunneling (DoH).

Branché sur la VM cliente du banc d'essai : récupère en continu les captures
fermées, en extrait les flux, les classe avec le modèle entraîné sur CIRA et
affiche les statistiques en direct — une démonstration « comme en production ».

Lancement (depuis la racine du projet) :

    .venv/Scripts/streamlit run src/dashboard.py

Prérequis : lab démarré sur les deux VM (serveur.sh / client.sh), client qui
résout via le proxy DoH, et clé SSH `~/.ssh/doh_lab` (voir vm/donner_acces.ps1).
Rappel honnête : un flux n'est jugé qu'une fois terminé (coupure ~120 s) ; le
« temps réel » est donc un quasi temps réel, comme indiqué dans le rapport.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
import detecter as det  # noqa: E402

RACINE = Path(__file__).resolve().parent.parent
BLEU, ROUGE = "#0054a6", "#c0392b"   # Normal / Tunnel (distinguables, légende + table)

st.set_page_config(page_title="Détecteur DoH — temps réel", page_icon="🛰️", layout="wide")


# ───────────────────────── SSH / récupération des captures ─────────────────────────
def _ssh_base(cfg):
    return ["ssh", "-i", cfg["cle"], "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "ConnectTimeout=5", f"{cfg['user']}@{cfg['ip']}"]


def ssh_run(cfg, commande, timeout=20):
    """Exécute une commande sur la VM. Renvoie (ok, sortie, erreur)."""
    try:
        r = subprocess.run(_ssh_base(cfg) + [commande], capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, r.stdout.strip(), r.stderr.strip()
    except Exception as e:  # noqa: BLE001
        return False, "", str(e)


def fichiers_fermes(cfg):
    """Liste les captures .pcap closes (on ignore la plus récente, encore en écriture)."""
    ok, sortie, _ = ssh_run(cfg, f"ls -1 {cfg['dossier']}/live-*.pcap 2>/dev/null")
    if not ok or not sortie:
        return []
    fichiers = sorted(sortie.splitlines())
    return fichiers[:-1]   # la dernière est en cours d'écriture


def rapatrier(cfg, distant, local_dir):
    """Copie un fichier de la VM vers le PC. Renvoie le chemin local ou None."""
    local = Path(local_dir) / Path(distant).name
    scp = ["scp", "-i", cfg["cle"], "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
           "-o", "ConnectTimeout=5", f"{cfg['user']}@{cfg['ip']}:{distant}", str(local)]
    try:
        r = subprocess.run(scp, capture_output=True, text=True, timeout=30)
        return local if r.returncode == 0 else None
    except Exception:  # noqa: BLE001
        return None


def demarrer_capture(cfg):
    """Dépose capture_live.sh sur la VM et lance la capture continue en tâche de fond."""
    script = RACINE / "vm" / "lab" / "capture_live.sh"
    scp = ["scp", "-i", cfg["cle"], "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
           str(script), f"{cfg['user']}@{cfg['ip']}:~/capture_live.sh"]
    subprocess.run(scp, capture_output=True, text=True, timeout=20)
    cmd = (f"sudo pkill -f capture_live.sh 2>/dev/null; sudo pkill tcpdump 2>/dev/null; "
           f"mkdir -p {cfg['dossier']}; nohup bash ~/capture_live.sh {cfg['iface']} {cfg['fenetre']} "
           f"{cfg['dossier']} > ~/capture_live.log 2>&1 & echo lancee")
    return ssh_run(cfg, cmd, timeout=15)


def arreter_capture(cfg):
    return ssh_run(cfg, "sudo pkill -f capture_live.sh 2>/dev/null; sudo pkill tcpdump 2>/dev/null; echo stop")


def generer_trafic(cfg, outil, duree):
    """Lance un scénario (génération de trafic) en tâche de fond, sans toucher la capture live."""
    cmd = (f"nohup bash ~/lab/scenario.sh {outil} {duree} /tmp/gen_{outil}.pcap "
           f"> ~/doh-lab-logs/gen_{outil}.log 2>&1 & echo lance {outil}")
    return ssh_run(cfg, cmd, timeout=15)


# ───────────────────────── Modèle ─────────────────────────
@st.cache_resource
def charger_modele():
    return det.charger_detecteur()


def classer(fichier, detecteur, serveur_ip):
    """Capture -> flux classés (score + alerte)."""
    serveurs = [serveur_ip] if serveur_ip else None
    t = det.lire_captures([str(fichier)], serveurs=serveurs)
    return det.predire(t, detecteur)


# ───────────────────────── État ─────────────────────────
if "flux" not in st.session_state:
    st.session_state.flux = pd.DataFrame()
    st.session_state.traites = set()
    st.session_state.cache_dir = tempfile.mkdtemp(prefix="doh_live_")
    st.session_state.capture_on = False
    st.session_state.journal = []


def log(msg):
    st.session_state.journal.insert(0, msg)
    st.session_state.journal = st.session_state.journal[:8]


# ───────────────────────── Barre latérale (configuration) ─────────────────────────
st.sidebar.header("⚙️ Banc d'essai")
cfg = {
    "ip": st.sidebar.text_input("VM cliente (IP)", "192.168.56.10"),
    "user": st.sidebar.text_input("Utilisateur SSH", "mahmoud"),
    "cle": st.sidebar.text_input("Clé SSH", str(Path.home() / ".ssh" / "doh_lab")),
    "dossier": st.sidebar.text_input("Dossier captures (VM)", "~/captures_live"),
    "iface": st.sidebar.text_input("Interface", "ens37"),
    "fenetre": st.sidebar.number_input("Fenêtre de capture (s)", 10, 120, 30, step=5),
}
serveur_ip = st.sidebar.text_input("Serveur DoH (filtre IP)", "192.168.56.30")
intervalle = st.sidebar.number_input("Rafraîchissement (s)", 3, 60, 6, step=1)
auto = st.sidebar.toggle("Interrogation automatique", value=True)

st.sidebar.divider()
st.sidebar.subheader("Capture continue")
c1, c2 = st.sidebar.columns(2)
if c1.button("▶ Démarrer", use_container_width=True):
    ok, out, err = demarrer_capture(cfg)
    st.session_state.capture_on = ok
    log(f"Capture démarrée : {out or err}")
if c2.button("⏹ Arrêter", use_container_width=True):
    arreter_capture(cfg)
    st.session_state.capture_on = False
    log("Capture arrêtée")

st.sidebar.subheader("Générer du trafic")
duree = st.sidebar.number_input("Durée (s)", 30, 600, 120, step=30)
for outil in ["benin", "iodine", "dns2tcp", "dnscat2", "dnstt"]:
    if st.sidebar.button(f"🌀 {outil}", use_container_width=True):
        ok, out, err = generer_trafic(cfg, outil, duree)
        log(f"Trafic {outil} : {out or err}")

st.sidebar.divider()
if st.sidebar.button("🗑️ Réinitialiser les statistiques", use_container_width=True):
    st.session_state.flux = pd.DataFrame()
    st.session_state.traites = set()
    log("Statistiques réinitialisées")


# ───────────────────────── Collecte + affichage ─────────────────────────
def collecter(detecteur):
    """Récupère et classe les nouvelles captures ; met à jour l'état."""
    nouveaux = [f for f in fichiers_fermes(cfg) if f not in st.session_state.traites]
    for distant in nouveaux:
        st.session_state.traites.add(distant)
        local = rapatrier(cfg, distant, st.session_state.cache_dir)
        if local is None:
            continue
        try:
            t = classer(local, detecteur, serveur_ip)
        except Exception as e:  # noqa: BLE001
            log(f"Erreur sur {Path(distant).name} : {e}")
            continue
        if len(t):
            st.session_state.flux = pd.concat([st.session_state.flux, t], ignore_index=True)
        log(f"{Path(distant).name} : {len(t)} flux")
    return len(nouveaux)


def afficher(detecteur):
    collecter(detecteur)
    f = st.session_state.flux

    total = len(f)
    signales = int(f["alerte"].sum()) if total else 0
    taux = (signales / total * 100) if total else 0.0
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Flux analysés", total)
    k2.metric("Signalés « tunnel »", signales)
    k3.metric("Taux de signalement", f"{taux:.1f} %")
    k4.metric("Fichiers traités", len(st.session_state.traites))

    if not total:
        st.info("En attente de trafic… Démarre la capture, puis génère du trafic depuis la barre latérale.")
        return

    f = f.copy()
    f["Classe"] = f["alerte"].map({True: "Tunnel", False: "Normal"})
    couleur = alt.Color("Classe:N", scale=alt.Scale(domain=["Normal", "Tunnel"], range=[BLEU, ROUGE]),
                        legend=alt.Legend(title="Décision"))

    g1, g2 = st.columns(2)
    with g1:
        st.caption("Flux dans le temps (ordre d'arrivée)")
        fa = f.reset_index().rename(columns={"index": "N° flux"})
        st.altair_chart(
            alt.Chart(fa).mark_circle(size=55, opacity=0.7).encode(
                x=alt.X("N° flux:Q"), y=alt.Y("score:Q", title="probabilité « tunnel »"),
                color=couleur, tooltip=["N° flux", "score", "Classe"]),
            use_container_width=True)
    with g2:
        st.caption("Distribution des probabilités")
        st.altair_chart(
            alt.Chart(f).mark_bar(opacity=0.8).encode(
                x=alt.X("score:Q", bin=alt.Bin(maxbins=25), title="probabilité « tunnel »"),
                y=alt.Y("count():Q", title="nombre de flux"), color=couleur),
            use_container_width=True)

    st.caption("Derniers flux classés")
    cols = [c for c in ["capture", "DestinationIP", "Duration", "NbPaquets", "OctetsTotal", "score", "Classe"] if c in f]
    st.dataframe(f[cols].tail(15).iloc[::-1], use_container_width=True, hide_index=True)


# ───────────────────────── En-tête ─────────────────────────
detecteur = charger_modele()
etat = "🟢 capture active" if st.session_state.capture_on else "⚪ capture arrêtée"
st.title("🛰️ Détecteur de DNS tunneling (DoH) — temps réel")
st.caption(f"Modèle entraîné sur CIRA · seuil {detecteur['seuil']:.3f} · "
           f"{detecteur['flux_locaux']} flux locaux de calibration · {etat}")

if auto:
    @st.fragment(run_every=f"{intervalle}s")
    def boucle():
        afficher(detecteur)
    boucle()
else:
    if st.button("🔄 Rafraîchir maintenant"):
        pass
    afficher(detecteur)

with st.expander("Journal"):
    for ligne in st.session_state.journal:
        st.text(ligne)
