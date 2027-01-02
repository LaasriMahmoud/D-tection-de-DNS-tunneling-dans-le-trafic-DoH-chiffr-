"""Tableau de bord temps réel du détecteur de DNS tunneling (DoH).

Branché sur la VM cliente du banc d'essai : récupère en continu les captures
fermées, en extrait les flux, les classe avec le modèle entraîné sur CIRA et
affiche les statistiques en direct — une démonstration « comme en production ».

Présentation inspirée de Kibana / Elastic (thème sombre, tuiles KPI, panneaux,
histogramme au fil du temps, donut, table « Discover »).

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

# ───────── Palette Kibana / Elastic (EUI) ─────────
NORMAL, TUNNEL = "#54B399", "#E7664C"      # vert / rouge-orangé EUI visualisation
BLEU, ROUGE = NORMAL, TUNNEL               # compat. ascendante
PAGE, PANEL, BORDER = "#141519", "#1D1E24", "#343741"
TXT, SUB, ACCENT, AMBER = "#DFE5EF", "#98A2B3", "#1BA9F5", "#F5A700"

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


# ───────────────────────── Style (CSS Kibana) ─────────────────────────
def injecter_css():
    st.markdown(f"""
    <style>
      .stApp {{ background: {PAGE}; }}
      .block-container {{ padding-top: 1.1rem; padding-bottom: 1rem; max-width: 1500px; }}
      section[data-testid="stSidebar"] {{ background: {PANEL}; border-right: 1px solid {BORDER}; }}
      /* Panneaux = conteneurs bordés */
      div[data-testid="stVerticalBlockBorderWrapper"] {{
          background: {PANEL}; border: 1px solid {BORDER} !important;
          border-radius: 6px; box-shadow: 0 1px 2px rgba(0,0,0,.35); }}
      /* Bandeau d'en-tête */
      .kb-header {{ display:flex; align-items:center; justify-content:space-between;
          background: linear-gradient(90deg,#16325C 0%,{PANEL} 70%);
          border:1px solid {BORDER}; border-radius:6px; padding:14px 20px; margin-bottom:14px; }}
      .kb-header h1 {{ font-size:1.35rem; margin:0; color:{TXT}; font-weight:650; }}
      .kb-header .sub {{ color:{SUB}; font-size:.82rem; margin-top:2px; }}
      .kb-pill {{ display:inline-flex; align-items:center; gap:7px; font-size:.8rem;
          padding:6px 12px; border-radius:20px; border:1px solid {BORDER}; color:{TXT}; }}
      .kb-dot {{ width:9px; height:9px; border-radius:50%; display:inline-block; }}
      /* Tuiles KPI */
      .kb-kpis {{ display:grid; grid-template-columns:repeat(5,1fr); gap:12px; margin-bottom:14px; }}
      .kb-card {{ background:{PANEL}; border:1px solid {BORDER}; border-left-width:3px;
          border-radius:6px; padding:12px 16px; }}
      .kb-card .lbl {{ color:{SUB}; font-size:.74rem; text-transform:uppercase; letter-spacing:.04em; }}
      .kb-card .val {{ color:{TXT}; font-size:1.9rem; font-weight:680; line-height:1.15; margin-top:2px; }}
      .kb-card .ft {{ color:{SUB}; font-size:.72rem; }}
      .kb-panel-title {{ color:{TXT}; font-size:.92rem; font-weight:600; margin:2px 0 8px; }}
      h1,h2,h3 {{ color:{TXT}; }}
    </style>
    """, unsafe_allow_html=True)


def carte(label, valeur, pied, couleur):
    return (f'<div class="kb-card" style="border-left-color:{couleur}">'
            f'<div class="lbl">{label}</div><div class="val">{valeur}</div>'
            f'<div class="ft">{pied}</div></div>')


def theme_kibana(chart):
    return (chart
            .configure(background="transparent")
            .configure_view(strokeWidth=0)
            .configure_axis(labelColor=SUB, titleColor=SUB, gridColor=BORDER, domainColor=BORDER,
                            tickColor=BORDER, labelFontSize=11, titleFontSize=11, gridOpacity=.5)
            .configure_legend(labelColor=TXT, titleColor=SUB, labelFontSize=11, titleFontSize=11))


COULEUR_CLASSE = alt.Color("Classe:N",
                           scale=alt.Scale(domain=["Normal", "Tunnel"], range=[NORMAL, TUNNEL]),
                           legend=alt.Legend(title="Décision", orient="top"))


# ───────────────────────── Barre latérale (configuration) ─────────────────────────
st.sidebar.markdown(f"<h3 style='color:{ACCENT};margin-bottom:0'>🛰️ Banc d'essai DoH</h3>"
                    f"<div style='color:{SUB};font-size:.78rem;margin-bottom:8px'>Détection en temps réel</div>",
                    unsafe_allow_html=True)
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


# ───────────────────────── Collecte ─────────────────────────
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


# ───────────────────────── Affichage ─────────────────────────
def afficher(detecteur):
    collecter(detecteur)
    f = st.session_state.flux
    total = len(f)
    signales = int(f["alerte"].sum()) if total else 0
    normaux = total - signales
    taux = (signales / total * 100) if total else 0.0

    # Tuiles KPI
    st.markdown('<div class="kb-kpis">'
                + carte("Flux analysés", f"{total}", "depuis le démarrage", ACCENT)
                + carte("Tunnels signalés", f"{signales}", "classe « Tunnel »", TUNNEL)
                + carte("Trafic normal", f"{normaux}", "classe « Normal »", NORMAL)
                + carte("Taux de signalement", f"{taux:.1f} %", "part signalée tunnel", AMBER)
                + carte("Fichiers traités", f"{len(st.session_state.traites)}", "captures analysées", SUB)
                + '</div>', unsafe_allow_html=True)

    if not total:
        with st.container(border=True):
            st.markdown('<div class="kb-panel-title">En attente de données</div>', unsafe_allow_html=True)
            st.info("Démarre la capture puis génère du trafic depuis la barre latérale "
                    "(▶ Démarrer, puis 🌀 benin / 🌀 iodine).")
        return

    f = f.copy()
    f["Classe"] = f["alerte"].map({True: "Tunnel", False: "Normal"})
    f["N° flux"] = range(1, len(f) + 1)

    # Barre de filtre (façon Kibana)
    fc1, fc2 = st.columns([3, 2])
    with fc1:
        choix = st.segmented_control("Filtre", ["Tous", "Normal", "Tunnel"], default="Tous",
                                     label_visibility="collapsed")
    fv = f if choix in (None, "Tous") else f[f["Classe"] == choix]

    # Ligne 1 : histogramme au fil du temps (pleine largeur)
    with st.container(border=True):
        st.markdown('<div class="kb-panel-title">Flux au fil du temps — décompte par classe</div>',
                    unsafe_allow_html=True)
        hist = alt.Chart(fv).mark_bar().encode(
            x=alt.X("N° flux:Q", bin=alt.Bin(maxbins=40), title="flux (ordre d'arrivée)"),
            y=alt.Y("count():Q", title="nombre de flux", stack="zero"),
            color=COULEUR_CLASSE,
            tooltip=[alt.Tooltip("count():Q", title="flux"), "Classe:N"]).properties(height=230)
        st.altair_chart(theme_kibana(hist), use_container_width=True)

    # Ligne 2 : distribution des probabilités + donut répartition
    g1, g2 = st.columns([3, 2])
    with g1:
        with st.container(border=True):
            st.markdown('<div class="kb-panel-title">Distribution des probabilités « tunnel »</div>',
                        unsafe_allow_html=True)
            distrib = alt.Chart(fv).mark_bar(opacity=0.9).encode(
                x=alt.X("score:Q", bin=alt.Bin(maxbins=25), title="probabilité « tunnel »"),
                y=alt.Y("count():Q", title="nombre de flux"),
                color=COULEUR_CLASSE,
                tooltip=[alt.Tooltip("count():Q", title="flux")]).properties(height=250)
            seuil = alt.Chart(pd.DataFrame({"s": [detecteur["seuil"]]})).mark_rule(
                color=AMBER, strokeDash=[5, 4]).encode(x="s:Q")
            st.altair_chart(theme_kibana(distrib + seuil), use_container_width=True)
    with g2:
        with st.container(border=True):
            st.markdown('<div class="kb-panel-title">Répartition des décisions</div>', unsafe_allow_html=True)
            rep = f.groupby("Classe").size().reset_index(name="n")
            donut = alt.Chart(rep).mark_arc(innerRadius=62, stroke=PANEL, strokeWidth=2).encode(
                theta=alt.Theta("n:Q", stack=True),
                color=COULEUR_CLASSE,
                tooltip=["Classe:N", alt.Tooltip("n:Q", title="flux")]).properties(height=250)
            st.altair_chart(theme_kibana(donut), use_container_width=True)

    # Ligne 3 : table « Discover »
    with st.container(border=True):
        st.markdown('<div class="kb-panel-title">Derniers flux classés (Discover)</div>', unsafe_allow_html=True)
        cols = [c for c in ["capture", "DestinationIP", "Duration", "NbPaquets", "OctetsTotal",
                            "score", "Classe"] if c in fv]
        vue = fv[cols].tail(15).iloc[::-1].rename(columns={
            "capture": "Capture", "DestinationIP": "IP destination", "Duration": "Durée (s)",
            "NbPaquets": "Paquets", "OctetsTotal": "Octets", "score": "Proba tunnel"})
        st.dataframe(
            vue, use_container_width=True, hide_index=True,
            column_config={
                "Proba tunnel": st.column_config.ProgressColumn(
                    "Proba tunnel", min_value=0.0, max_value=1.0, format="%.2f"),
                "Durée (s)": st.column_config.NumberColumn(format="%.1f")})

    with st.expander("Journal d'activité"):
        for ligne in st.session_state.journal:
            st.text(ligne)


# ───────────────────────── En-tête + boucle ─────────────────────────
injecter_css()
detecteur = charger_modele()
actif = st.session_state.capture_on
couleur_etat = NORMAL if actif else SUB
texte_etat = "capture active" if actif else "capture arrêtée"
st.markdown(f"""
<div class="kb-header">
  <div>
    <h1>🛰️ Détecteur de DNS tunneling (DoH)</h1>
    <div class="sub">Modèle gradient boosting · seuil {detecteur['seuil']:.3f} ·
        {detecteur['flux_locaux']} flux locaux de calibration · quasi temps réel</div>
  </div>
  <div class="kb-pill"><span class="kb-dot" style="background:{couleur_etat}"></span>{texte_etat}</div>
</div>
""", unsafe_allow_html=True)

if auto:
    @st.fragment(run_every=f"{intervalle}s")
    def boucle():
        afficher(detecteur)
    boucle()
else:
    st.button("🔄 Rafraîchir maintenant")
    afficher(detecteur)
