#!/usr/bin/env bash
# Capture continue du trafic DoH sur la VM cliente, pour le dashboard temps réel.
#
# Écrit un fichier .pcap fermé toutes les FENETRE secondes (rotation par -G).
# Le dashboard récupère puis classe chaque fichier fermé ; le fichier en cours
# d'écriture (le plus récent) est ignoré tant qu'il n'est pas clos.
#
#   bash capture_live.sh [interface] [fenetre_s] [dossier]
#
# Défauts : ens37, 30 s, ~/captures_live
set -euo pipefail

IFACE="${1:-ens37}"
FENETRE="${2:-30}"
DEST="${3:-$HOME/captures_live}"

mkdir -p "$DEST"
echo "Capture DoH sur $IFACE, fenêtres de ${FENETRE}s -> $DEST"
echo "(Ctrl-C pour arrêter)"

# -n : pas de résolution ; -G + motif strftime : rotation temporelle ;
# -Z root : ne PAS abandonner les privilèges, sinon la rotation ne peut plus
#   créer de fichier dans le dossier de l'utilisateur et tcpdump s'arrête ;
# filtre : uniquement le trafic chiffré sur le port 443.
exec sudo tcpdump -i "$IFACE" -n -Z root -G "$FENETRE" \
     -w "$DEST/live-%Y%m%d-%H%M%S.pcap" 'tcp port 443'
