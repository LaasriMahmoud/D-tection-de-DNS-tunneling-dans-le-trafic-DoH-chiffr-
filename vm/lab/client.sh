#!/usr/bin/env bash
# Configure la VM cliente (192.168.56.10) : proxy DoH local (cloudflared) qui envoie
# toutes les requêtes DNS vers la façade DoH du serveur. À lancer sur le client.
#
#   bash client.sh setup    # fait confiance au certificat, prépare cloudflared (une fois)
#   bash client.sh start    # démarre le proxy DoH local sur 127.0.0.1:53
#   bash client.sh stop
#   bash client.sh verifie  # une requête DNS doit passer par le DoH du serveur
set -euo pipefail
cd "$(dirname "$0")"; source commun.sh
LOGS=~/doh-lab-logs

setup() {
  # Le certificat du serveur (~/doh.crt, déposé par l'hôte) est ajouté au magasin de confiance
  mkdir -p $LOGS
  [ -f ~/doh.crt ] || { echo "ERREUR : ~/doh.crt absent (l'hôte doit le copier depuis le serveur)"; exit 1; }
  sudo cp ~/doh.crt /usr/local/share/ca-certificates/doh-lab.crt
  sudo update-ca-certificates >/dev/null
  # Coupe HTTP/3 (QUIC/UDP) pour que le DoH reste en TCP, comme CIRA ; tailles réelles à la capture
  sudo ethtool -K $IFACE_LAB tso off gso off gro off lro off 2>/dev/null || true
  # Build des clients de tunnel qui doivent être compilés
  [ -x ~/dnscat2/client/dnscat ] || ( cd ~/dnscat2/client && make >/dev/null 2>&1 ) || echo "dnscat2 client : build à vérifier"
  [ -x ~/dnstt/dnstt-client/dnstt-client ] || ( cd ~/dnstt/dnstt-client && go build ) || echo "dnstt client : build à vérifier"
  echo "setup client terminé."
}

start() {
  mkdir -p $LOGS
  sudo pkill -f "doh_proxy.py" 2>/dev/null || true
  # Proxy DoH local : écoute 127.0.0.1:53 (port <1024 -> root), remonte en DoH vers le serveur
  sudo nohup python3 "$(dirname "$0")/doh_proxy.py" --upstream "$DOH_URL" --ca ~/doh.crt \
        --address 127.0.0.1 --port 53 >$LOGS/doh_proxy.log 2>&1 &
  sleep 3
  # Dirige TOUT le DNS système vers le proxy local. On remplace resolv.conf directement :
  # systemd-resolved n'acheminait pas le navigateur (il gardait le DNS du NAT par lien).
  sudo systemctl stop systemd-resolved 2>/dev/null || true
  [ -f /etc/resolv.conf.doh-bak ] || sudo cp -a /etc/resolv.conf /etc/resolv.conf.doh-bak 2>/dev/null || true
  sudo rm -f /etc/resolv.conf
  echo "nameserver 127.0.0.1" | sudo tee /etc/resolv.conf >/dev/null
  echo "proxy DoH local démarré (DNS système -> 127.0.0.1)."
}

stop() {
  sudo pkill -f "doh_proxy.py" 2>/dev/null || true
  sudo rm -f /etc/resolv.conf
  sudo systemctl start systemd-resolved 2>/dev/null || true
  sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf 2>/dev/null || true
  echo "proxy DoH arrêté, DNS système rétabli."
}

verifie() {
  echo "proxy : $(pgrep -f 'doh_proxy.py' >/dev/null && echo actif || echo inactif)"
  echo "résolution via le proxy local :"
  dig @127.0.0.1 +short example.com || true
  echo "la capture doit montrer du trafic TCP 443 vers $SERVEUR_IP pendant cette requête."
}

"${1:-verifie}"
