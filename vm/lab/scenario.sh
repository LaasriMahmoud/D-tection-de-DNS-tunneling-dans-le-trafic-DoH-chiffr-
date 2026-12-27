#!/usr/bin/env bash
# Joue un scénario sur le client et capture le DoH vers le serveur dans un PCAP.
# À lancer sur le client, après client.sh start et serveur.sh start.
#
#   bash scenario.sh benin        <duree_s> <sortie.pcap>   # navigation Chromium
#   bash scenario.sh iodine       <duree_s> <sortie.pcap>
#   bash scenario.sh dns2tcp      <duree_s> <sortie.pcap>
#   bash scenario.sh dnscat2      <duree_s> <sortie.pcap>
#   bash scenario.sh dnstt        <duree_s> <sortie.pcap>   # outil « jamais vu »
set -euo pipefail
cd "$(dirname "$0")"; source commun.sh

SCENARIO=${1:?scénario}; DUREE=${2:-180}; SORTIE=${3:?fichier pcap}
SITES=(example.com wikipedia.org debian.org kernel.org mozilla.org cloudflare.com \
       python.org github.com ubuntu.com bbc.com gnu.org archlinux.org)

capture_demarrer() {
  # Ne tue que la capture de ce scénario (vers $SORTIE), pas une capture continue
  # éventuelle lancée par le dashboard temps réel (capture_live.sh).
  sudo pkill -f "tcpdump.*$SORTIE" 2>/dev/null || true; sleep 1   # aucune capture résiduelle vers ce fichier
  rm -f "$SORTIE"
  sudo tcpdump -i "$IFACE_LAB" -s 128 -w "$SORTIE" "tcp port 443 and host $SERVEUR_IP" 2>/dev/null &
  sleep 2
}
capture_arreter() {
  sudo pkill -f "tcpdump.*$SORTIE" 2>/dev/null || true
  sleep 2; sudo chown "$USER" "$SORTIE" 2>/dev/null || true
}

# Sous-domaines typiques d'une page web : chaque "visite" résout un site + ses tiers (CDN, pub, analytics)
TIERS=(www cdn static img assets api ajax fonts analytics ads js media s1 s2 m login)
jouer_benin() {
  # Chromium en tâche de fond (trafic navigateur réel quand il démarre), best effort
  ( local f=$((SECONDS + DUREE)); while [ $SECONDS -lt $f ]; do
      s=${SITES[$RANDOM % ${#SITES[@]}]}
      timeout 20 chromium --headless=new --no-sandbox --disable-gpu --disable-quic \
        --user-data-dir="$(mktemp -d ~/chrome.XXXXXX)" "https://$s" >/dev/null 2>&1 || true
      sleep $((RANDOM % 3 + 1)); done ) &
  local pid=$!
  # Générateur fiable : rafales de résolutions réelles via le proxy DoH (comme le chargement de pages)
  local fin=$((SECONDS + DUREE))
  while [ $SECONDS -lt $fin ]; do
    local s=${SITES[$RANDOM % ${#SITES[@]}]}
    dig @127.0.0.1 +tries=1 +time=4 "$s" A "$s" AAAA >/dev/null 2>&1
    for t in $(printf '%s\n' "${TIERS[@]}" | shuf | head -$((RANDOM % 8 + 3))); do
      dig @127.0.0.1 +tries=1 +time=4 "$t.$s" >/dev/null 2>&1
    done
    sleep "0.$((RANDOM % 9 + 1))"
  done
  kill $pid 2>/dev/null || true
}

jouer_iodine() {
  sudo pkill -f "iodine .*$IODINE_DOM" 2>/dev/null || true
  sudo iodine -f -r -P "$MOT_DE_PASSE_TUNNEL" 127.0.0.1 "$IODINE_DOM" >~/doh-lab-logs/iodine-cli.log 2>&1 &
  local pid=$!; sleep 8
  # trafic dans le tunnel : ping continu de l'IP serveur du tunnel
  timeout "$DUREE" bash -c 'while true; do ping -c 10 -i 0.2 10.9.1.1 >/dev/null 2>&1; sleep 1; done' || true
  sudo kill $pid 2>/dev/null || true
}

jouer_dns2tcp() {
  # nameserver = proxy local (127.0.0.1) ; expose le ssh distant sur le port local 2222
  dns2tcpc -z "$DNS2TCP_DOM" -k "$MOT_DE_PASSE_TUNNEL" -l 2222 -r ssh 127.0.0.1 >~/doh-lab-logs/dns2tcp-cli.log 2>&1 &
  local pid=$!; sleep 5
  timeout "$DUREE" bash -c 'while true; do timeout 6 ssh -p 2222 -o StrictHostKeyChecking=no -o BatchMode=yes mahmoud@127.0.0.1 true 2>/dev/null; sleep 2; done' || true
  kill $pid 2>/dev/null || true
}

jouer_dnscat2() {
  [ -x ~/dnscat2/client/dnscat ] || { echo "client dnscat2 absent"; return; }
  timeout "$DUREE" ~/dnscat2/client/dnscat --dns "server=127.0.0.1,port=53,domain=$DNSCAT_DOM" \
    --no-encryption >~/doh-lab-logs/dnscat2-cli.log 2>&1 || true
}

jouer_dnstt() {
  [ -x ~/dnstt/dnstt-client/dnstt-client ] || { echo "client dnstt absent"; return; }
  ~/dnstt/dnstt-client/dnstt-client -udp 127.0.0.1:53 -pubkey-file ~/dnstt.pub "$DNSTT_DOM" 127.0.0.1:7000 \
    >~/doh-lab-logs/dnstt-cli.log 2>&1 &
  local pid=$!; sleep 5
  timeout "$DUREE" bash -c 'while true; do timeout 6 ssh -p 7000 -o StrictHostKeyChecking=no -o BatchMode=yes doh@127.0.0.1 true 2>/dev/null; sleep 2; done' || true
  kill $pid 2>/dev/null || true
}

mkdir -p ~/doh-lab-logs
capture_demarrer
case "$SCENARIO" in
  benin)   jouer_benin ;;
  iodine)  jouer_iodine ;;
  dns2tcp) jouer_dns2tcp ;;
  dnscat2) jouer_dnscat2 ;;
  dnstt)   jouer_dnstt ;;
  *) echo "scénario inconnu : $SCENARIO"; capture_arreter; exit 1 ;;
esac
capture_arreter
echo "capture écrite : $SORTIE ($(du -h "$SORTIE" | cut -f1))"
