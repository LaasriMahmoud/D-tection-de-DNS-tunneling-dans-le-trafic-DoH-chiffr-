#!/usr/bin/env bash
# Configure la VM serveur (192.168.56.30) : façade DoH (dnsdist/443) -> DNS local (dnsmasq)
# -> serveurs de tunnel (iodine, dns2tcp, dnscat2, dnstt). À lancer sur le serveur.
#
#   bash serveur.sh setup     # certificat, configs, build dnstt (une fois)
#   bash serveur.sh start     # démarre tous les démons
#   bash serveur.sh stop
#   bash serveur.sh status
set -euo pipefail
cd "$(dirname "$0")"; source commun.sh

ETC=/etc/doh
RUN=/run/doh-lab
LOGS=~/doh-lab-logs

setup() {
  sudo mkdir -p $ETC
  # Certificat auto-signé, SAN = IP du serveur, pour que cloudflared l'accepte après ajout au magasin
  if [ ! -f $ETC/doh.crt ]; then
    sudo openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
      -keyout $ETC/doh.key -out $ETC/doh.crt \
      -subj "/CN=doh.$TOPDOMAIN" -addext "subjectAltName=IP:$SERVEUR_IP,DNS:doh.$TOPDOMAIN" 2>/dev/null
    sudo chmod 644 $ETC/doh.crt; sudo chmod 640 $ETC/doh.key
    sudo chgrp _dnsdist $ETC/doh.key 2>/dev/null || true
  fi

  # dnsmasq : DNS local sur 127.0.0.1:5300, délègue chaque sous-domaine à son démon,
  # et envoie le reste (navigation réelle) au DNS du NAT.
  # Si la VM n'a pas de route par défaut (pas d'Internet, ex. carte NAT débranchée
  # ou salle d'examen hors ligne), on répond hors-ligne pour que la navigation
  # bénigne produise quand même du trafic DoH réaliste.
  if ip route | grep -q '^default'; then
    AMONT="server=$NAT_DNS"
  else
    AMONT="address=/#/93.184.216.34"
    echo "  (pas de route par défaut : résolution hors-ligne activée)"
  fi
  sudo tee /etc/dnsmasq.d/doh-lab.conf >/dev/null <<EOF
port=$DNSMASQ_PORT
listen-address=127.0.0.1
bind-interfaces
no-resolv
no-hosts
cache-size=1000
$AMONT
server=/$IODINE_DOM/127.0.0.1#$IODINE_PORT
server=/$DNS2TCP_DOM/127.0.0.1#$DNS2TCP_PORT
server=/$DNSCAT_DOM/127.0.0.1#$DNSCAT_PORT
server=/$DNSTT_DOM/127.0.0.1#$DNSTT_PORT
EOF
  sudo systemctl restart dnsmasq

  # dnsdist : façade DoH publique sur 443, backend = dnsmasq
  sudo tee /etc/dnsdist/dnsdist.conf >/dev/null <<EOF
setLocal("127.0.0.1:5399")
setACL({"192.168.56.0/24", "127.0.0.0/8"})
newServer({address="127.0.0.1:$DNSMASQ_PORT"})
addDOHLocal("0.0.0.0:443", "$ETC/doh.crt", "$ETC/doh.key", {"/dns-query"})
EOF
  sudo systemctl restart dnsdist
  # Ouvre le port 443 (DoH) pour le réseau du lab, si ufw est actif (pare-feu de la maquette forensics)
  if sudo ufw status 2>/dev/null | grep -q "Status: active"; then
    sudo ufw allow from 192.168.56.0/24 to any port 443 proto tcp >/dev/null 2>&1 || true
  fi

  # dns2tcpd : expose le ssh local via le tunnel
  sudo tee /etc/dns2tcpd-doh.conf >/dev/null <<EOF
listen = 127.0.0.1
port = $DNS2TCP_PORT
user = nobody
chroot = /tmp
domain = $DNS2TCP_DOM
key = $MOT_DE_PASSE_TUNNEL
resources = ssh:127.0.0.1:22
EOF

  # dnstt : clé + build Go
  if [ ! -f ~/dnstt.key ]; then
    ( cd ~/dnstt/dnstt-server && go build ) && ~/dnstt/dnstt-server/dnstt-server -gen-key -privkey-file ~/dnstt.key -pubkey-file ~/dnstt.pub
  fi
  ( cd ~/dnstt/dnstt-client && go build ) || true   # binaire client, à copier vers la VM cliente

  # dnscat2 serveur (ruby) : dépendances
  if [ -d ~/dnscat2/server ]; then ( cd ~/dnscat2/server && sudo gem install bundler -N >/dev/null 2>&1 && bundle install >/dev/null 2>&1 ) || echo "dnscat2 ruby : à vérifier"; fi

  echo "Clé publique dnstt (à reporter sur le client) : $(cat ~/dnstt.pub 2>/dev/null || echo absente)"
  echo "setup serveur terminé."
}

start() {
  mkdir -p $LOGS; sudo mkdir -p $RUN
  sudo systemctl restart dnsmasq dnsdist
  # iodine : tunnel IP 10.9.1.1/24, écoute en local sur son port
  sudo pkill -f "iodined.*$IODINE_DOM" 2>/dev/null || true
  sudo iodined -c -l 127.0.0.1 -p $IODINE_PORT -P "$MOT_DE_PASSE_TUNNEL" \
       -F $RUN/iodined.pid 10.9.1.1/24 "$IODINE_DOM"
  # dns2tcp
  sudo pkill -f "dns2tcpd.*dns2tcpd-doh" 2>/dev/null || true
  sudo dns2tcpd -f /etc/dns2tcpd-doh.conf
  # dnstt
  pkill -f "dnstt-server.*$DNSTT_DOM" 2>/dev/null || true
  nohup ~/dnstt/dnstt-server/dnstt-server -udp 127.0.0.1:$DNSTT_PORT \
        -privkey-file ~/dnstt.key "$DNSTT_DOM" 127.0.0.1:22 >$LOGS/dnstt.log 2>&1 &
  # dnscat2 (ruby) : canal shell, sécurité ouverte (lab). DOIT tourner depuis son dossier
  # (il charge ses fichiers par chemins relatifs : require 'controller/...').
  pkill -f "dnscat2.rb.*$DNSCAT_DOM" 2>/dev/null || true
  if [ -f ~/dnscat2/server/dnscat2.rb ]; then
    ( cd ~/dnscat2/server && setsid bash -c "tail -f /dev/null | ruby dnscat2.rb --dns 'domain=$DNSCAT_DOM,host=127.0.0.1,port=$DNSCAT_PORT' --no-cache --security=open >$LOGS/dnscat2.log 2>&1" & )
  fi
  sleep 2; status
}

stop() {
  sudo pkill -f iodined 2>/dev/null || true
  sudo pkill -f "dns2tcpd.*dns2tcpd-doh" 2>/dev/null || true
  pkill -f dnstt-server 2>/dev/null || true
  pkill -f dnscat2.rb 2>/dev/null || true
  echo "démons de tunnel arrêtés (dnsdist/dnsmasq restent actifs)."
}

status() {
  echo "== ports en écoute =="
  sudo ss -lntup | grep -E ":(443|$DNSMASQ_PORT|$IODINE_PORT|$DNS2TCP_PORT|$DNSCAT_PORT|$DNSTT_PORT)\b" || true
  echo "== test DoH local (doit répondre une IP pour example.com) =="
  curl -sk --max-time 8 "$DOH_URL?name=example.com&type=A" -H 'accept: application/dns-json' || echo "  DoH KO"
  echo
}

"${1:-status}"
