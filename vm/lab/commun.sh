#!/usr/bin/env bash
# Variables partagées du lab DoH. Modifier ici seulement.
set -euo pipefail

SERVEUR_IP=192.168.56.30
CLIENT_IP=192.168.56.10
NAT_DNS=192.168.159.2            # résolveur DNS du NAT VMware (pour la navigation réelle)

TOPDOMAIN=tun.lab                # domaine du lab (n'existe que dans le lab)
MOT_DE_PASSE_TUNNEL=dohlab2026   # iodine / dns2tcp

# Sous-domaine et port local de chaque serveur de tunnel (vus seulement par dnsmasq)
IODINE_DOM=i.$TOPDOMAIN;   IODINE_PORT=5301
DNS2TCP_DOM=d.$TOPDOMAIN;  DNS2TCP_PORT=5302
DNSCAT_DOM=c.$TOPDOMAIN;   DNSCAT_PORT=5303
DNSTT_DOM=t.$TOPDOMAIN;    DNSTT_PORT=5304

DNSMASQ_PORT=5300                # DNS local du serveur, derrière la façade DoH
DOH_URL=https://$SERVEUR_IP/dns-query
IFACE_LAB=ens37                  # interface côté réseau 192.168.56.0/24 (capture ici)
