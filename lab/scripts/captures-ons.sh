#!/bin/bash
# Affiche chaque preuve l'une après l'autre : fais une capture d'écran à chaque pause.
cd "$(dirname "$0")/../.." || exit 1
P=clab-ipv6lab
step() { clear; echo "### $1"; echo; }
show() { echo "\$ $1"; sh -c "$1"; echo; }
pause() { echo; read -r -p ">>> capture d'écran, puis Entrée pour continuer " _; }

step "1/14  Environnement"
show 'lsb_release -d'
show 'docker --version'
show 'containerlab version 2>&1 | grep -i version'
show "docker images | grep -E 'REPOSITORY|ipv6lab'"
pause

step "2/14  Conteneurs du lab"
show 'docker ps --format "table {{.Names}}\t{{.Status}}" | grep -E "NAMES|clab-ipv6lab"'
pause

step "3/14  Ponts et ports"
show "docker exec $P-br-hosts bridge link"
show "docker exec $P-br-srv bridge link"
pause

step "4/14  Routeur : adresses, forwarding, routes"
show "docker exec $P-router ip -6 -br addr"
show "docker exec $P-router sysctl net.ipv6.conf.all.forwarding"
show "docker exec $P-router ip -6 route"
pause

step "5/14  Router Advertisement (radvd, M=1, O=1, A=1)"
show "docker exec $P-router pgrep -a radvd"
show "docker exec $P-victim1 rdisc6 -1 eth1"
pause

step "6/14  Clients : SLAAC + DHCPv6 et route par défaut"
for n in victim1 victim2 attacker; do
  echo "== $n =="
  show "docker exec $P-$n ip -6 -br addr show dev eth1"
  show "docker exec $P-$n ip -6 route show default"
done
pause

step "7/14  Serveur Kea : processus et baux"
show "docker exec $P-dhcp ps -eo args | grep '[k]ea-dhcp6'"
show "docker exec $P-dhcp cat /var/lib/kea/kea-leases6.csv | cut -d, -f1,3,5,13"
pause

step "8/14  Configuration de Kea (sans commentaires)"
show "grep -v '^[[:space:]]*//' lab/configs/dhcp/kea-dhcp6.conf | head -40"
pause

step "9/14  Relais DHCPv6 : échange initial (journal du routeur)"
show "docker exec $P-router grep -m 12 -E 'Relaying (Solicit|Advertise|Request|Reply)' /var/log/dhcrelay.log"
pause

step "10/14  MAC du routeur et cache des voisins (état avant)"
show "docker exec $P-router ip -br link show eth1"
show "docker exec $P-victim1 ip -6 neigh show dev eth1"
show "docker exec $P-victim2 ip -6 neigh show dev eth1"
pause

step "11/14  Connectivité à travers le routeur"
show "docker exec $P-victim1 ping -6 -c2 2001:db8:10:10::1"
show "docker exec $P-victim1 ping -6 -c2 2001:db8:10:20::10"
pause

step "12/14  RA capturés par tshark (12 secondes)"
show "docker exec $P-victim1 tshark -i eth1 -a duration:12 -Y 'icmpv6.type==134' 2>/dev/null"
pause

step "13/14  Réseau non protégé : aucune règle de filtrage sur br-hosts"
show "docker exec $P-br-hosts nft list tables 2>/dev/null"
show "docker exec $P-br-hosts nft list ruleset 2>/dev/null | grep -E '^table (bridge|inet|ip6|netdev)' || echo 'aucune table bridge, inet ou ip6 : le pont est non filtré'"
pause

step "14/14  Vérification globale DHCPv6"
show "sh lab/scripts/verify-dhcpv6.sh"
pause

step "15  Historique Git"
show "git log --oneline --graph -12"