
set -euo pipefail

# ---------- Paramètres (à ajuster une seule fois si besoin) ----------
LAB="ipv6lab"
CONTENEUR_ATTAQUANT="clab-${LAB}-attacker"
CONTENEUR_BR_HOSTS="clab-${LAB}-br-hosts"
IFACE_ATTAQUANT="eth1"                 # interface de l'attaquant DANS son conteneur
PREFIXE_VLAN10="2001:db8:10:10::/64"
DUREE_ATTAQUE=20                       # secondes par attaque
DOSSIER_SCRIPT="$(cd "$(dirname "$0")" && pwd)"
PROJET_RACINE="$(dirname "$DOSSIER_SCRIPT")"
NFT_RULESET="$DOSSIER_SCRIPT/ra_dhcp_guard.nft"
DISTANT="/root/project"                 # dossier de travail à l'intérieur du conteneur attacker
ESSAI="${2:-1}"

# ---------- Fonctions ----------

preparer_attaquant() {
    echo ">>> Copie des scripts dans $CONTENEUR_ATTAQUANT:$DISTANT"
    docker exec "$CONTENEUR_ATTAQUANT" mkdir -p "$DISTANT/attaques" "$DISTANT/filtrage" "$DISTANT/mesures"
    docker cp "$PROJET_RACINE/attaques/common.py" "$CONTENEUR_ATTAQUANT:$DISTANT/attaques/common.py"
    docker cp "$DOSSIER_SCRIPT/faux_ra.py"        "$CONTENEUR_ATTAQUANT:$DISTANT/filtrage/faux_ra.py"
    docker cp "$DOSSIER_SCRIPT/faux_dhcpv6.py"    "$CONTENEUR_ATTAQUANT:$DISTANT/filtrage/faux_dhcpv6.py"
    if [ -f "$PROJET_RACINE/mesures/resultats.csv" ]; then
        docker cp "$PROJET_RACINE/mesures/resultats.csv" "$CONTENEUR_ATTAQUANT:$DISTANT/mesures/resultats.csv"
    fi
}

recuperer_resultats() {
    mkdir -p "$PROJET_RACINE/mesures"
    docker cp "$CONTENEUR_ATTAQUANT:$DISTANT/mesures/resultats.csv" "$PROJET_RACINE/mesures/resultats.csv"
    echo ">>> mesures/resultats.csv mis à jour sur l'hôte."
}

lancer_attaques() {
    local phase="$1" essai="$2"
    echo ">>> [RA]     faux_ra.py      (phase=$phase, essai=$essai)"
    docker exec -w "$DISTANT/filtrage" "$CONTENEUR_ATTAQUANT" python3 faux_ra.py \
        --iface "$IFACE_ATTAQUANT" --phase "$phase" --essai "$essai" \
        --prefixe "$PREFIXE_VLAN10" --duree "$DUREE_ATTAQUE"

    echo ">>> [DHCPv6] faux_dhcpv6.py  (phase=$phase, essai=$essai)"
    docker exec -w "$DISTANT/filtrage" "$CONTENEUR_ATTAQUANT" python3 faux_dhcpv6.py \
        --iface "$IFACE_ATTAQUANT" --phase "$phase" --essai "$essai" \
        --duree "$DUREE_ATTAQUE"

    recuperer_resultats
}

appliquer_regles() {
    echo ">>> Chargement des règles nftables dans $CONTENEUR_BR_HOSTS"
    docker cp "$NFT_RULESET" "$CONTENEUR_BR_HOSTS:/tmp/ra_dhcp_guard.nft"
    docker exec "$CONTENEUR_BR_HOSTS" nft -f /tmp/ra_dhcp_guard.nft
    echo "    Règles chargées. Vérification :"
    docker exec "$CONTENEUR_BR_HOSTS" nft list table bridge filtrage
}

afficher_preuve() {
    echo ">>> Compteurs nftables (preuve de blocage) :"
    docker exec "$CONTENEUR_BR_HOSTS" nft list ruleset -a | grep -A2 "filtrage" || \
        echo "    (table filtrage absente -- lancez d'abord : $0 appliquer)"
}

nettoyer_regles() {
    docker exec "$CONTENEUR_BR_HOSTS" nft delete table bridge filtrage 2>/dev/null || true
    echo ">>> Règles retirées (si elles existaient)."
}

# ---------- Commande ----------

case "${1:-}" in
    avant)
        preparer_attaquant
        lancer_attaques avant "$ESSAI"
        ;;
    appliquer)
        appliquer_regles
        ;;
    apres)
        preparer_attaquant
        lancer_attaques apres "$ESSAI"
        ;;
    preuve)
        afficher_preuve
        ;;
    nettoyer)
        nettoyer_regles
        ;;
    tout)
        echo "=== 1/4 : attaques SANS règles ==="
        preparer_attaquant
        lancer_attaques avant "$ESSAI"
        echo
        echo "=== 2/4 : chargement des règles ==="
        appliquer_regles
        echo
        echo "=== 3/4 : mêmes attaques AVEC règles ==="
        lancer_attaques apres "$ESSAI"
        echo
        echo "=== 4/4 : preuve (compteurs nftables) ==="
        afficher_preuve
        echo
        echo "Terminé. mesures/resultats.csv mis à jour."
        echo "Vérifier aussi CÔTÉ VICTIME : ip -6 route show default ; ip -6 addr show dev eth1"
        ;;
    *)
        cat <<EOF
Usage: $0 {avant|appliquer|apres|preuve|nettoyer|tout} [essai]

  avant      lance les 2 attaques (faux RA, faux DHCPv6) SANS protection
  appliquer  charge les règles nftables dans br-hosts
  apres      relance les 2 mêmes attaques, règles déjà actives
  preuve     affiche les compteurs nftables (paquets rejetés)
  nettoyer   retire les règles pour recommencer un test
  tout       enchaîne avant -> appliquer -> apres -> preuve automatiquement

Exemple :
  $0 tout 1
EOF
        exit 1
        ;;
esac
