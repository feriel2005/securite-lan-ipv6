## ND Guard : anti-usurpation et limitation de débit 

Fichier : `filtrage/nd-rate-guard.nft`. Il s'applique dans le conteneur `br-hosts`, sur le pont Linux `br0` (table `bridge`, chaîne `forward`), donc avant le routage.
Ports (CONTRAT §4) : `eth1` = routeur (confiance) ; `eth2`, `eth3`, `eth4` = victim1, victim2, attacker (non fiables).

| Règle | Ce qu'elle bloque | Attaque contrée | Compteur |
|---|---|---|---|
| 1 | Tout Neighbor Advertisement (type 136) dont la cible est l'adresse du routeur (`2001:db8:10:10::1` ou `fe80::1`) venant de eth2, eth3 ou eth4 | `na_spoof.py` (usurpation de voisins) | `na_spoof_bloques` |
| 2 | Plus de 20 Neighbor Solicitation (type 135) par seconde (rafale de 30) sur un même port non fiable | `ns_flood.py` (saturation du cache) | `ns_flood_bloques` |

Pourquoi : seul le routeur (eth1) a le droit de répondre « je suis le routeur ». Un hôte ordinaire envoie très peu de NS, donc un seuil de 20/s par port bloque l'attaque sans gêner le trafic normal. `fe80::1` est protégée aussi, car c'est l'adresse de la route par défaut des victimes.

### Appliquer / retirer
```
docker exec -i clab-ipv6lab-br-hosts nft -f - < filtrage/nd-rate-guard.nft
docker exec clab-ipv6lab-br-hosts nft delete table bridge nd_guard
```
Le fichier se recharge sans doublon (il supprime puis recrée sa propre table `nd_guard`).

### Tester
1. Sans règles : lancer `na_spoof.py`, puis `ns_flood.py` depuis le conteneur `attacker` (attaque réussie attendue).
2. Appliquer les règles, relancer les mêmes attaques (échec attendu).
3. Preuves : `docker exec clab-ipv6lab-br-hosts nft list ruleset` (les compteurs montent) ; `docker exec clab-ipv6lab-victim1 ip -6 neigh show dev eth1` (la route vers le routeur garde sa vraie MAC) ; `python3 mesures/mesurer_cache_routeur.py --conteneur clab-ipv6lab-router --iface-routeur eth1 ...` (le cache du routeur ne déborde plus).
4. Faux positifs : le ping victim1 → routeur et le SLAAC/DHCPv6 des victimes doivent continuer à marcher.

### Résultats

