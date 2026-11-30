# RA Guard & DHCPv6 Guard — partie Emna Siala

Filtrage du premier saut contre le faux RA et le faux serveur DHCPv6, sur le
pont `br0` du conteneur `br-hosts` (CONTRAT.md §4). Voir aussi la partie
théorique pour le détail des deux attaques et des deux défenses.

## Fichiers de ce dossier

| Fichier | Rôle |
| --- | --- |
| `faux_ra.py` | Attaque : envoie un faux Router Advertisement pour devenir route par défaut d'une victime. |
| `faux_dhcpv6.py` | Attaque : fait tourner un faux serveur DHCPv6 qui répond à la place du vrai. |
| `ra_dhcp_guard.nft` | Défense : règles nftables (famille `bridge`) qui rejettent ces deux attaques si elles n'entrent pas par le port du routeur (eth1). |
| `executer_siala.sh` | Script unique qui enchaîne tout : attaques sans règles → chargement des règles → mêmes attaques avec règles → preuve. |

Les deux scripts Python et les règles nftables ont été testés en isolation
(syntaxe, construction des paquets avec scapy, chargement nftables) avant
livraison ; seule l'exécution dans le vrai lab (VM + Containerlab) reste à
faire.

## Avant de lancer : prérequis

- Le lab est déployé et sain : `sh lab/scripts/check-base.sh` passe sans erreur.
- `python3-scapy` est déjà dans l'image `ipv6lab:1.0` (voir `docker/Dockerfile`), rien à installer dans les conteneurs.
- Le script `executer_siala.sh` se lance **depuis l'hôte** (la VM), jamais depuis un conteneur : il pilote tout avec `docker cp` / `docker exec`.

## Comment lancer (un seul script, pas de commande par commande)

```sh
cd filtrage
chmod +x executer_siala.sh          # une seule fois
./executer_siala.sh tout 1          # séquence complète, essai n°1
```

Ce que fait `tout` dans l'ordre :

1. copie `faux_ra.py`, `faux_dhcpv6.py` et `attaques/common.py` dans le conteneur `attacker` ;
2. lance les deux attaques **sans** protection (résultat attendu : succès) ;
3. charge `ra_dhcp_guard.nft` dans `br-hosts` ;
4. relance les **mêmes** attaques, règles actives (résultat attendu : échec) ;
5. affiche les compteurs nftables (preuve que les paquets ont bien été rejetés) ;
6. rapatrie les lignes ajoutées dans `mesures/resultats.csv`.

Commandes séparées si besoin de rejouer une seule étape :

```sh
./executer_siala.sh avant 1        # attaques seules, sans règles
./executer_siala.sh appliquer      # charge les règles
./executer_siala.sh apres 1        # mêmes attaques, règles actives
./executer_siala.sh preuve         # juste les compteurs nftables
./executer_siala.sh nettoyer       # retire les règles pour recommencer
```

## Vérification manuelle complémentaire (côté victime)

Le conteneur `attacker` ne peut pas lire l'état d'une victime : les scripts
Python notent un succès *provisoire* dans le CSV. À confirmer après coup :

```sh
docker exec -it clab-ipv6lab-victim1 sh -c '
  ip -6 route show default dev eth1      # doit rester : default via fe80::1 (le vrai routeur)
  ip -6 addr show dev eth1               # ne doit PAS contenir 2001:db8:10:10::dead
'
```

Si une adresse `2001:db8:10:10::dead` ou une route par défaut autre que
`fe80::1` apparaît côté victime après le chargement des règles, c'est que le
filtrage n'a pas fonctionné : revoir `ra_dhcp_guard.nft` (nom des interfaces
du pont, cf. CONTRAT.md §4).

## Vidéo (1 min)

Une fois `./executer_siala.sh tout 1` validé une première fois à blanc,
relancer la séquence `avant` / `appliquer` / `apres` / `preuve` en
enregistrant l'écran — voir le script détaillé transmis plus tôt pour le
minutage exact.
