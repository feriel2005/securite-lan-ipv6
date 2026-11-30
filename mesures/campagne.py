import argparse
import csv
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "attaques"))
from mesurer_cache_routeur import compter_cache, ping_depuis_conteneur  # noqa: E402

LAB = "clab-ipv6lab"
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_PATH = os.path.join(RACINE, "mesures", "resultats.csv")
CAPTURES = os.path.join(RACINE, "mesures", "captures")
FILTRAGE = os.path.join(RACINE, "filtrage")
RA_DHCP_GUARD = os.path.join(FILTRAGE, "ra_dhcp_guard.nft")
ND_RATE_GUARD = os.path.join(FILTRAGE, "nd-rate-guard.nft")
CIBLE_PING = "2001:db8:10:20::10"          # serveur dhcp, hors VLAN 10
ROUTEUR_IP = "2001:db8:10:10::1"
VICTIME_IP = "2001:db8:10:10::10"

ATTAQUES = ["fake_ra", "na_spoof", "ns_flood", "fake_dhcpv6"]


def sh(*args, timeout=None, check=False):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def docker_exec(conteneur, *cmd, timeout=None):
    return sh("docker", "exec", f"{LAB}-{conteneur}", *cmd, timeout=timeout)


def mac_routeur():
    r = docker_exec("router", "cat", "/sys/class/net/eth1/address", timeout=10)
    if r.returncode != 0 or not r.stdout.strip():
        sys.exit("[ERREUR] impossible de lire la MAC du routeur : le lab est-il déployé ?")
    return r.stdout.strip()


def appliquer_regles_filtrage():
    """Charge les DEUX jeux de règles (RA/DHCPv6 Guard + ND Guard) dans
    br-hosts. Sans ça, lancer la campagne en phase 'apres' ne protège rien :
    les scripts d'attaque sont identiques en 'avant' et en 'apres', seule la
    présence des règles nftables change le résultat."""
    print(">>> Chargement des règles nftables (RA/DHCPv6 Guard + ND Guard) dans br-hosts")
    for chemin in (RA_DHCP_GUARD, ND_RATE_GUARD):
        if not os.path.exists(chemin):
            sys.exit(f"[ERREUR] fichier introuvable : {chemin}")
        with open(chemin) as f:
            r = subprocess.run(["docker", "exec", "-i", f"{LAB}-br-hosts", "nft", "-f", "-"],
                                stdin=f, capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            sys.exit(f"[ERREUR] échec du chargement de {os.path.basename(chemin)} :\n{r.stderr}")
    verif = docker_exec("br-hosts", "nft", "list", "ruleset", timeout=10).stdout
    manquantes = [t for t in ("filtrage", "nd_guard") if f"table bridge {t}" not in verif]
    if manquantes:
        sys.exit(f"[ERREUR] table(s) absente(s) après chargement : {manquantes} -- "
                 "vérifier le contenu des .nft dans filtrage/")
    print("    OK : tables 'filtrage' (RA/DHCPv6 Guard) et 'nd_guard' (ND Guard) actives sur br-hosts.")


def retirer_regles_filtrage():
    """Retire les deux tables pour garantir qu'une campagne 'avant' tourne
    bien sans aucune protection (au cas où des règles seraient restées
    chargées d'un essai précédent)."""
    for table in ("filtrage", "nd_guard"):
        docker_exec("br-hosts", "nft", "delete", "table", "bridge", table, timeout=10)
    print(">>> Règles nftables retirées de br-hosts (état 'avant' garanti, sans protection).")


def lire_bilan_detecteur(chemin_log):
    """Relit le log du détecteur (Dora) et en extrait la ligne JSON '# bilan
    {...}' écrite par detection.py à la fin de son exécution."""
    try:
        with open(chemin_log) as f:
            contenu = f.read()
    except OSError:
        return None
    for ligne in reversed(contenu.splitlines()):
        if ligne.startswith("# bilan "):
            try:
                return json.loads(ligne[len("# bilan "):])
            except json.JSONDecodeError:
                return None
    return None


def remplir_faux_positif(phase, attaque, essai, valeur):
    """Écrit dans la colonne faux_positif le nombre de RA légitimes bloqués
    (vu par detection.py) -- sinon cette colonne reste vide/0 pour toujours
    et analyse.py annonce 0% de faux positifs quoi qu'il arrive."""
    if valeur is None:
        return
    idx, lignes = derniere_ligne_csv(phase, attaque, essai)
    if idx is None:
        print(f"    [ATTENTION] aucune ligne {phase},{attaque},{essai} à compléter (faux_positif).")
        return
    if not lignes[idx][6]:
        lignes[idx][6] = str(valeur)
        with open(CSV_PATH, "w", newline="") as f:
            csv.writer(f).writerows(lignes)
        print(f"    [COMPLETE] ligne {idx + 1} : faux_positif={valeur} (RA légitimes bloqués)")


def remise_a_zero():
    for v in ("victim1", "victim2"):
        docker_exec(v, "ip", "-6", "route", "del", "default", "via", "fe80::2", "dev", "eth1", timeout=10)
        docker_exec(v, "ip", "-6", "neigh", "flush", "dev", "eth1", timeout=10)


def route_vers_attaquant(victime):
    r = docker_exec(victime, "ip", "-6", "route", "show", "default", timeout=10)
    return "via fe80::2 " in r.stdout or r.stdout.strip().endswith("via fe80::2")


def cache_usurpe(victime):
    """§6 : le cache de la victime associe l'IP du routeur à la MAC de l'attaquant,
    pas celle du vrai routeur."""
    mac_att = docker_exec("attacker", "cat", "/sys/class/net/eth1/address", timeout=10).stdout.strip().lower()
    r = docker_exec(victime, "ip", "-6", "neigh", "show", ROUTEUR_IP, timeout=10)
    return bool(mac_att) and mac_att in r.stdout.lower()

def dhcp_usurpe(victime, fake_dns="2001:db8:10:10::66"):
    """§6 : la victime a reçu la configuration du faux serveur (DNS falsifié)."""
    r = docker_exec(victime, "cat", "/etc/resolv.conf", timeout=10)
    return fake_dns in r.stdout

def demarrer_detecteur(phase, attaque, essai, duree, mac):
    os.makedirs(CAPTURES, exist_ok=True)
    chemin_log = os.path.join(CAPTURES, f"detection_{phase}_{attaque}_{essai}.log")
    script = os.path.join(RACINE, "detection", "detection.py")
    log_f = open(chemin_log, "w")
    proc = subprocess.Popen(
        ["docker", "exec", "-i", f"{LAB}-br-hosts", "python3", "-",
        "--phase", phase, "--essai", str(essai), "--duree", str(duree + 8),
         "--routeur-mac", mac],
        stdin=open(script), stdout=log_f, stderr=subprocess.STDOUT, text=True,
    )
    return proc, chemin_log


def derniere_ligne_csv(phase, attaque, essai):
    if not os.path.exists(CSV_PATH):
        return None, None
    with open(CSV_PATH, newline="") as f:
        lignes = list(csv.reader(f))
    for i in range(len(lignes) - 1, 0, -1):
        l = lignes[i]
        if len(l) >= 3 and l[0] == phase and l[1] == attaque and l[2] == str(essai):
            return i, lignes
    return None, lignes


def remplir_cache_latence(phase, attaque, essai, cache_voisins, latence_ms):
    idx, lignes = derniere_ligne_csv(phase, attaque, essai)
    if idx is None:
        print(f"    [ATTENTION] aucune ligne {phase},{attaque},{essai} à compléter.")
        return
    if cache_voisins is not None and not lignes[idx][4]:
        lignes[idx][4] = str(cache_voisins)
    if latence_ms is not None and not lignes[idx][5]:
        lignes[idx][5] = f"{latence_ms:.2f}"
    with open(CSV_PATH, "w", newline="") as f:
        csv.writer(f).writerows(lignes)
    print(f"    [COMPLETE] ligne {idx + 1} : cache_voisins={cache_voisins}, latence_ms={latence_ms}")


def corriger_succes(phase, attaque, essai, preuve_ok):
    """Met succes=1 dans la dernière ligne (phase, attaque, essai) si la preuve
    côté victime dit que l'attaque a réussi mais que le script a écrit 0."""
    if not preuve_ok:
        return False
    idx, lignes = derniere_ligne_csv(phase, attaque, essai)
    if idx is None:
        print(f"    [ATTENTION] aucune ligne {phase},{attaque},{essai} trouvée dans le CSV.")
        return False
    if lignes[idx][3] == "1":
        return False
    lignes[idx][3] = "1"
    with open(CSV_PATH, "w", newline="") as f:
        csv.writer(f).writerows(lignes)
    print(f"    [CORRIGE] ligne {idx + 1} du CSV : succes 0 -> 1 (preuve côté victime)")
    return True


def lancer_attaque(nom, phase, essai, duree, mac):
    if nom == "fake_ra":
        return subprocess.Popen(
            ["docker", "exec", f"{LAB}-attacker", "python3", "/project/attaques/fake_ra.py",
             "--iface", "eth1", "--phase", phase, "--essai", str(essai),
             "--mode", "mitm", "--duree", str(duree)])
    if nom == "na_spoof":
        return subprocess.Popen(
            ["docker", "exec", f"{LAB}-attacker", "python3", "/project/attaques/na_spoof.py",
             "--iface", "eth1", "--phase", phase, "--essai", str(essai),
             "--routeur-ip", ROUTEUR_IP, "--victime-ip", VICTIME_IP,
             "--mode", "mitm", "--routeur-mac", mac, "--duree", str(duree)])
    if nom == "ns_flood":
        return subprocess.Popen(
            ["docker", "exec", f"{LAB}-attacker", "python3", "/project/attaques/ns_flood.py",
             "--iface", "eth1", "--phase", phase, "--essai", str(essai),
             "--prefixe", "2001:db8:10:10::/64", "--nb-adresses", "2000",
             "--debit", "200", "--duree", str(duree), "--ping-cible", ROUTEUR_IP])
    if nom == "fake_dhcpv6":
        return subprocess.Popen(
            ["docker", "exec", f"{LAB}-attacker", "python3", "/project/attaques/fake_dhcpv6.py",
             "--iface", "eth1", "--phase", phase, "--essai", str(essai), "--duree", str(duree)])
    raise ValueError(nom)


def un_essai(nom, phase, essai, duree, mac):
    print(f"\n=== {nom} | {phase} | essai {essai} ===")
    remise_a_zero()
    duree_detecteur = 70 if nom == "ns_flood" else duree
    proc_det, chemin_log = demarrer_detecteur(phase, nom, essai, duree_detecteur, mac)
    time.sleep(2)
    
    proc_ping = None
    if nom == "fake_ra":
        time.sleep(1)
        proc_ping = subprocess.Popen(
            ["docker", "exec", f"{LAB}-victim1", "ping", "-6", "-c", str(max(duree - 4, 3)),
             "-i", "1", CIBLE_PING], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    proc_att = lancer_attaque(nom, phase, essai, duree, mac)
    timeout_att = 70 if nom == "ns_flood" else duree + 15
    preuve_na_pendant = False
    if nom == "na_spoof":
        fin = time.time() + timeout_att
        while proc_att.poll() is None and time.time() < fin:
            if cache_usurpe("victim1") or cache_usurpe("victim2"):
                preuve_na_pendant = True
            time.sleep(1)
    proc_att.wait(timeout=timeout_att)

    
    if proc_ping:
        proc_ping.wait(timeout=10)

    preuve = False
    if nom == "fake_ra":
        preuve = route_vers_attaquant("victim1") or route_vers_attaquant("victim2")
    elif nom == "na_spoof":
        preuve = preuve_na_pendant or cache_usurpe("victim1") or cache_usurpe("victim2")
    elif nom == "fake_dhcpv6":
        preuve = dhcp_usurpe("victim1") or dhcp_usurpe("victim2")
    if preuve:
        corriger_succes(phase, nom, essai, True)
    elif nom == "ns_flood":
        nb_entrees, _ = compter_cache(f"{LAB}-router", "eth1")
        latence = ping_depuis_conteneur(f"{LAB}-router", VICTIME_IP, count=4)
        print(f"    cache de voisins du routeur : {nb_entrees} entrée(s), "
              f"latence routeur->victime : {latence} ms")
        remplir_cache_latence(phase, nom, essai, nb_entrees, latence)
    else:
        print(f"    (pas de preuve côté victime pour {nom}, succes reste tel quel)")

    proc_det.wait(timeout=15)
    bilan = lire_bilan_detecteur(chemin_log)
    if bilan:
        remplir_faux_positif(phase, nom, essai, bilan.get("ra_legitimes_bloques"))
    remise_a_zero()
    print(f"    log détecteur : {chemin_log}")
    idx, lignes = derniere_ligne_csv(phase, nom, essai)
    if idx is not None:
        print("    ligne CSV      :", ",".join(lignes[idx]))
    else:
        print("    [ATTENTION] toujours aucune ligne dans le CSV pour cet essai.")


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--phase", choices=["avant", "apres"], required=True)
    p.add_argument("--essais", type=int, default=3, help="nombre d'essais par attaque")
    p.add_argument("--attaques", nargs="+", choices=ATTAQUES, default=ATTAQUES)
    p.add_argument("--duree", type=int, default=15, help="durée d'un essai, en secondes")
    args = p.parse_args()

    mac = mac_routeur()
    print(f"[*] MAC du routeur : {mac}  |  phase={args.phase}  "
          f"attaques={args.attaques}  essais={args.essais}  duree={args.duree}s")

    if args.phase == "apres":
        appliquer_regles_filtrage()
    else:
        retirer_regles_filtrage()

    for nom in args.attaques:
        for n in range(1, args.essais + 1):
            try:
                un_essai(nom, args.phase, n, args.duree, mac)
            except subprocess.TimeoutExpired:
                print(f"    [ERREUR] {nom} essai {n} a dépassé le délai, on passe au suivant.")
                remise_a_zero()

    print("\n[OK] campagne terminée. Vérifie mesures/resultats.csv et mesures/captures/.")
    print("     Puis : python3 mesures/analyser.py")


if __name__ == "__main__":
    main()
