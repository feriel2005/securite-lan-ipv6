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
CSV_PATH = os.path.join(RACINE, "mesures", "resultats_campagne.csv")
CSV_PATH_CONTENEUR = "/project/mesures/resultats_campagne.csv"
CAPTURES = os.path.join(RACINE, "mesures", "captures")
FILTRAGE = os.path.join(RACINE, "filtrage")
RA_DHCP_GUARD = os.path.join(FILTRAGE, "ra_dhcp_guard.nft")
ND_RATE_GUARD = os.path.join(FILTRAGE, "nd-rate-guard.nft")
CIBLE_PING = "2001:db8:10:20::10"          # serveur dhcp, hors VLAN 10
ROUTEUR_IP = "2001:db8:10:10::1"
VICTIME_IP = "2001:db8:10:10::10"

ATTAQUES = ["fake_ra", "na_spoof", "ns_flood", "fake_dhcpv6"]
CSV_HEADER = ["phase", "attaque", "essai", "succes", "cache_voisins",
              "latence_ms", "faux_positif", "commentaire", "horodatage"]
SEUIL_SATURATION_CACHE = 512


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
        r = docker_exec("br-hosts", "nft", "destroy", "table", "bridge", table, timeout=10)
        if r.returncode != 0:
            sys.exit(f"[ERREUR] impossible de retirer la table {table} : {r.stderr.strip()}")
    r = docker_exec("br-hosts", "nft", "list", "ruleset", timeout=10)
    if r.returncode != 0:
        sys.exit(f"[ERREUR] impossible de vérifier nftables : {r.stderr.strip()}")
    if "table bridge filtrage" in r.stdout or "table bridge nd_guard" in r.stdout:
        sys.exit("[ERREUR] des règles de protection restent actives sur br-hosts.")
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


def sauvegarder_compteurs_nft(phase, attaque, essai):
    """Conserve l'état des compteurs du pont après chaque essai protégé."""
    if phase != "apres":
        return
    os.makedirs(CAPTURES, exist_ok=True)
    chemin = os.path.join(CAPTURES, f"nft_{phase}_{attaque}_{essai}.txt")
    r = docker_exec("br-hosts", "nft", "-a", "list", "ruleset", timeout=10)
    with open(chemin, "w", encoding="utf-8") as f:
        f.write(r.stdout if r.returncode == 0 else r.stderr)
    if r.returncode == 0:
        print(f"    compteurs nftables : {chemin}")
    else:
        print(f"    [ATTENTION] relevé nftables incomplet : {r.stderr.strip()}")


def lire_compteur_ns_flood():
    """Lit le compteur cumulatif de NS bloqués sur le pont du lab."""
    r = docker_exec("br-hosts", "nft", "-a", "list", "table", "bridge", "nd_guard", timeout=10)
    if r.returncode != 0:
        return None
    match = re.search(
        r"counter\s+ns_flood_bloques\s*\{[^}]*?\bpackets\s+(\d+)",
        r.stdout,
        flags=re.DOTALL,
    )
    return int(match.group(1)) if match else None


def ajouter_commentaire_csv(phase, attaque, essai, texte):
    """Ajoute une preuve mesurée à la ligne CSV de l'essai."""
    idx, lignes = derniere_ligne_csv(phase, attaque, essai)
    if idx is None or len(lignes[idx]) < 8:
        print(f"    [ATTENTION] ligne CSV introuvable pour la preuve {attaque} {essai}.")
        return
    lignes[idx][7] = (lignes[idx][7] + " " + texte).strip()
    with open(CSV_PATH, "w", newline="") as f:
        csv.writer(f).writerows(lignes)


def remplir_faux_positif(phase, attaque, essai, valeur):
    """Écrit dans la colonne faux_positif le nombre de RA légitimes bloqués
    vu par detection.py. Si le bilan manque, laisse la valeur vide pour que
    l'analyse signale une mesure incomplète plutôt que d'afficher zéro."""
    idx, lignes = derniere_ligne_csv(phase, attaque, essai)
    if idx is None:
        print(f"    [ATTENTION] aucune ligne {phase},{attaque},{essai} à compléter (faux_positif).")
        return
    lignes[idx][6] = "" if valeur is None else str(valeur)
    with open(CSV_PATH, "w", newline="") as f:
        csv.writer(f).writerows(lignes)
    if valeur is None:
        print(f"    [ATTENTION] bilan du détecteur absent; faux_positif laissé vide à la ligne {idx + 1}.")
    else:
        print(f"    [COMPLETE] ligne {idx + 1} : faux_positif={valeur} (RA légitimes bloqués)")


def remise_a_zero():
    for v in ("victim1", "victim2"):
        docker_exec(v, "ip", "-6", "route", "del", "default", "via", "fe80::2", "dev", "eth1", timeout=10)
        docker_exec(v, "ip", "-6", "neigh", "flush", "dev", "eth1", timeout=10)


def attendre_route_legitime(timeout=15):
    fin = time.time() + timeout
    while time.time() < fin:
        routes_ok = True
        for victime in ("victim1", "victim2"):
            r = docker_exec(victime, "ip", "-6", "route", "show", "default", timeout=10)
            if "via fe80::1 " not in r.stdout:
                routes_ok = False
                break
        if routes_ok:
            return True
        time.sleep(0.5)
    return False


def relancer_client_dhcp(victime):
    """Relâche le bail existant puis relance dhclient sur la victime du lab.
    Cela force un Solicit pendant l'essai DHCPv6 et restaure un bail après."""
    commande = (
        "dhclient -6 -r eth1 >/dev/null 2>&1 || true; "
        "dhclient -6 -N -v eth1 >/tmp/dhclient6.log 2>&1 &"
    )
    r = docker_exec(victime, "sh", "-c", commande, timeout=10)
    if r.returncode != 0:
        sys.exit(f"[ERREUR] impossible de relancer DHCPv6 sur {victime} : {r.stderr.strip()}")
    fin = time.time() + 25
    while time.time() < fin:
        etat = docker_exec(victime, "ip", "-6", "-o", "addr", "show", "dev", "eth1", "scope", "global", timeout=10)
        if etat.returncode == 0 and any(
            "inet6 2001:db8:10:10::" in ligne and "/128" in ligne
            for ligne in etat.stdout.splitlines()
        ):
            return
        time.sleep(0.5)
    sys.exit(f"[ERREUR] aucun bail DHCPv6 /128 détecté sur {victime}; essai arrêté pour éviter une mesure invalide.")


def adresse_globale_victime(victime):
    r = docker_exec(victime, "ip", "-6", "-o", "addr", "show", "dev", "eth1", "scope", "global", timeout=10)
    if r.returncode != 0:
        return None
    candidates = []
    for ligne in r.stdout.splitlines():
        champs = ligne.split()
        if "inet6" not in champs:
            continue
        cidr = champs[champs.index("inet6") + 1]
        adresse = cidr.split("/")[0]
        if adresse.startswith("2001:db8:10:10:"):
            candidates.append((cidr.endswith("/128"), adresse))
    return next((a for dhcp, a in candidates if dhcp), candidates[0][1] if candidates else None)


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
    """§6 : vérifie le DNS ou l'adresse issue du pool falsifié sur la victime."""
    r = docker_exec(victime, "cat", "/etc/resolv.conf", timeout=10)
    if fake_dns in r.stdout:
        return True
    a = docker_exec(victime, "ip", "-6", "-o", "addr", "show", "dev", "eth1", "scope", "global", timeout=10)
    return a.returncode == 0 and any(
        "inet6 2001:db8:10:10::6" in ligne and "/128" in ligne
        for ligne in a.stdout.splitlines()
    )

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
    if cache_voisins is not None:
        lignes[idx][4] = str(cache_voisins)
    if latence_ms is not None:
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


def fixer_succes(phase, attaque, essai, succes):
    """Remplace le succès provisoire par le résultat de la mesure côté lab."""
    idx, lignes = derniere_ligne_csv(phase, attaque, essai)
    if idx is None:
        print(f"    [ATTENTION] aucune ligne {phase},{attaque},{essai} trouvée pour le succès mesuré.")
        return
    lignes[idx][3] = str(int(bool(succes)))
    with open(CSV_PATH, "w", newline="") as f:
        csv.writer(f).writerows(lignes)
    print(f"    [COMPLETE] ligne {idx + 1} : succes={lignes[idx][3]} (mesure observée)")


def lancer_attaque(nom, phase, essai, duree, mac):
    def dans_attaquant(*cmd):
        return subprocess.Popen([
            "docker", "exec", "-e", f"IPV6LAB_RESULTS_CSV={CSV_PATH_CONTENEUR}",
            f"{LAB}-attacker", *cmd,
        ])

    if nom == "fake_ra":
        return dans_attaquant(
            "python3", "/project/attaques/fake_ra.py",
             "--iface", "eth1", "--phase", phase, "--essai", str(essai),
             "--mode", "mitm", "--duree", str(duree))
    if nom == "na_spoof":
        return dans_attaquant(
            "python3", "/project/attaques/na_spoof.py",
             "--iface", "eth1", "--phase", phase, "--essai", str(essai),
             "--routeur-ip", ROUTEUR_IP, "--victime-ip", VICTIME_IP,
             "--mode", "mitm", "--routeur-mac", mac, "--duree", str(duree))
    if nom == "ns_flood":
        return dans_attaquant(
            "python3", "/project/attaques/ns_flood.py",
             "--iface", "eth1", "--phase", phase, "--essai", str(essai),
             "--prefixe", "2001:db8:10:10::/64", "--nb-adresses", "2000",
             "--debit", "200", "--duree", str(duree), "--ping-cible", ROUTEUR_IP)
    if nom == "fake_dhcpv6":
        return dans_attaquant(
            "python3", "/project/attaques/fake_dhcpv6.py",
            "--iface", "eth1", "--phase", phase, "--essai", str(essai), "--duree", str(duree))
    raise ValueError(nom)


def un_essai(nom, phase, essai, duree, mac):
    print(f"\n=== {nom} | {phase} | essai {essai} ===")
    remise_a_zero()
    if not attendre_route_legitime():
        sys.exit("[ERREUR] la route normale via fe80::1 n'est pas revenue; campagne arrêtée pour protéger les mesures.")
    if nom == "fake_dhcpv6":
        relancer_client_dhcp("victim1")
    compteur_ns_avant = lire_compteur_ns_flood() if phase == "apres" and nom == "ns_flood" else None
    duree_detecteur = 160 if nom == "ns_flood" else (180 if nom == "fake_dhcpv6" else duree)
    proc_det, chemin_log = demarrer_detecteur(phase, nom, essai, duree_detecteur, mac)
    time.sleep(2)
    
    proc_ping = None
    if nom == "fake_ra":
        time.sleep(1)
        proc_ping = subprocess.Popen(
            ["docker", "exec", f"{LAB}-victim1", "ping", "-6", "-c", str(max(duree - 4, 3)),
             "-i", "1", CIBLE_PING], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    elif nom == "fake_dhcpv6":
        time.sleep(1)
        docker_exec("victim1", "dhclient", "-6", "-r", "eth1", timeout=10)
        proc_ping = subprocess.Popen(
            ["docker", "exec", f"{LAB}-victim1", "dhclient", "-6", "-N", "eth1"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    

    proc_att = lancer_attaque(nom, phase, essai, duree, mac)
    if nom == "na_spoof":
        # Le cache vient d'être vidé. Une sonde unique provoque une résolution
        # de voisin pendant que l'écouteur NA est déjà actif.
        time.sleep(1)
        sonde = subprocess.run(
            ["docker", "exec", f"{LAB}-victim1", "ping", "-6", "-c", "1", "-W", "2", ROUTEUR_IP],
            capture_output=True, text=True, timeout=5,
        )
        print(f"    sonde victime -> routeur : code={sonde.returncode}")
    elif nom == "fake_dhcpv6":
        time.sleep(1)
        # Le bail déjà actif peut empêcher un Solicit. Le renouvèlement force
        # le client à solliciter pendant que le faux serveur écoute.
        relancer_client_dhcp("victim1")
    # On the VM the 2,000 Scapy packets took about 70–85 seconds to send,
    # despite a 15-second requested window. Allow the whole bounded send to
    # finish before advancing to another attack (prevents overlap).
    timeout_att = max(duree + 30, 160) if nom == "ns_flood" else (max(duree + 120, 180) if nom == "fake_dhcpv6" else duree + 30)
    preuve_na_pendant = False
    if nom == "na_spoof":
        fin = time.time() + timeout_att
        while proc_att.poll() is None and time.time() < fin:
            if cache_usurpe("victim1") or cache_usurpe("victim2"):
                preuve_na_pendant = True
            time.sleep(1)
    try:
        proc_att.wait(timeout=timeout_att)
    except subprocess.TimeoutExpired:
        proc_att.kill()
        proc_att.wait(timeout=10)
        raise

    
    if proc_ping:
        proc_ping.wait(timeout=10)

    preuve = False
    if nom == "fake_ra":
        preuve = route_vers_attaquant("victim1") or route_vers_attaquant("victim2")
    elif nom == "na_spoof":
        preuve = preuve_na_pendant or cache_usurpe("victim1") or cache_usurpe("victim2")
    # fake_dhcpv6.py écrit déjà le verdict à partir du REQUEST courant :
    # une ancienne adresse ou un DNS resté dans la victime ne doit pas
    # transformer un échec de l'essai présent en succès.
    if preuve:
        corriger_succes(phase, nom, essai, True)
    elif nom == "ns_flood":
        nb_entrees, _ = compter_cache(f"{LAB}-router", "eth1")
        cible = adresse_globale_victime("victim1")
        latence = ping_depuis_conteneur(f"{LAB}-router", cible, count=4) if cible else None
        ping_perdu = cible is not None and latence is None
        reussite_mesuree = (
            (nb_entrees is not None and nb_entrees >= SEUIL_SATURATION_CACHE)
            or ping_perdu
        )
        print(f"    cache de voisins du routeur : {nb_entrees} entrée(s), "
              f"ping routeur->victime ({cible or 'adresse absente'}) : {latence} ms")
        remplir_cache_latence(phase, nom, essai, nb_entrees, latence)
        fixer_succes(phase, nom, essai, reussite_mesuree)
    else:
        print(f"    (pas de preuve côté victime pour {nom}, succes reste tel quel)")

    if phase == "apres" and nom == "ns_flood":
        compteur_ns_apres = lire_compteur_ns_flood()
        if compteur_ns_avant is not None and compteur_ns_apres is not None:
            delta = max(0, compteur_ns_apres - compteur_ns_avant)
            ajouter_commentaire_csv(phase, nom, essai, f"ns_flood_bloques_delta={delta}")
            print(f"    compteur ns_flood_bloques pour cet essai : +{delta}")
        else:
            print("    [ATTENTION] compteur ns_flood_bloques indisponible; delta non mesuré.")

    try:
        proc_det.wait(timeout=max(15, duree_detecteur + 10))
    except subprocess.TimeoutExpired:
        proc_det.kill()
        proc_det.wait(timeout=10)
    bilan = lire_bilan_detecteur(chemin_log)
    if bilan:
        remplir_faux_positif(phase, nom, essai, bilan.get("ra_legitimes_bloques"))
    else:
        remplir_faux_positif(phase, nom, essai, None)
    sauvegarder_compteurs_nft(phase, nom, essai)
    remise_a_zero()
    if nom == "fake_dhcpv6":
        # L'attaque est arrêtée : le client récupère le bail normal de Kea.
        relancer_client_dhcp("victim1")
    print(f"    log détecteur : {chemin_log}")
    idx, lignes = derniere_ligne_csv(phase, nom, essai)
    if idx is not None:
        print("    ligne CSV      :", ",".join(lignes[idx]))
    else:
        print("    [ATTENTION] toujours aucune ligne dans le CSV pour cet essai.")


def main():
    global CSV_PATH, CSV_PATH_CONTENEUR
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--phase", choices=["avant", "apres"], required=True)
    p.add_argument("--essais", type=int, default=3, help="nombre d'essais par attaque")
    p.add_argument("--attaques", nargs="+", choices=ATTAQUES, default=ATTAQUES)
    p.add_argument("--duree", type=int, default=15, help="durée d'un essai, en secondes")
    p.add_argument("--csv", default=CSV_PATH,
                   help="CSV dédié à la campagne (défaut : mesures/resultats_campagne.csv)")
    args = p.parse_args()

    if args.essais < 1 or args.duree < 1:
        p.error("--essais et --duree doivent être supérieurs à zéro")
    CSV_PATH = os.path.abspath(args.csv if os.path.isabs(args.csv) else os.path.join(RACINE, args.csv))
    try:
        if os.path.commonpath([RACINE, CSV_PATH]) != RACINE:
            p.error("--csv doit pointer vers un fichier situé dans le dossier du projet")
    except ValueError:
        p.error("--csv doit pointer vers un fichier situé dans le dossier du projet")
    CSV_PATH_CONTENEUR = "/project/" + os.path.relpath(CSV_PATH, RACINE).replace(os.sep, "/")
    os.makedirs(os.path.dirname(CSV_PATH), exist_ok=True)
    if not os.path.exists(CSV_PATH):
        with open(CSV_PATH, "w", newline="") as f:
            csv.writer(f).writerow(CSV_HEADER)
    with open(CSV_PATH, newline="") as f:
        existantes = list(csv.reader(f))
    if not existantes or existantes[0] != CSV_HEADER:
        p.error(f"en-tête CSV inattendu dans {CSV_PATH}")
    ids_prevus = {(args.phase, attaque, str(n))
                  for attaque in args.attaques
                  for n in range(1, args.essais + 1)}
    doublons = [ligne for ligne in existantes[1:]
                if len(ligne) >= 3 and (ligne[0], ligne[1], ligne[2]) in ids_prevus]
    if doublons:
        p.error(f"le CSV contient déjà {len(doublons)} essai(s) pour cette phase. "
                "Choisis un nouveau fichier pour éviter de mélanger les campagnes.")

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
                if nom == "fake_dhcpv6":
                    relancer_client_dhcp("victim1")

    csv_relatif = os.path.relpath(CSV_PATH, RACINE).replace(os.sep, "/")
    print(f"\n[OK] campagne terminée. CSV : {csv_relatif}")
    print(f"     Puis : python3 mesures/analyse.py --csv {csv_relatif} --graphes")


if __name__ == "__main__":
    main()
