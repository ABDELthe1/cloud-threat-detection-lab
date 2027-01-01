"""Les deux playbooks : force brute SSH et shell dans un conteneur.

Un playbook recoit une alerte validee et renvoie (actions, preuves). Les actions vont dans
le ticket, qui peut etre public. Les preuves restent sur la VM siem.
"""
import ipaddress
import re
from collections import Counter

from clients import ErreurClient

SEUIL_ECHECS = 3          # identique a la regle Sigma : plus de 3 echecs
FENETRE_LOKI = 360        # fenetre de la regle (5 min) + intervalle d'evaluation (1 min)
REQUETE_SSH = ('{job="journal", unit="ssh.service", host="%s"} '
               '|~ "(?i)Failed password|Invalid user|Connection (closed|reset) by authenticating user"')
# Ligne entiere exigee : ni un nom de compte piege ("x from 192.0.2.9 port 1"), ni le texte libre
# d'un message de deconnexion ne peuvent faire bloquer une autre adresse
ADRESSE = re.compile(r"^(?:Invalid user .* from|Failed password for .* from|Connection (?:closed|reset) by authenticating user .*)"
                     r" (\S+) port \d+(?: ssh2)?(?: \[preauth\])?\s*$")
NOM_K8S = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")
MACHINE = re.compile(r"[a-zA-Z0-9-]{1,63}")


def adresses_sources(lignes):
    """Compte les echecs par adresse IPv4. Les lignes sans adresse valide sont ignorees."""
    compte = Counter()
    for ligne in lignes:
        trouve = ADRESSE.search(ligne)
        if not trouve:
            continue
        try:
            compte[str(ipaddress.IPv4Address(trouve.group(1)))] += 1
        except ValueError:
            continue
    return compte


def tenter(actions, erreurs, reussite, echec, action):
    """Lance une action et note son resultat : l'echec d'une action n'efface pas les precedentes."""
    try:
        resultat = action()
    except ErreurClient as erreur:
        erreurs.append(str(erreur))
        actions.append(f"ECHEC : {echec}, intervention manuelle necessaire")
        return None
    actions.append(reussite)
    return resultat


def est_protegee(adresse, reseaux):
    return any(ipaddress.ip_address(adresse) in reseau for reseau in reseaux)


def force_brute_ssh(alerte, clients, config, erreurs):
    machine = alerte["labels"].get("host", "")
    if not MACHINE.fullmatch(machine):
        raise ValueError("nom de machine absent ou invalide")
    fin = clients.maintenant()
    compte = adresses_sources(clients.lignes_loki(REQUETE_SSH % machine, fin - FENETRE_LOKI, fin))
    actions = []
    for adresse, echecs in compte.most_common():
        if est_protegee(adresse, config.adresses_protegees):
            actions.append(f"{adresse} : {echecs} echecs, adresse protegee, non bloquee")
        elif echecs <= SEUIL_ECHECS:
            actions.append(f"{adresse} : {echecs} echec(s), sous le seuil, non bloquee")
        else:
            tenter(actions, erreurs, f"{adresse} : {echecs} echecs, bloquee {config.duree_blocage_min} min (retrait automatique)",
                   f"{adresse} non bloquee ({echecs} echecs)",
                   lambda ip=adresse: clients.cible("bloquer", ip, config.duree_blocage_min))
    return actions or ["Aucune adresse source trouvee dans Loki, rien n'a ete bloque"], {"echecs_par_adresse": dict(compte)}


def shell_conteneur(alerte, clients, _config, erreurs):
    labels, actions = alerte["labels"], []
    espace, pod = labels.get("output_fields_k8s_ns_name", ""), labels.get("output_fields_k8s_pod_name", "")
    if not (NOM_K8S.fullmatch(espace) and NOM_K8S.fullmatch(pod)):
        return ["Pod non identifie par Falco, isolement a faire a la main"], {}
    # Preuves avant l'isolement, mais leur echec ne doit jamais empecher l'isolement
    preuves = tenter(actions, erreurs, f"Etat et journaux du pod {espace}/{pod} conserves sur siem",
                     "preuves non relevees", lambda: clients.cible("etat-pod", espace, pod))
    tenter(actions, erreurs, f"Pod {espace}/{pod} isole du reseau (retour arriere : manuel.py liberer {espace} {pod})",
           f"pod {espace}/{pod} non isole", lambda: clients.cible("isoler", espace, pod))
    return actions, preuves or {}


PLAYBOOKS = {
    "Force brute SSH": force_brute_ssh,
    "Shell interactif dans un conteneur": shell_conteneur,
}
