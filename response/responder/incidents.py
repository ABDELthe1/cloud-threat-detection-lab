"""Traitement d'une alerte : playbook, dossier local, ticket, message Telegram."""
import json
import logging
import re
from datetime import datetime, timezone

from clients import ErreurClient
from playbooks import PLAYBOOKS

journal = logging.getLogger("responder")
EMPREINTE = re.compile(r"[0-9a-f]{8,64}")


def valider(corps):
    """Renvoie les alertes du message Grafana, ou leve ValueError."""
    if not isinstance(corps, dict) or not isinstance(corps.get("alerts"), list):
        raise ValueError("champ alerts absent")
    for alerte in corps["alerts"]:
        if not isinstance(alerte, dict) or not isinstance(alerte.get("labels"), dict):
            raise ValueError("alerte sans labels")
        if not all(isinstance(v, str) for v in alerte["labels"].values()):
            raise ValueError("label non textuel")
        if not EMPREINTE.fullmatch(str(alerte.get("fingerprint", ""))):
            raise ValueError("empreinte invalide")
        datetime.fromisoformat(str(alerte.get("startsAt")))
    return corps["alerts"]


def a_traiter(alerte):
    return alerte.get("status") == "firing" and alerte["labels"].get("alertname") in PLAYBOOKS


def identifiant(alerte):
    debut = datetime.fromisoformat(alerte["startsAt"]).astimezone(timezone.utc)
    return f"{debut:%Y%m%dT%H%M%SZ}-{alerte['fingerprint']}"


def iso(secondes):
    return datetime.fromtimestamp(secondes, timezone.utc).isoformat(timespec="milliseconds")


def reserver(dossier, alerte, recu):
    """Enregistre l'alerte sur disque. Renvoie False si elle est deja connue, meme apres un redemarrage."""
    try:
        (dossier / identifiant(alerte)).mkdir(parents=True)
    except FileExistsError:
        return False
    (dossier / identifiant(alerte) / "alerte.json").write_text(json.dumps({"alerte": alerte, "recu": recu}), encoding="utf-8")
    return True


def interrompus(dossier):
    """Alertes acceptees mais non terminees avant un arret du service : (alerte, recu)."""
    for fichier in sorted(dossier.glob("*/alerte.json")):
        if not (fichier.parent / "incident.json").exists():
            contenu = json.loads(fichier.read_text(encoding="utf-8"))
            yield contenu["alerte"], contenu["recu"]


def _essayer(nom, action, erreurs):
    """Une panne de GitHub ou de Telegram ne doit pas effacer le resultat du confinement."""
    try:
        return action()
    except Exception as erreur:  # quelle que soit la panne, l'incident doit etre enregistre
        journal.error("%s : %s", nom, erreur if isinstance(erreur, ErreurClient) else type(erreur).__name__)
        erreurs.append(str(erreur) if isinstance(erreur, ErreurClient) else f"{nom} : {type(erreur).__name__}")
        return None


def _corps_ticket(incident):
    lignes = "\n".join(f"- {a}" for a in incident["actions"])
    return (f"| Champ | Valeur |\n|---|---|\n| Regle | {incident['regle']} |\n| ATT&CK | {incident['mitre']} |\n"
            f"| Machine | {incident['machine']} |\n| Debut de l'alerte | {incident['alerte']} |\n"
            f"| Action terminee | {incident['action_terminee']} |\n\n**Actions**\n\n{lignes}\n\n"
            f"Preuves conservees sur siem, incident `{incident['id']}`.")


def traiter(alerte, recu, clients, config):
    nom, ident = alerte["labels"]["alertname"], identifiant(alerte)
    dossier, erreurs = config.dossier / ident, []
    try:
        actions, preuves = PLAYBOOKS[nom](alerte, clients, config, erreurs)
    except Exception as erreur:  # le detail reste sur siem : le ticket peut etre public
        journal.exception("playbook %s", nom)
        actions, preuves = ["ECHEC du playbook, intervention manuelle necessaire"], {}
        erreurs.append(str(erreur))
    fini = clients.maintenant()
    incident = {
        "id": ident, "regle": nom, "mitre": alerte["labels"].get("mitre", ""),
        "machine": alerte["labels"].get("host", ""), "alerte": alerte["startsAt"], "recu": iso(recu),
        "action_terminee": iso(fini), "duree_action_s": round(fini - recu, 3), "actions": actions,
    }
    (dossier / "preuves.json").write_text(json.dumps(preuves, indent=2, ensure_ascii=False), encoding="utf-8")
    titre = f"[Incident] {nom} sur {incident['machine']}"
    ticket = _essayer("ticket", lambda: clients.ticket(titre, _corps_ticket(incident)), erreurs)
    resume = "\n".join(f"- {a}" for a in actions)
    texte = f"Reponse automatique : {nom}\n{resume}\nTicket : {ticket or 'local, ' + ident}"
    _essayer("telegram", lambda: clients.telegram(texte), erreurs)
    incident = {**incident, "ticket": ticket, "erreurs": erreurs}
    (dossier / "incident.json").write_text(json.dumps(incident, indent=2, ensure_ascii=False), encoding="utf-8")
    journal.info("incident %s : %s", ident, " ; ".join(actions))
    return incident
