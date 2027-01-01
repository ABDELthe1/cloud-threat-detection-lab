"""Rejoue les scenarios d'attaque et mesure le delai jusqu'a l'envoi de l'alerte sur Telegram.

Usage (poste hote) :
  python3 attacks/campagne.py                   une serie des 8 scenarios
  python3 attacks/campagne.py --series 3        trois series
  python3 attacks/campagne.py --scenarios 1,4   quelques scenarios
  python3 attacks/campagne.py --bilan           tableau des resultats enregistres

Le delai va du lancement de l'attaque a l'instant ou Grafana a envoye le message a Telegram.
Les deux instants sont lus sur l'horloge du poste hote, a une seconde pres environ.
"""
import argparse
import base64
import getpass
import json
import os
import statistics
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from scenarios import CAMPAGNE, CIBLE, SCENARIOS

GRAFANA = "http://192.168.50.10:3000"
RESULTATS = Path(__file__).resolve().parents[1] / "evidence" / "campagne"
GROUP_WAIT = 10        # telegram.yaml : Grafana attend 10 s avant d'envoyer
GROUP_INTERVAL = 60    # telegram.yaml : un groupe se ferme au plus 1 min apres la fin de l'alerte
CALME_MAX = 900
MARGE = 2              # secondes entre deux lectures de Grafana


class Grafana:
    def __init__(self, mot_de_passe):
        self._entete = "Basic " + base64.b64encode(f"admin:{mot_de_passe}".encode()).decode()

    def _lire(self, chemin):
        requete = urllib.request.Request(GRAFANA + chemin, headers={"Authorization": self._entete})
        with urllib.request.urlopen(requete, timeout=10) as reponse:
            return json.load(reponse)

    def alertes(self):
        return self._lire("/api/alertmanager/grafana/api/v2/alerts?active=true")

    def dernier_envoi(self):
        """(instant, erreur) du dernier message Telegram, a l'heure de siem."""
        for recepteur in self._lire("/api/alertmanager/grafana/config/api/v1/receivers"):
            if recepteur["name"] == "telegram":
                envoi = recepteur["integrations"][0]
                return instant(envoi["lastNotifyAttempt"]), envoi.get("lastNotifyAttemptError", "")
        raise RuntimeError("contact telegram absent de Grafana")


def instant(texte):
    return datetime.fromisoformat(texte).timestamp()


def executer(etapes, source=None):
    for compte, commande, options in etapes:
        lien = ["-b", source] if source else []
        yield subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", *lien, *options, f"{compte}@{CIBLE}", commande],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90, check=False)


def correspond(alerte, titre, labels):
    presents = alerte["labels"]
    return presents.get("alertname") == titre and all(presents.get(c) == v for c, v in labels.items())


def trouver(alertes, attendue):
    return next((a for a in alertes if correspond(a, *attendue)), None)


def attendre_calme(grafana, scenario, horloge=time):
    """Une alerte encore active ne serait pas renvoyee : attendre sa fin avant d'attaquer."""
    debut, etait_active = horloge.time(), False
    titres = {titre for titre, _ in scenario.attendues}
    while any(a["labels"].get("alertname") in titres for a in grafana.alertes()):
        if horloge.time() - debut > CALME_MAX:
            raise RuntimeError(f"alerte toujours active apres {CALME_MAX} s : {', '.join(sorted(titres))}")
        etait_active = True
        horloge.sleep(5)
    if etait_active:
        horloge.sleep(GROUP_INTERVAL + GROUP_WAIT)


def attendre_alertes(grafana, scenario, debut, horloge=time):
    """Renvoie {titre: {"grafana": s, "telegram": s}} ; une valeur absente signifie non recu.

    Grafana ne garde qu'une heure d'envoi, commune a toutes les alertes. On retient donc le premier
    envoi observe une fois ecoule le group_wait propre a chaque alerte (moins la marge de lecture).
    """
    delais = {titre: {} for titre, _ in scenario.attendues}
    envoi_precedent, _ = grafana.dernier_envoi()
    while horloge.time() - debut < scenario.attente_max:
        actives, (envoi, erreur) = grafana.alertes(), grafana.dernier_envoi()
        ecoule = round(horloge.time() - debut, 1)
        nouvel_envoi, envoi_precedent = envoi != envoi_precedent and not erreur, envoi
        for attendue in scenario.attendues:
            mesure = delais[attendue[0]]
            if "grafana" not in mesure and trouver(actives, attendue):
                mesure["grafana"] = ecoule
            elif nouvel_envoi and "telegram" not in mesure and ecoule >= mesure.get("grafana", ecoule) + GROUP_WAIT - MARGE:
                mesure["telegram"] = ecoule
        if all("telegram" in m for m in delais.values()):
            break
        horloge.sleep(1)
    return delais


def jouer(scenario, grafana, source=None):
    attendre_calme(grafana, scenario)
    debut = time.time()
    try:
        sorties = list(executer(scenario.attaque, source))
        attendu = scenario.options.get("echec_attendu")   # texte du refus : une panne reseau n'est pas un refus
        echecs = [s.stderr.strip()[-200:] for s in sorties if s.returncode and not (attendu and attendu in s.stderr)]
        if echecs:
            raise RuntimeError(f"l'attaque n'a pas ete executee : {echecs[0]}")
        if scenario.nettoyer_apres_alerte:
            delais = attendre_alertes(grafana, scenario, debut)
    finally:
        for sortie in executer(scenario.nettoyage):
            if sortie.returncode:
                print(f"  ATTENTION, nettoyage a refaire a la main : {sortie.stderr.strip()[-200:]}", file=sys.stderr)
    if not scenario.nettoyer_apres_alerte:
        delais = attendre_alertes(grafana, scenario, debut)
    recus = [m.get("telegram") for m in delais.values()]
    return {
        "scenario": scenario.numero, "nom": scenario.nom, "technique": scenario.technique,
        "debut": datetime.fromtimestamp(debut, timezone.utc).isoformat(timespec="seconds"),
        "detecte": None not in recus, "delai_s": None if None in recus else max(recus), "alertes": delais,
    }


def bilan(resultats):
    """Une ligne par scenario, puis le total. Le delai retenu est celui de la derniere alerte attendue."""
    lignes, tous = [], []
    for numero in sorted({r["scenario"] for r in resultats}):
        essais = [r for r in resultats if r["scenario"] == numero]
        delais = [r["delai_s"] for r in essais if r["detecte"]]
        tous += delais if numero in CAMPAGNE else []
        lignes.append({"scenario": numero, "nom": essais[0]["nom"], "essais": len(essais), "detectes": len(delais),
                       "mediane_s": statistics.median(delais) if delais else None,
                       "min_s": min(delais, default=None), "max_s": max(delais, default=None)})
    campagne = [ligne for ligne in lignes if ligne["scenario"] in CAMPAGNE]
    return lignes, {
        "scenarios": len(campagne), "scenarios_toujours_detectes": sum(l["detectes"] == l["essais"] for l in campagne),
        "essais": sum(l["essais"] for l in campagne), "essais_detectes": sum(l["detectes"] for l in campagne),
        "mediane_s": statistics.median(tous) if tous else None, "max_s": max(tous, default=None)}


def lire_resultats():
    return [r for f in sorted(RESULTATS.glob("serie-*.json")) for r in json.loads(f.read_text(encoding="utf-8"))]


def afficher_bilan():
    resultats = lire_resultats()
    if not resultats:
        sys.exit("Aucun resultat enregistre")
    lignes, total = bilan(resultats)
    for l in lignes:
        print(f"{l['scenario']} {l['nom']:<50} {l['detectes']}/{l['essais']}  mediane {l['mediane_s']} s  ({l['min_s']} a {l['max_s']})")
    print(json.dumps(total, indent=2))


def lire_arguments():
    analyse = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    analyse.add_argument("--series", type=int, default=1)
    analyse.add_argument("--scenarios", default=",".join(map(str, CAMPAGNE)))
    analyse.add_argument("--source", help="adresse source du scenario 1, deja ajoutee au poste hote")
    analyse.add_argument("--bilan", action="store_true")
    return analyse.parse_args()


def main():
    arguments = lire_arguments()
    if arguments.bilan:
        return afficher_bilan()
    choisis = [SCENARIOS[int(n)] for n in arguments.scenarios.split(",")]
    grafana = Grafana(os.environ.get("GRAFANA_PASSWORD") or getpass.getpass("Mot de passe admin de Grafana : "))
    grafana.dernier_envoi()   # echoue tout de suite si le mot de passe est faux
    RESULTATS.mkdir(parents=True, exist_ok=True)
    for serie in range(1, arguments.series + 1):
        fichier, resultats = RESULTATS / f"serie-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.json", []
        print(f"Serie {serie}/{arguments.series}")
        for scenario in choisis:
            print(f"  {scenario.numero}. {scenario.nom} ... ", end="", flush=True)
            resultat = jouer(scenario, grafana, arguments.source if scenario.numero == 1 else None)
            resultats = [*resultats, resultat]
            fichier.write_text(json.dumps(resultats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(f"detecte en {resultat['delai_s']} s" if resultat["detecte"] else f"NON DETECTE {resultat['alertes']}")
    afficher_bilan()


if __name__ == "__main__":
    main()
