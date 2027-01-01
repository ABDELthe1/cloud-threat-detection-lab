"""Compte les alertes qu'une periode sans attaque aurait declenchees, en rejouant les regles dans Loki.

Usage : .venv/bin/python attacks/faux_positifs.py --debut 2027-01-01T11:27:25 --fin 2027-01-01T13:30:00   (heure UTC)
Lecture seule : rien n'est modifie sur les VM.
"""
import argparse
import json
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import yaml

REGLES = Path(__file__).resolve().parents[1] / "infra/siem/grafana/provisioning/alerting/sigma-rules.yaml"
PAS = 60   # Grafana evalue chaque regle une fois par minute


def episodes(instants, pas=PAS):
    """Regroupe des instants consecutifs : un episode correspond a un message Telegram."""
    groupes = []
    for t in sorted(instants):
        if groupes and t - groupes[-1][1] <= pas:
            groupes[-1] = (groupes[-1][0], t)
        else:
            groupes.append((t, t))
    return groupes


def interroger(loki, requete, debut, fin):
    parametres = {"query": requete, "start": int(debut), "end": int(fin), "step": PAS}
    with urllib.request.urlopen(f"{loki}/loki/api/v1/query_range?{urllib.parse.urlencode(parametres)}", timeout=60) as r:
        return json.load(r)["data"]["result"]


def mesurer(loki, debut, fin):
    for regle in yaml.safe_load(REGLES.read_text(encoding="utf-8"))["groups"][0]["rules"]:
        for serie in interroger(loki, regle["data"][0]["model"]["expr"], debut, fin):
            for premier, dernier in episodes([float(t) for t, _ in serie["values"]]):
                yield {"regle": regle["title"], "labels": serie["metric"],
                       "debut": datetime.fromtimestamp(premier, timezone.utc).isoformat(),
                       "duree_min": round((dernier - premier) / 60) + 1}


def utc(texte):
    return datetime.fromisoformat(texte).replace(tzinfo=timezone.utc).timestamp()


def main():
    analyse = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    analyse.add_argument("--debut", type=utc, required=True)
    analyse.add_argument("--fin", type=utc, required=True)
    analyse.add_argument("--loki", default="http://192.168.50.10:3100")
    a = analyse.parse_args()
    if a.fin <= a.debut:
        analyse.error("la fin doit suivre le debut")
    trouves = list(mesurer(a.loki, a.debut, a.fin))
    lignes = sum(float(s["value"][1]) for s in [
        {"value": v} for serie in interroger(a.loki, 'sum(count_over_time({host="target"}[1m]))', a.debut + 60, a.fin) for v in serie["values"]])
    print(json.dumps({"duree_h": round((a.fin - a.debut) / 3600, 2), "lignes_de_journal": int(lignes),
                      "faux_positifs": len(trouves), "detail": trouves}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
