"""Convertit les regles Sigma en alertes Grafana (LogQL).

Usage : python detections/pipeline/convertir.py [--verifier]
"""
import sys
from pathlib import Path

import yaml
from sigma.backends.loki import LogQLBackend
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline

RACINE = Path(__file__).resolve().parents[2]
REGLES = RACINE / "detections" / "sigma"
PIPELINE = RACINE / "detections" / "pipeline" / "loki.yaml"
SORTIE = RACINE / "infra/siem/grafana/provisioning/alerting/sigma-rules.yaml"
FENETRE = "5m"
FENETRE_SECONDES = 300
ENTETE = "# Genere par detections/pipeline/convertir.py : ne pas modifier a la main\n"


def vers_logql(chemin: Path) -> tuple[dict, str]:
    """Renvoie la regle principale du fichier et sa requete LogQL avec seuil."""
    texte = chemin.read_text(encoding="utf-8")
    regle = list(yaml.safe_load_all(texte))[-1]
    backend = LogQLBackend(processing_pipeline=ProcessingPipeline.from_yaml(PIPELINE.read_text(encoding="utf-8")))
    requetes = backend.convert(SigmaCollection.from_yaml(texte))
    if len(requetes) != 1:
        raise ValueError(f"{chemin.name} : 1 requete attendue, {len(requetes)} obtenue(s)")
    requete = requetes[0].strip()
    if "correlation" in regle:
        return regle, requete
    labels = ", ".join(champ.replace(".", "_") for champ in regle["fields"])
    return regle, f"sum by ({labels}) (count_over_time({requete} [{FENETRE}])) > 0"


def technique(regle: dict) -> str:
    codes = [t.removeprefix("attack.").upper() for t in regle["tags"] if t.startswith("attack.t1")]
    return codes[0] if codes else "selon la regle"


def vers_grafana(chemin: Path) -> dict:
    regle, requete = vers_logql(chemin)
    return {
        "uid": f"sigma-{chemin.stem}".replace("_", "-"),
        "title": regle["title"],
        "condition": "C",
        "for": "0s",
        "noDataState": "OK",
        "execErrState": "Error",
        "labels": {"severity": regle["level"], "mitre": technique(regle), "source": "sigma"},
        "annotations": {"summary": regle["description"], "sigma_id": regle["id"]},
        "data": [
            {
                "refId": "A",
                "relativeTimeRange": {"from": FENETRE_SECONDES, "to": 0},
                "datasourceUid": "loki",
                "model": {"refId": "A", "editorMode": "code", "queryType": "instant", "expr": requete},
            },
            {
                "refId": "C",
                "datasourceUid": "__expr__",
                "model": {
                    "refId": "C",
                    "type": "threshold",
                    "expression": "A",
                    "conditions": [{"evaluator": {"type": "gt", "params": [0]}}],
                },
            },
        ],
    }


def generer() -> str:
    regles = [vers_grafana(chemin) for chemin in sorted(REGLES.glob("*.yml"))]
    document = {
        "apiVersion": 1,
        "groups": [{"orgId": 1, "name": "sigma", "folder": "Detection", "interval": "1m", "rules": regles}],
    }
    return ENTETE + yaml.safe_dump(document, sort_keys=False, allow_unicode=True, width=1000)


def main() -> int:
    contenu = generer()
    if "--verifier" in sys.argv:
        a_jour = SORTIE.exists() and SORTIE.read_text(encoding="utf-8") == contenu
        print("A jour" if a_jour else "Perime : relancer convertir.py")
        return 0 if a_jour else 1
    SORTIE.write_text(contenu, encoding="utf-8")
    print(f"{contenu.count('uid: sigma-')} regles ecrites dans {SORTIE.relative_to(RACINE)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
