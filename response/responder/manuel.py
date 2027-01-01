"""Retour arriere et controle a la main. Exemples :
  docker compose exec responder python manuel.py liberer app postgres-0
  docker compose exec responder python manuel.py debloquer 192.168.50.66
  docker compose exec responder python manuel.py etat
"""
import json
import sys

from clients import Clients, ErreurClient
from config import charger

ACTIONS = {"liberer": 2, "debloquer": 1, "etat": 0}


def main(arguments):
    if not arguments or ACTIONS.get(arguments[0]) != len(arguments) - 1:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        print(json.dumps(Clients(charger()).cible(*arguments), indent=2, ensure_ascii=False))
    except ErreurClient as erreur:
        print(erreur, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
