# Campagne d'attaques

Huit scénarios rejoués contre la VM target du laboratoire, et rien d'autre : l'adresse est fixée dans `scenarios.py`.
Le script mesure le temps entre l'attaque et l'envoi du message Telegram, puis annule chaque modification.

    python3 attacks/campagne.py --series 3        # demande le mot de passe admin de Grafana
    python3 attacks/campagne.py --scenarios 9     # arrêt d'Alloy : alerte « plus aucun journal »
    python3 attacks/campagne.py --bilan

Les résultats sont écrits dans `evidence/campagne/`.

## Faux positifs

Rejoue les règles dans Loki sur une période sans attaque (heures UTC, lecture seule) :

    .venv/bin/python attacks/faux_positifs.py --debut 2027-01-01T11:27:25 --fin 2027-01-01T13:30:00
