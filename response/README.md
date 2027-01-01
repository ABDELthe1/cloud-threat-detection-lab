# Réponse automatique

Grafana envoie deux alertes au service `responder` (conteneur sur siem), qui agit sur target par SSH.

| Alerte | Action | Retour arrière |
|--------|--------|----------------|
| Force brute SSH | Trouve l'adresse source dans Loki et la bloque dans nftables | Automatique après 15 minutes |
| Shell interactif dans un conteneur | Garde l'état et les journaux du pod, puis l'isole du réseau | `manuel.py liberer app <pod>` |

Chaque incident laisse un dossier `~/siem/incidents/<id>/` sur siem, un message Telegram et, si `GITHUB_TOKEN` est défini, un ticket GitHub.
Les journaux du pod restent sur siem : le ticket peut être public.

## Protections

- Jeton partagé vérifié à chaque requête, aucun port publié hors du réseau de Compose.
- Adresses protégées (poste hôte, siem, target) refusées par le service et par target.
- Compte `responder` sur target : une clé SSH limitée à siem et à une seule commande, `pfa-confinement`, qui vérifie ses arguments.
- Une alerte n'est traitée qu'une fois ; une alerte interrompue par un arrêt est reprise au redémarrage.

## Limites

- Une seule alerte SSH existe par machine : un second attaquant arrivé pendant qu'elle est active n'est pas bloqué.
- L'isolement coupe le réseau du pod, pas un shell déjà ouvert par `kubectl exec`.

## Installation

Sur siem, créer la clé (sans phrase de passe, lisible par le seul compte `lab`) et le jeton :

    cd ~/siem && mkdir -p secrets incidents && chmod 700 secrets
    ssh-keygen -t ed25519 -N '' -C responder@siem -f secrets/responder_ed25519
    ssh-keyscan -t ed25519 192.168.50.20 > secrets/known_hosts
    printf '\nRESPONDER_TOKEN=%s\n' "$(openssl rand -hex 24)" >> .env

Copier la clé publique et `infra/target/responder/` sur target, puis lancer `sudo ./installer.sh responder_ed25519.pub`.
Copier `response/responder/` vers `~/siem/responder/`, puis lancer `docker compose up -d --build` sur siem.

Facultatif, dans `.env` : `GITHUB_REPO=proprietaire/depot` et `GITHUB_TOKEN` (permission Issues, ce dépôt seulement).

## Contrôle et tests

    docker compose exec responder python manuel.py etat                            # sur siem
    .venv/bin/python -m pytest --import-mode=importlib response/tests attacks/tests   # poste hôte
