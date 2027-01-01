# Regles de detection

Les regles sont ecrites en Sigma (`sigma/`), puis converties en alertes Grafana.
Fichier genere : `infra/siem/grafana/provisioning/alerting/sigma-rules.yaml` (ne pas le modifier a la main).

| Regle | Niveau | ATT&CK |
|-------|--------|--------|
| `falco_alerte_grave.yml` : Autre alerte Falco grave | high | selon la regle |
| `falco_fichier_sensible.yml` : Lecture d'un fichier sensible | high | T1003.008 |
| `falco_shell_conteneur.yml` : Shell interactif dans un conteneur | high | T1609 |
| `k8s_droits_cluster.yml` : Attribution de droits sur le cluster | high | T1098.006 |
| `k8s_exec_pod.yml` : Commande executee dans un pod | medium | T1609 |
| `k8s_lecture_secrets.yml` : Lecture de secrets Kubernetes | high | T1552.007 |
| `k8s_refus_repetes.yml` : Refus d'acces Kubernetes repetes | medium | T1613 |
| `linux_arret_surveillance.yml` : Arret d'un outil de surveillance | high | T1685 |
| `linux_creation_compte.yml` : Creation d'un compte local | high | T1136.001 |
| `linux_sudo_refuse.yml` : Usage refuse de sudo | medium | T1548.003 |
| `ssh_force_brute.yml` : Force brute SSH | high | T1110 |

## Modifier une regle

    python3 -m venv .venv && .venv/bin/pip install -r detections/requirements.txt
    .venv/bin/python detections/pipeline/convertir.py
    .venv/bin/python -m pytest detections/tests

Avec `LOKI_URL=http://localhost:3100` (Loki de test), les tests rejouent aussi des evenements fictifs :
chaque regle doit se declencher sur l'attaque et rester muette sur l'activite normale.

`fields` sert de regroupement : chaque valeur differente produit une alerte separee.

## Alerte de collecte

`infra/siem/grafana/provisioning/alerting/surveillance-rules.yaml` : alerte si `target` n'envoie plus aucun journal.
Elle est ecrite a la main, car Sigma decrit un evenement present et non une absence d'evenements.
