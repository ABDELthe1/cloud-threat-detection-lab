# PFA Cloud - Supervision et détection des menaces (laboratoire local)

Structure : infra/terraform, detections/sigma, detections/pipeline, response/responder, attacks, evidence.

## Architecture

![Architecture de la plateforme](assets/architecture.png)

Trait plein : déployé. Pointillés : prévu (le cadre du réseau `lab-net`, déjà déployé, fait exception).

## Réseau

`lab-net` : 192.168.50.0/24, NAT (pont `virbr2`). Passerelle et DNS : 192.168.50.1.
Plan détaillé : `assets/reseau.excalidraw` (ouvrir sur excalidraw.com).

| Flux | Port | État |
|------|------|------|
| Poste de l'hôte vers siem et target (SSH) | TCP 22 | déployé |
| VM vers passerelle (DNS) | 53 | déployé |
| VM vers Internet (paquets, images) | 80, 443 | déployé |
| target vers siem (journaux, Loki) | TCP 3100 | déployé |
| Poste de l'hôte vers siem (Grafana) | TCP 3000 | déployé |
| siem vers target (confinement) | TCP 22 | prêt, à déployer |
| siem vers Internet (Telegram) | TCP 443 | déployé |
| siem vers Internet (GitHub, AbuseIPDB, OTX) | TCP 443 | prévu |

PostgreSQL et le stockage S3 sont internes au cluster k3s (ClusterIP).

## Laboratoire (Phase 1)

| VM | Domaine libvirt | Adresse | Ressources | Installé par cloud-init |
|----|-----------------|---------|------------|-------------------------|
| siem | lab-siem | 192.168.50.10 | 2 vCPU, 4 Go, 30 Go | Docker, Docker Compose, jq |
| target | lab-target | 192.168.50.20 | 2 vCPU, 4 Go, 30 Go | k3s, auditd, curl, jq |

Prérequis : KVM/libvirt, Terraform, clé publique `~/.ssh/id_ed25519.pub`.

### Déployer

    cd infra/terraform
    terraform init
    terraform apply

Attendre quelques minutes (cloud-init), puis vérifier :

    ssh lab@192.168.50.10 "cloud-init status --wait; docker --version"
    ssh lab@192.168.50.20 "cloud-init status --wait; sudo k3s kubectl get nodes"

Après une recréation des VM, effacer les anciennes clés d'hôte :

    ssh-keygen -R 192.168.50.10
    ssh-keygen -R 192.168.50.20

### Arrêter, démarrer, détruire

    virsh -c qemu:///system shutdown lab-siem      # idem lab-target
    virsh -c qemu:///system start lab-siem         # idem lab-target
    terraform destroy                              # depuis infra/terraform

### Dépannage

`Temporary failure resolving ...` dans une VM : vérifier que le réseau a le DNS actif
(`virsh -c qemu:///system net-dumpxml lab-net` ne doit pas contenir `<dns enable='no'/>`).
Le bloc `dns { enabled = true }` de `main.tf` est nécessaire. cloud-init ne s'exécutant
qu'au premier démarrage, recréer les VM après correction.

## Détection, attaques et réponse

- Règles Sigma et alertes : `detections/README.md`
- Campagne d'attaques et faux positifs : `attacks/README.md`
- Playbooks de réponse : `response/README.md`
- Tableau de bord Grafana : dossier Detection, « PFA - Supervision »

## Secrets

Aucune clé ni jeton dans Git. Hook local : `pip install pre-commit && pre-commit install`.
