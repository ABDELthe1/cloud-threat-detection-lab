# Manifestes Kubernetes (k3s sur la VM target)

| Fichier | Contenu |
|---------|---------|
| `rbac/rbac.yaml` | Namespaces `identities` et `app`, trois comptes de service (admin, dev, auditor) et leurs droits |
| `apps/postgres.yaml` | PostgreSQL 16 (journalise connexions et DDL) |
| `apps/seaweedfs.yaml` | Stockage objet compatible S3 (remplace MinIO, dont les images ne sont plus distribuees publiquement) |
| `apps/s3-smoke-test.yaml` | Job de test : cree un bucket, envoie et relit un fichier |

## Secrets (jamais dans Git)

Les mots de passe sont generes sur la VM et ne s'affichent pas :

    ssh lab@192.168.50.20 'sudo k3s kubectl -n app create secret generic s3-credentials --from-literal=access-key=labadmin --from-literal=secret-key="$(openssl rand -base64 24 | tr -d "=+/")"
    sudo k3s kubectl -n app create secret generic postgres-credentials --from-literal=user=labadmin --from-literal=password="$(openssl rand -base64 24 | tr -d "=+/")"'

## Deploiement

Le dossier /tmp de la VM est vide a chaque redemarrage : copier les fichiers avant chaque application.

    scp infra/k8s/rbac/rbac.yaml infra/k8s/apps/*.yaml lab@192.168.50.20:/tmp/
    ssh lab@192.168.50.20 "sudo k3s kubectl apply -f /tmp/rbac.yaml -f /tmp/postgres.yaml -f /tmp/seaweedfs.yaml"

## Verification

    ssh lab@192.168.50.20 "sudo k3s kubectl -n app get pods,pvc"
    ssh lab@192.168.50.20 "sudo k3s kubectl apply -f /tmp/s3-smoke-test.yaml"
    ssh lab@192.168.50.20 "sudo k3s kubectl -n app logs job/s3-smoke-test"

Resultat attendu du test : `S3 OK`.
