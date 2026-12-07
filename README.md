# PFA Cloud - Supervision et détection des menaces (laboratoire local)

Structure : infra/terraform, detections/sigma, detections/pipeline, response/responder, attacks, evidence, docs.

## VM de test (Phase 0)

    cd infra/terraform
    terraform init
    terraform apply
    ssh lab@$(terraform output -raw test_ip)
    terraform destroy

## Secrets

Aucune clé ni jeton dans Git. Hook local : `pip install pre-commit && pre-commit install`.
