"""Verifie chaque regle Sigma. Les tests Loki demandent un Loki vide : LOKI_URL=http://localhost:13100"""
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pipeline"))
import convertir  # noqa: E402

LOKI = os.environ.get("LOKI_URL")
FICHIERS = sorted(convertir.REGLES.glob("*.yml"))


def journal(**labels):
    return {"job": "journal", "host": "target", **labels}


def falco(regle, priorite, pod="postgres-0"):
    champs = {"k8s.pod.name": pod, "proc.name": "sh"}
    return json.dumps({"rule": regle, "priority": priorite, "output_fields": champs})


def audit(verbe, ressource, code, utilisateur="system:admin", **ref):
    return json.dumps({"verb": verbe, "user": {"username": utilisateur}, "responseStatus": {"code": code},
                       "objectRef": {"resource": ressource, "namespace": "app", **ref}})


SSH, SUDO = journal(unit="ssh.service"), journal(syslog_id="sudo")
AUTH, SYSTEMD, FALCO = journal(syslog_id="useradd"), journal(syslog_id="systemd"), journal(syslog_id="falco", unit="falco-modern-bpf.service")
K3S = {"job": "k3s-audit", "host": "target"}
INVALIDE = "Invalid user x from 192.0.2.1 port 1"
# regle : (labels, lignes qui declenchent, lignes qui ne declenchent pas)
CAS = {
    "ssh_force_brute": (SSH, [INVALIDE] * 4, [INVALIDE] * 3 + ["Accepted publickey for lab"]),
    "linux_creation_compte": (AUTH, ["new user: name=evil, UID=1005"], ["changed user 'lab'"]),
    "linux_sudo_refuse": (SUDO, ["dev : user NOT in sudoers ; TTY=pts/0"], ["lab : TTY=pts/0 ; COMMAND=/bin/ls"]),
    "linux_arret_surveillance": (SYSTEMD, ["Stopping falco-modern-bpf.service - Falco"], ["Stopping cron.service", "Started alloy.service"]),
    "falco_shell_conteneur": (FALCO, [falco("Terminal shell in container", "Notice")], ["Falco version: 0.45.2", falco("Autre", "Notice")]),
    "falco_fichier_sensible": (FALCO, [falco("Read sensitive file untrusted", "Warning", None)], [falco("Autre", "Warning")]),
    "falco_alerte_grave": (FALCO, [falco("Drop and execute new binary in container", "Critical")], ["Falco version: 0.45.2", falco("Read sensitive file untrusted", "Warning"), falco("Terminal shell in container", "Notice")]),
    "k8s_lecture_secrets": (K3S, [audit("list", "secrets", 200)], [audit("list", "secrets", 403), audit("list", "pods", 200)]),
    "k8s_exec_pod": (K3S, [audit("create", "pods", 101, subresource="exec", name="p")], [audit("create", "pods", 201)]),
    "k8s_refus_repetes": (K3S, [audit("list", "secrets", 403)] * 4, [audit("list", "secrets", 403)] * 3),
    "k8s_droits_cluster": (K3S, [audit("create", "clusterrolebindings", 201, name="x")], [audit("get", "clusterrolebindings", 200), audit("patch", "clusterroles", 200, "system:serviceaccount:kube-system:clusterrole-aggregation-controller")]),
}


def test_chaque_regle_a_un_cas_de_test():
    assert {f.stem for f in FICHIERS} == set(CAS)


@pytest.mark.parametrize("fichier", FICHIERS, ids=lambda f: f.stem)
def test_regle_complete(fichier):
    regle, requete = convertir.vers_logql(fichier)
    assert all(regle.get(c) for c in ("id", "title", "description", "tags", "level", "falsepositives"))
    assert requete.startswith("sum by (host")


def test_identifiants_uniques():
    ids = [convertir.vers_logql(f)[0]["id"] for f in FICHIERS]
    assert len(ids) == len(set(ids))


def test_alertes_grafana_a_jour():
    assert convertir.SORTIE.read_text(encoding="utf-8") == convertir.generer()


def resultat(nom, labels, lignes, cas):
    """Envoie les lignes avec un label propre au cas, puis execute la requete sur ce label."""
    maintenant = time.time_ns()
    flux = {"stream": {**labels, "cas": cas}, "values": [[str(maintenant + i), l] for i, l in enumerate(lignes)]}
    requete = urllib.request.Request(f"{LOKI}/loki/api/v1/push", json.dumps({"streams": [flux]}).encode(), {"Content-Type": "application/json"})
    urllib.request.urlopen(requete, timeout=10).close()
    logql = convertir.vers_logql(convertir.REGLES / f"{nom}.yml")[1].replace('{job=', f'{{cas="{cas}", job=', 1)
    url = f"{LOKI}/loki/api/v1/query?" + urllib.parse.urlencode({"query": logql, "time": time.time_ns() + 10**9})
    with urllib.request.urlopen(url, timeout=10) as reponse:
        return json.load(reponse)["data"]["result"]


@pytest.mark.skipif(not LOKI, reason="LOKI_URL non defini")
@pytest.mark.parametrize("nom", CAS)
def test_declenche_seulement_sur_attaque(nom):
    labels, positives, negatives = CAS[nom]
    assert resultat(nom, labels, positives, f"{nom}-oui-{time.time_ns()}")
    assert not resultat(nom, labels, negatives, f"{nom}-non-{time.time_ns()}")
