"""Tests du service de reponse et du script de confinement, sans VM ni acces reseau exterieur."""
import importlib.machinery
import importlib.util
import json
import sys
import threading
import urllib.error
import urllib.request
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

RACINE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RACINE / "response" / "responder"))
import clients  # noqa: E402
import config  # noqa: E402
import incidents  # noqa: E402
import manuel  # noqa: E402
import playbooks  # noqa: E402
import serveur  # noqa: E402

CHEMIN = RACINE / "infra/target/responder/pfa-confinement"
_spec = importlib.util.spec_from_loader("confinement", importlib.machinery.SourceFileLoader("confinement", str(CHEMIN)))
confinement = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(confinement)

JETON = "j" * 40
ATTAQUANT, PROTEGE = "192.168.50.66", "192.168.50.1"


def echec(ip, n=1):
    return [f"Invalid user attacker{i} from {ip} port {50000 + i}" for i in range(n)]


class FauxClients:
    def __init__(self, lignes=(), panne=()):
        self.lignes, self.panne, self.commandes, self.tickets, self.messages = lignes, panne, [], [], []

    def _panne(self, nom):
        if nom in self.panne:
            raise clients.ErreurClient(f"{nom} en panne")

    def maintenant(self):
        return 1_800_000_000.0

    def lignes_loki(self, *_):
        self._panne("loki")
        return list(self.lignes)

    def cible(self, *arguments):
        self._panne("cible")
        self.commandes.append(arguments)
        return {"journaux": "ligne privee"}

    def ticket(self, titre, corps):
        self._panne("github")
        self.tickets.append((titre, corps))
        return "https://github.example/issues/1"

    def telegram(self, texte):
        self._panne("telegram")
        self.messages.append(texte)


@pytest.fixture
def cfg(tmp_path):
    return replace(config.charger({"RESPONDER_TOKEN": JETON, "DATA_DIR": str(tmp_path)}), port=0)


def alerte(nom="Force brute SSH", statut="firing", empreinte="0123456789abcdef", **labels):
    return {"status": statut, "fingerprint": empreinte, "startsAt": "2027-01-01T12:00:00Z",
            "labels": {"alertname": nom, "host": "target", "mitre": "T1110", **labels}}


SHELL = {"nom": "Shell interactif dans un conteneur", "output_fields_k8s_ns_name": "app", "output_fields_k8s_pod_name": "postgres-0"}


def executer(a, faux, cfg):
    incidents.reserver(cfg.dossier, a, faux.maintenant())
    return incidents.traiter(a, faux.maintenant(), faux, cfg)


# --- configuration
@pytest.mark.parametrize("env", [{}, {"RESPONDER_TOKEN": "court"}, {"RESPONDER_TOKEN": JETON, "BLOCK_MINUTES": "0"},
                                 {"RESPONDER_TOKEN": JETON, "GITHUB_TOKEN": "x", "GITHUB_REPO": "pas un depot"}])
def test_configuration_invalide_refusee(env):
    with pytest.raises(ValueError):
        config.charger(env)


# --- playbook 1
def test_bloque_l_attaquant_mais_pas_l_adresse_protegee(cfg):
    faux = FauxClients(echec(ATTAQUANT, 6) + echec(PROTEGE, 9))
    incident = executer(alerte(), faux, cfg)
    assert faux.commandes == [("bloquer", ATTAQUANT, 15)]
    assert any("protegee" in a for a in incident["actions"])


def test_adresse_sous_le_seuil_non_bloquee(cfg):
    faux = FauxClients(echec("192.168.50.70", 3) + echec(ATTAQUANT, 4))
    executer(alerte(), faux, cfg)
    assert faux.commandes == [("bloquer", ATTAQUANT, 15)]


def test_nom_de_compte_piege_ne_fait_pas_bloquer_une_autre_adresse():
    lignes = [f"Invalid user x from 192.168.50.77 port 22 from {ATTAQUANT} port 5{i}" for i in range(5)]
    assert playbooks.adresses_sources(lignes) == {ATTAQUANT: 5}


def test_texte_de_deconnexion_piege_ignore():
    ligne = f"Received disconnect from {ATTAQUANT} port 50000:11: Invalid user 192.168.50.77 port 1 [preauth]"
    assert not playbooks.adresses_sources([ligne] * 5)


@pytest.mark.parametrize("ligne", [
    f"Connection closed by authenticating user root {ATTAQUANT} port 60992 [preauth]",
    f"Connection reset by authenticating user root {ATTAQUANT} port 60992 [preauth]",
    f"Failed password for invalid user x from {ATTAQUANT} port 22 ssh2"])
def test_formats_de_sshd(ligne):
    assert playbooks.adresses_sources([ligne]) == {ATTAQUANT: 1}


def test_lignes_sans_adresse_valide_ignorees(cfg):
    faux = FauxClients(["Invalid user x from 999.1.1.1 port 1", "sans adresse"] * 5)
    assert "Aucune adresse" in executer(alerte(), faux, cfg)["actions"][0]
    assert not faux.commandes


def test_nom_de_machine_injecte_refuse(cfg):
    incident = executer(alerte(host='x"} |= "'), FauxClients(echec(ATTAQUANT, 6)), cfg)
    assert incident["actions"][0].startswith("ECHEC")


# --- playbook 2
def test_preuves_relevees_avant_l_isolement(cfg):
    faux = FauxClients()
    incident = executer(alerte(**SHELL), faux, cfg)
    assert faux.commandes == [("etat-pod", "app", "postgres-0"), ("isoler", "app", "postgres-0")]
    assert "ligne privee" in (cfg.dossier / incident["id"] / "preuves.json").read_text()
    assert "ligne privee" not in faux.tickets[0][1], "le ticket peut etre public"


@pytest.mark.parametrize("pod", ["", "a;reboot", "../x", "-A"])
def test_pod_absent_ou_piege_non_isole(cfg, pod):
    faux = FauxClients()
    executer(alerte(**{**SHELL, "output_fields_k8s_pod_name": pod}), faux, cfg)
    assert not faux.commandes


# --- pannes
def test_panne_github_et_telegram_ne_bloque_pas_le_confinement(cfg):
    faux = FauxClients(echec(ATTAQUANT, 6), panne=("github", "telegram"))
    incident = executer(alerte(), faux, cfg)
    assert faux.commandes and len(incident["erreurs"]) == 2 and incident["ticket"] is None


@pytest.mark.parametrize("panne", ["loki", "cible"])
def test_echec_du_playbook_signale_sans_detail_public(cfg, panne):
    faux = FauxClients(echec(ATTAQUANT, 6), panne=(panne,))
    incident = executer(alerte(), faux, cfg)
    assert incident["actions"][0].startswith("ECHEC") and "ECHEC" in faux.messages[0]
    assert "en panne" in incident["erreurs"][0] and "en panne" not in faux.tickets[0][1]


def test_isolement_fait_meme_si_les_preuves_echouent(cfg):
    class SansPreuves(FauxClients):
        def cible(self, *arguments):
            if arguments[0] == "etat-pod":
                raise clients.ErreurClient("illisible")
            return super().cible(*arguments)
    faux = SansPreuves()
    executer(alerte(**SHELL), faux, cfg)
    assert faux.commandes == [("isoler", "app", "postgres-0")]


def test_blocage_reussi_conserve_si_le_suivant_echoue(cfg):
    class UnSeul(FauxClients):
        def cible(self, *arguments):
            if self.commandes:
                raise clients.ErreurClient("coupure")
            return super().cible(*arguments)
    actions = executer(alerte(), UnSeul(echec(ATTAQUANT, 6) + echec("192.168.50.67", 5)), cfg)["actions"]
    assert "bloquee 15 min" in actions[0] and "ECHEC" in actions[1]


def test_alerte_interrompue_reprise_au_redemarrage(cfg):
    faux = FauxClients(echec(ATTAQUANT, 6))
    incidents.reserver(cfg.dossier, alerte(), 1.0)
    s = serveur.Serveur(cfg, faux)
    s.attente.join()
    s.server_close()
    assert len(faux.commandes) == 1 and not list(incidents.interrompus(cfg.dossier))


def test_erreur_http_sans_jeton(monkeypatch):
    def refuser(*_, **__):
        raise urllib.error.HTTPError("https://api.telegram.org/botSECRET/x", 401, "non", {}, None)
    monkeypatch.setattr(urllib.request, "urlopen", refuser)
    c = clients.Clients(config.charger({"RESPONDER_TOKEN": JETON, "TELEGRAM_BOT_TOKEN": "SECRET", "TELEGRAM_CHAT_ID": "1 "}))
    with pytest.raises(clients.ErreurClient) as erreur:
        c.telegram("x")
    assert "SECRET" not in str(erreur.value) and erreur.value.__cause__ is None


@pytest.mark.parametrize("code,sortie,attendu", [(0, '{"ok": 1}', {"ok": 1}), (1, "", None), (0, "pas du json", None)])
def test_commande_ssh(monkeypatch, cfg, code, sortie, attendu):
    vues = []
    monkeypatch.setattr(clients.subprocess, "run", lambda c, **_: vues.append(c) or SimpleNamespace(returncode=code, stdout=sortie, stderr="refus"))
    c = clients.Clients(cfg)
    if attendu is None:
        with pytest.raises(clients.ErreurClient):
            c.cible("etat")
    else:
        assert c.cible("etat") == attendu
    assert "StrictHostKeyChecking=yes" in vues[0] and vues[0][-1] == "etat"


def test_commande_manuelle_refuse_les_actions_inconnues(capsys):
    assert manuel.main([]) == manuel.main(["bloquer", ATTAQUANT, "5"]) == manuel.main(["liberer", "app"]) == 2


# --- service HTTP
@pytest.fixture
def service(cfg):
    faux = FauxClients(echec(ATTAQUANT, 6))
    s = serveur.Serveur(cfg, faux)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s, faux
    s.shutdown()
    s.server_close()


def envoyer(s, corps, jeton=JETON, chemin="/alertes"):
    donnees = corps if isinstance(corps, bytes) else json.dumps(corps).encode()
    requete = urllib.request.Request(f"http://127.0.0.1:{s.server_address[1]}{chemin}", donnees, {"Authorization": f"Bearer {jeton}"})
    try:
        with urllib.request.urlopen(requete, timeout=5) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as erreur:
        return erreur.code, json.load(erreur)


def test_alerte_traitee_une_seule_fois(service):
    s, faux = service
    assert envoyer(s, {"alerts": [alerte()]}) == (202, {"acceptees": 1})
    assert envoyer(s, {"alerts": [alerte()]}) == (202, {"acceptees": 0})
    s.attente.join()
    assert len(faux.commandes) == len(faux.tickets) == 1


@pytest.mark.parametrize("corps,jeton,chemin,code", [
    ({"alerts": []}, "mauvais", "/alertes", 401), ({"alerts": []}, JETON, "/autre", 404),
    (b"pas du json", JETON, "/alertes", 400), ({}, JETON, "/alertes", 400), ({"alerts": [{}]}, JETON, "/alertes", 400),
    ({"alerts": [alerte(empreinte="../../etc")]}, JETON, "/alertes", 400), (b"x" * (serveur.TAILLE_MAX + 1), JETON, "/alertes", 413)])
def test_requetes_refusees(service, corps, jeton, chemin, code):
    s, faux = service
    try:
        assert envoyer(s, corps, jeton, chemin)[0] == code
    except (ConnectionError, urllib.error.URLError):
        assert code == 413   # le service ferme sans lire un message trop gros
    assert not faux.commandes


def test_resolved_et_alertes_sans_playbook_ignorees(service):
    s, faux = service
    corps = {"alerts": [alerte(statut="resolved"), alerte("Creation d'un compte local")]}
    assert envoyer(s, corps) == (202, {"acceptees": 0})
    assert not faux.commandes


def test_sante(service):
    with urllib.request.urlopen(f"http://127.0.0.1:{service[0].server_address[1]}/sante", timeout=5) as r:
        assert r.status == 200


# --- script de confinement sur target
@pytest.fixture
def commandes(monkeypatch):
    vues = []

    def lancer(commande, **options):
        vues.append((commande, options.get("input")))
        return SimpleNamespace(returncode=0, stdout='{"items": [], "nftables": []}', stderr="")
    monkeypatch.setattr(confinement.subprocess, "run", lancer)
    return vues


@pytest.mark.parametrize("arguments", [
    [], ["reboot"], ["bloquer"], ["bloquer", PROTEGE, "5"], ["bloquer", "192.168.50.10", "5"], ["bloquer", "127.0.0.1", "5"],
    ["bloquer", "x; reboot", "5"], ["bloquer", ATTAQUANT, "0"], ["bloquer", ATTAQUANT, "99999"], ["bloquer", "0.0.0.0/0", "5"],
    ["isoler", "kube-system", "coredns"], ["isoler", "app", "--all"], ["etat-pod", "app", "a b"]])
def test_confinement_refuse(commandes, arguments, capsys):
    assert confinement.main(arguments) != 0
    assert not commandes


def test_confinement_bloque_avec_duree(commandes, capsys):
    assert confinement.main(["bloquer", ATTAQUANT, "15"]) == 0
    assert commandes[-1][0][-1] == f"{{ {ATTAQUANT} timeout 15m }}"


def test_confinement_isole_seulement_le_pod_etiquete(commandes, capsys):
    assert confinement.main(["isoler", "app", "postgres-0"]) == 0
    regle = json.loads(commandes[0][1])
    assert regle["spec"] == {"podSelector": {"matchLabels": {"pfa-isole": "oui"}}, "policyTypes": ["Ingress", "Egress"]}
    assert "postgres-0" in commandes[1][0]


def test_confinement_retour_arriere_et_etat(commandes, capsys):
    assert confinement.main(["liberer", "app", "postgres-0"]) == confinement.main(["debloquer", ATTAQUANT]) == 0
    assert confinement.main(["etat"]) == 0


def test_adresses_protegees_identiques_des_deux_cotes(cfg):
    assert set(cfg.adresses_protegees) == set(confinement.PROTEGEES)
