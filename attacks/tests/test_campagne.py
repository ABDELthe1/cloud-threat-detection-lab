import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

RACINE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RACINE / "attacks"))
import campagne  # noqa: E402
import faux_positifs  # noqa: E402
from scenarios import CAMPAGNE, CIBLE, SCENARIOS  # noqa: E402

ALERTES = RACINE / "infra/siem/grafana/provisioning/alerting"


class Horloge:
    def __init__(self):
        self.t = 1000.0

    def time(self):
        return self.t

    def sleep(self, secondes):
        self.t += secondes


class FauxGrafana:
    """Alerte active de t=apparait a t=fin, message envoye a t=envoi (un nombre ou plusieurs)."""

    def __init__(self, horloge, titre="Force brute SSH", apparait=1030, envoi=1040, fin=9999, erreur="", labels=None):
        self.h, self.titre, self.apparait, self.envoi, self.fin = horloge, titre, apparait, envoi, fin
        self.erreur, self.labels = erreur, labels or {}

    def alertes(self):
        if not self.apparait <= self.h.t < self.fin:
            return []
        debut = datetime.fromtimestamp(self.apparait, timezone.utc).isoformat()
        return [{"labels": {"alertname": self.titre, **self.labels}, "startsAt": debut}]

    def dernier_envoi(self):
        envois = self.envoi if isinstance(self.envoi, tuple) else (self.envoi,)
        return max((e for e in envois if self.h.t >= e), default=0), self.erreur


def test_titres_attendus_existent_dans_grafana():
    fichiers = ("sigma-rules.yaml", "surveillance-rules.yaml")
    titres = {r["title"] for f in fichiers for r in yaml.safe_load((ALERTES / f).read_text())["groups"][0]["rules"]}
    assert {t for s in SCENARIOS.values() for t, _ in s.attendues} <= titres


def test_group_wait_identique_a_grafana():
    politique = yaml.safe_load((ALERTES / "telegram.yaml").read_text())["policies"][0]
    assert (politique["group_wait"], politique["group_interval"]) == (f"{campagne.GROUP_WAIT}s", "1m")


def test_cible_limitee_au_laboratoire():
    assert CIBLE == "192.168.50.20" and len(CAMPAGNE) == 8


def test_toute_modification_durable_est_nettoyee():
    for s in SCENARIOS.values():
        texte = " ".join(c for _, c, _ in s.attaque)
        if any(mot in texte for mot in ("useradd", "systemctl stop", " create ")):
            assert s.nettoyage, s.nom


def test_delai_mesure_jusqu_a_telegram():
    h = Horloge()
    delais = campagne.attendre_alertes(FauxGrafana(h), SCENARIOS[1], 1000, h)
    assert delais == {"Force brute SSH": {"grafana": 30, "telegram": 40}}


def test_message_d_une_autre_alerte_ignore():
    h = Horloge()
    delais = campagne.attendre_alertes(FauxGrafana(h, envoi=(1033, 1040)), SCENARIOS[1], 1000, h)
    assert delais["Force brute SSH"]["telegram"] == 40


def test_ancien_message_telegram_ignore():
    h = Horloge()
    delais = campagne.attendre_alertes(FauxGrafana(h, envoi=1031), SCENARIOS[1], 1000, h)
    assert "telegram" not in delais["Force brute SSH"]


def test_erreur_telegram_compte_comme_non_recu():
    h = Horloge()
    assert "telegram" not in campagne.attendre_alertes(FauxGrafana(h, erreur="401"), SCENARIOS[1], 1000, h)["Force brute SSH"]


def test_labels_exiges_ecartent_la_fausse_alerte_pg_isready():
    h, titre = Horloge(), "Lecture d'un fichier sensible"
    autre = FauxGrafana(h, titre, labels={"output_fields_proc_name": "pg_isready"})
    assert campagne.attendre_alertes(autre, SCENARIOS[5], 1000, h)[titre] == {}


def test_attend_la_fin_d_une_alerte_active():
    h = Horloge()
    campagne.attendre_calme(FauxGrafana(h, apparait=900, fin=1100), SCENARIOS[1], h)
    assert h.t >= 1100 + campagne.GROUP_INTERVAL


def test_abandonne_si_l_alerte_ne_finit_pas():
    h = Horloge()
    with pytest.raises(RuntimeError, match="toujours active"):
        campagne.attendre_calme(FauxGrafana(h, apparait=900), SCENARIOS[1], h)


def test_bilan_medianes_et_taux_hors_scenario_9():
    def essai(n, delai):
        return {"scenario": n, "nom": "x", "detecte": delai is not None, "delai_s": delai}
    lignes, total = campagne.bilan([essai(1, 40), essai(1, 60), essai(1, 50), essai(2, None), essai(2, 70), essai(9, 500)])
    assert [l["mediane_s"] for l in lignes] == [50, 70, 500]
    assert total == {"scenarios": 2, "scenarios_toujours_detectes": 1, "essais": 5, "essais_detectes": 4, "mediane_s": 55, "max_s": 70}


def test_episodes_separes_par_un_trou():
    assert faux_positifs.episodes([0, 60, 120, 300, 360]) == [(0, 120), (300, 360)]
    assert faux_positifs.episodes([]) == []
