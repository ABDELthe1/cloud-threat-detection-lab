"""Service de reponse : recoit les alertes de Grafana (POST /alertes) et lance le playbook adapte."""
import hmac
import json
import logging
import queue
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from clients import Clients
from config import charger
from incidents import a_traiter, interrompus, reserver, traiter, valider

TAILLE_MAX = 256 * 1024
FILE_MAX = 100
journal = logging.getLogger("responder")


class Serveur(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, config, clients):
        super().__init__(("", config.port), Requete)
        self.config, self.clients = config, clients
        self.attente = queue.Queue()
        for element in interrompus(config.dossier):
            self.attente.put(element)
        threading.Thread(target=self._travailler, daemon=True).start()

    def _travailler(self):
        """Un seul fil : les actions sur la cible ne se croisent jamais."""
        while True:
            alerte, recu = self.attente.get()
            try:
                traiter(alerte, recu, self.clients, self.config)
            except Exception:  # le service doit survivre a un incident imprevu
                journal.exception("incident non traite")
            finally:
                self.attente.task_done()

    def accepter(self, alertes):
        recu = self.clients.maintenant()
        nouvelles = [a for a in alertes if a_traiter(a) and reserver(self.config.dossier, a, recu)]
        for alerte in nouvelles:
            self.attente.put((alerte, recu))
        return len(nouvelles)


class Requete(BaseHTTPRequestHandler):
    timeout = 10

    def _repondre(self, code, **corps):
        donnees = json.dumps(corps).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(donnees)))
        self.end_headers()
        self.wfile.write(donnees)

    def _autorise(self):
        recu = self.headers.get("Authorization", "").encode()
        return hmac.compare_digest(recu, f"Bearer {self.server.config.jeton_webhook}".encode())

    def do_GET(self):
        if self.path == "/sante":
            return self._repondre(200, etat="ok")
        return self._repondre(404, erreur="inconnu")

    def do_POST(self):
        self.close_connection = True
        if self.path != "/alertes":
            return self._repondre(404, erreur="inconnu")
        if not self._autorise():
            journal.warning("jeton refuse depuis %s", self.client_address[0])
            return self._repondre(401, erreur="jeton refuse")
        try:
            taille = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._repondre(411, erreur="taille absente")
        if not 0 < taille <= TAILLE_MAX:
            return self._repondre(413, erreur="taille refusee")
        try:
            alertes = valider(json.loads(self.rfile.read(taille)))
        except (ValueError, TypeError) as erreur:
            journal.warning("message refuse : %s", erreur)
            return self._repondre(400, erreur="message invalide")
        if self.server.attente.qsize() >= FILE_MAX:
            return self._repondre(503, erreur="file pleine")
        return self._repondre(202, acceptees=self.server.accepter(alertes))

    def log_message(self, *_):
        """Les evenements utiles sont deja journalises."""


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    config = charger()
    config.dossier.mkdir(parents=True, exist_ok=True)
    journal.info("service pret sur le port %s, tickets GitHub : %s", config.port, "oui" if config.github_jeton else "non")
    Serveur(config, Clients(config)).serve_forever()


if __name__ == "__main__":
    main()
