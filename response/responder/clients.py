"""Acces aux services exterieurs : Loki, machine cible (SSH), GitHub et Telegram."""
import json
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

DELAI_HTTP = 10
DELAI_SSH = 60
LIMITE_LIGNES = 1000


class ErreurClient(RuntimeError):
    """Echec d'un service exterieur. Le message ne contient jamais de jeton ni d'URL."""


def _json(service, url, corps=None, entetes=None):
    donnees = None if corps is None else json.dumps(corps).encode()
    requete = urllib.request.Request(url, donnees, {"Content-Type": "application/json", **(entetes or {})})
    try:
        with urllib.request.urlopen(requete, timeout=DELAI_HTTP) as reponse:
            return json.load(reponse)
    except urllib.error.HTTPError as erreur:
        raise ErreurClient(f"{service} : code HTTP {erreur.code}") from None
    except (OSError, ValueError) as erreur:
        raise ErreurClient(f"{service} : {type(erreur).__name__}") from None


class Clients:
    def __init__(self, config):
        self._c = config

    def lignes_loki(self, requete, debut, fin):
        """Lignes de journal entre deux instants (secondes Unix)."""
        parametres = {"query": requete, "start": int(debut * 1e9), "end": int(fin * 1e9), "limit": LIMITE_LIGNES}
        url = f"{self._c.loki_url}/loki/api/v1/query_range?{urllib.parse.urlencode(parametres)}"
        flux = _json("Loki", url)["data"]["result"]
        return [ligne for f in flux for _, ligne in f["values"]]

    def cible(self, *arguments):
        """Lance une action de pfa-confinement sur la VM cible et renvoie son resultat."""
        commande = ["ssh", "-T", "-i", str(self._c.cle_ssh), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                    "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={self._c.hotes_connus}",
                    "-o", "ConnectTimeout=10", self._c.cible_ssh, *[str(a) for a in arguments]]
        try:
            fini = subprocess.run(commande, capture_output=True, text=True, timeout=DELAI_SSH, check=False)
        except subprocess.TimeoutExpired:
            raise ErreurClient("cible : delai depasse") from None
        if fini.returncode != 0:
            raise ErreurClient(f"cible : {fini.stderr.strip()[-300:] or 'echec sans message'}")
        try:
            return json.loads(fini.stdout)
        except ValueError:
            raise ErreurClient("cible : reponse illisible") from None

    def ticket(self, titre, corps):
        """Ouvre un ticket GitHub et renvoie son adresse, ou None si GitHub n'est pas configure."""
        if not self._c.github_jeton:
            return None
        url = f"https://api.github.com/repos/{self._c.github_depot}/issues"
        entetes = {"Authorization": f"Bearer {self._c.github_jeton}", "Accept": "application/vnd.github+json",
                   "User-Agent": "pfa-responder"}
        return _json("GitHub", url, {"title": titre, "body": corps}, entetes)["html_url"]

    def telegram(self, texte):
        if not (self._c.telegram_jeton and self._c.telegram_chat):
            return False
        url = f"https://api.telegram.org/bot{self._c.telegram_jeton}/sendMessage"
        _json("Telegram", url, {"chat_id": self._c.telegram_chat, "text": texte})
        return True

    @staticmethod
    def maintenant():
        return time.time()
