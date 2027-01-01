"""Les scenarios de la campagne. Ils visent uniquement la VM target du laboratoire."""
from dataclasses import dataclass, field

CIBLE = "192.168.50.20"
KUBECTL = "sudo k3s kubectl"
AUDITEUR = "--as=system:serviceaccount:identities:auditor"


@dataclass(frozen=True)
class Scenario:
    numero: int
    nom: str
    technique: str
    # Chaque alerte attendue : (titre, labels exiges)
    attendues: tuple
    # Chaque etape : (compte, commande, options ssh)
    attaque: tuple
    nettoyage: tuple = ()
    attente_max: int = 300
    nettoyer_apres_alerte: bool = False
    options: dict = field(default_factory=dict)


def lab(commande, *options):
    return ("lab", commande, options)


SCENARIOS = {s.numero: s for s in (
    Scenario(1, "Force brute SSH", "T1110", (("Force brute SSH", {}),),
             tuple((f"attacker{i}", "true", ()) for i in range(1, 7)), options={"echec_attendu": "Permission denied"}),
    Scenario(2, "Creation d'un compte de porte derobee", "T1136.001", (("Creation d'un compte local", {}),),
             (lab("sudo useradd -M -s /usr/sbin/nologin pfa-intrus"),), (lab("sudo userdel pfa-intrus"),)),
    # sudo -n n'est pas journalise : il faut de vrais mots de passe errones
    Scenario(3, "Usage refuse de sudo", "T1548.003", (("Usage refuse de sudo", {}),),
             (("dev", r"printf 'faux1\nfaux2\nfaux3\n' | sudo -S -k id", ()),), options={"echec_attendu": "incorrect password"}),
    Scenario(4, "Shell interactif dans un conteneur", "T1609",
             (("Shell interactif dans un conteneur", {}), ("Commande executee dans un pod", {})),
             (lab(f"{KUBECTL} exec -it -n app postgres-0 -- sh -c 'id; sleep 2'", "-tt"),),
             # Le playbook isole le pod apres l'alerte : le liberer une fois son action finie
             (lab("test ! -x /usr/local/sbin/pfa-confinement || "
                  "{ sleep 10; sudo /usr/local/sbin/pfa-confinement liberer app postgres-0; }"),),
             nettoyer_apres_alerte=True),
    Scenario(5, "Lecture de /etc/shadow", "T1003.008",
             (("Lecture d'un fichier sensible", {"output_fields_proc_name": "cat"}),),
             (lab("sudo cat /etc/shadow > /dev/null"),)),
    Scenario(6, "Enumeration de l'API, puis lecture de secrets", "T1613, T1552.007",
             (("Refus d'acces Kubernetes repetes", {}), ("Lecture de secrets Kubernetes", {})),
             (lab(f"for i in 1 2 3 4 5; do {KUBECTL} get secrets -n app {AUDITEUR} > /dev/null 2>&1; done; "
                  f"{KUBECTL} get secrets -n app > /dev/null"),)),
    Scenario(7, "Attribution de droits d'administration", "T1098.006",
             (("Attribution de droits sur le cluster", {"objectRef_name": "pfa-intrus"}),),
             (lab(f"{KUBECTL} create clusterrolebinding pfa-intrus --clusterrole=cluster-admin "
                  "--serviceaccount=identities:dev"),),
             (lab(f"{KUBECTL} delete clusterrolebinding pfa-intrus"),)),
    Scenario(8, "Arret d'un outil de surveillance", "T1685", (("Arret d'un outil de surveillance", {}),),
             (lab("sudo systemctl stop falco-modern-bpf"),), (lab("sudo systemctl start falco-modern-bpf"),)),
    # Hors campagne : valide l'alerte de collecte (8 a 10 minutes)
    Scenario(9, "Arret de l'agent de collecte", "T1685", (("Plus aucun journal recu", {}),),
             (lab("sudo systemctl stop alloy"),), (lab("sudo systemctl start alloy"),),
             attente_max=900, nettoyer_apres_alerte=True),
)}
CAMPAGNE = tuple(range(1, 9))
