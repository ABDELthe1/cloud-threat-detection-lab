"""Configuration lue dans l'environnement. Le service refuse de demarrer si elle est incomplete."""
import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path

LONGUEUR_MIN_JETON = 32


@dataclass(frozen=True)
class Config:
    jeton_webhook: str
    loki_url: str
    cible_ssh: str
    cle_ssh: Path
    hotes_connus: Path
    dossier: Path
    adresses_protegees: tuple
    duree_blocage_min: int
    port: int
    github_depot: str = ""
    github_jeton: str = ""
    telegram_jeton: str = ""
    telegram_chat: str = ""


def charger(env=os.environ) -> Config:
    jeton = env.get("RESPONDER_TOKEN", "")
    if len(jeton) < LONGUEUR_MIN_JETON:
        raise ValueError(f"RESPONDER_TOKEN absent ou trop court ({LONGUEUR_MIN_JETON} caracteres minimum)")
    depot, github_jeton = env.get("GITHUB_REPO", ""), env.get("GITHUB_TOKEN", "")
    if github_jeton and not re.fullmatch(r"[\w.-]+/[\w.-]+", depot):
        raise ValueError("GITHUB_REPO doit avoir la forme proprietaire/depot")
    duree = int(env.get("BLOCK_MINUTES", "15"))
    if not 1 <= duree <= 1440:
        raise ValueError("BLOCK_MINUTES doit etre entre 1 et 1440")
    reseaux = env.get("PROTECTED_NETWORKS", "127.0.0.0/8,192.168.50.1,192.168.50.10,192.168.50.20")
    return Config(
        jeton_webhook=jeton,
        loki_url=env.get("LOKI_URL", "http://loki:3100").rstrip("/"),
        cible_ssh=env.get("TARGET_SSH", "responder@192.168.50.20"),
        cle_ssh=Path(env.get("SSH_KEY", "/secrets/responder_ed25519")),
        hotes_connus=Path(env.get("SSH_KNOWN_HOSTS", "/secrets/known_hosts")),
        dossier=Path(env.get("DATA_DIR", "/data")),
        adresses_protegees=tuple(ipaddress.ip_network(r.strip()) for r in reseaux.split(",") if r.strip()),
        duree_blocage_min=duree,
        port=int(env.get("PORT", "8080")),
        github_depot=depot,
        github_jeton=github_jeton,
        telegram_jeton=env.get("TELEGRAM_BOT_TOKEN", ""),
        telegram_chat=env.get("TELEGRAM_CHAT_ID", "").strip(),
    )
