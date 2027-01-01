#!/bin/bash
# A lancer sur target : sudo ./installer.sh responder_ed25519.pub
# Cree le compte "responder", limite a pfa-confinement par la cle SSH et par sudo.
set -euo pipefail
cle=$(cat "${1:?usage : sudo ./installer.sh cle_publique.pub}")
motif='^ssh-ed25519 [A-Za-z0-9+/=]+( [A-Za-z0-9@._-]+)?$'
[[ $cle =~ $motif ]] || { echo "cle publique invalide" >&2; exit 1; }
cd "$(dirname "$0")"
command -v nft >/dev/null || apt-get install -y nftables
id responder &>/dev/null || useradd --system --create-home --shell /bin/sh responder
install -o root -g root -m 755 pfa-confinement /usr/local/sbin/pfa-confinement
visudo -cf sudoers
install -o root -g root -m 440 sudoers /etc/sudoers.d/pfa-responder
# Le dossier .ssh appartient a root : le compte ne peut pas changer sa propre cle
install -d -o root -g responder -m 750 /home/responder/.ssh
printf 'restrict,from="192.168.50.10",command="sudo /usr/local/sbin/pfa-confinement $SSH_ORIGINAL_COMMAND" %s\n' "$cle" > /home/responder/.ssh/authorized_keys
chown root:responder /home/responder/.ssh/authorized_keys
chmod 640 /home/responder/.ssh/authorized_keys
/usr/local/sbin/pfa-confinement etat
echo "Installation terminee"
