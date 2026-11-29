#!/bin/sh
# Unlock and mount the encrypted /opt/research on a scan server after a reboot
# (protocol section 9: raw results encrypted at rest). The volume is a LUKS2 file
# container, /var/research.img, opened as /dev/mapper/research.
# Keys live only on the admin's machine, in ~/.ssh/research-luks/<host>.key (and a
# password-manager copy as base64); they are never stored on a server.
# Usage: scripts/research/ops/unlock-volume.sh scanner|scanner-nyc
# The key is piped over SSH into RAM (/dev/shm) and shredded after use; it never touches the server's disk.
h="${1:?usage: unlock.sh scanner|scanner-nyc}"
ssh "$h" 'set -e; if mountpoint -q /opt/research; then echo "already mounted"; exit 0; fi
  cat > /dev/shm/k; cryptsetup open --key-file /dev/shm/k /var/research.img research; shred -u /dev/shm/k
  mount /dev/mapper/research /opt/research; df -h /opt/research | tail -1' < "$HOME/.ssh/research-luks/$h.key"
