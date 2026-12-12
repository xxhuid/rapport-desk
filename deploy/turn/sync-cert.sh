#!/bin/sh
# Copies the TLS certificate coturn uses from where the entry proxy keeps
# it, and tells coturn to reload it when it changed (deploy/README.md
# section 13). Run daily from root's crontab:
#   17 4 * * * /opt/rapport/src/deploy/turn/sync-cert.sh <cert.pem> <key.pem>
set -eu
cert="$1"
key="$2"
dest=/srv/rapport-turn/certs
mkdir -p "$dest"
changed=0
for pair in "$cert:fullchain.pem" "$key:privkey.pem"; do
    src="${pair%%:*}"
    name="${pair##*:}"
    if ! cmp -s "$src" "$dest/$name"; then
        install -m 0400 -o 65534 -g 65534 "$src" "$dest/$name"
        changed=1
    fi
done
if [ "$changed" = 1 ] && docker ps -q -f name=^rapport-turn$ | grep -q .; then
    # coturn re-reads its certificates on SIGUSR2.
    docker kill -s USR2 rapport-turn >/dev/null
fi
