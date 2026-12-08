#!/bin/sh
# This output contains secrets. Store it privately outside this repository.
set -eu
umask 077
dest="${1:-/root/h3c-acme-private-$(date +%Y%m%d-%H%M%S).tar.gz}"
[ ! -e "$dest" ] || { echo 'Destination already exists; refusing overwrite' >&2; exit 1; }
set -- etc/config/acme etc/acme etc/ssl/acme etc/h3c-acme
for optional in etc/config/luci_socat etc/config/socat etc/config/ddns etc/unit-ddns usr/libexec/unit-wan-public-ip; do
 [ ! -e "/$optional" ] || set -- "$@" "$optional"
done
tar -C / -czf "$dest" "$@"
chmod 600 "$dest"
sha256sum "$dest"
printf '%s\n' 'PRIVATE: contains router credentials, API tokens, account keys and certificate private keys. Copy to your own encrypted backup storage; never publish.'
