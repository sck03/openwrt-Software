#!/bin/sh
set -eu
REPO="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$REPO/dist"
sha256sum -c SHA256SUMS
# Compare the public key fingerprint with the repository's documented value.
mkdir -p /etc/apk/keys
cp "$REPO/keys/unit-socat-local.pem" /etc/apk/keys/unit-socat-local.pem
apk verify ./*.apk
apk add --simulate ./*.apk
apk add ./*.apk
printf '%s\n' 'Fresh H3C configuration is disabled. Restore the private backup, verify host pins, then run a read-only audit before enabling deployment.'
