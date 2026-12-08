#!/bin/sh
set -eu
REPO="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$REPO/dist"
sha256sum -c SHA256SUMS
# Verify against the public key from the same source/release bundle first.
apk --keys-dir "$REPO/keys" verify ./*.apk
mkdir -p /etc/apk/keys
key_hash=$(sha256sum "$REPO/keys/unit-socat-local.pem" | cut -c1-16)
cp "$REPO/keys/unit-socat-local.pem" "/etc/apk/keys/openwrt-software-$key_hash.pem"
apk add --simulate ./*.apk
apk add ./*.apk
printf '%s\n' 'Fresh H3C configuration is disabled. Restore the private backup, verify host pins, then run a read-only audit before enabling deployment.'
