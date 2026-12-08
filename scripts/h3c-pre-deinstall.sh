#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
tmp="$(mktemp /tmp/h3c-cron.XXXXXX)" || exit 1
awk '!/\/usr\/libexec\/unit-h3c-manager.py/' /etc/crontabs/root > "$tmp"
cat "$tmp" > /etc/crontabs/root
rm -f "$tmp" /tmp/luci-indexcache /tmp/luci-indexcache.json
/etc/init.d/cron reload
# Credentials, state and backup materials are deliberately kept for recovery.
