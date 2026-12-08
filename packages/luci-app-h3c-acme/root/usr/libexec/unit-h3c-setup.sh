#!/bin/sh
set -eu
umask 077
mkdir -p /etc/h3c-acme/state
chmod 700 /etc/h3c-acme /etc/h3c-acme/state
if [ ! -f /etc/h3c-acme/routers.json ]; then
 cp /etc/h3c-acme/routers.example.json /etc/h3c-acme/routers.json
fi
chmod 600 /etc/h3c-acme/routers.json
python3 - <<'PY'
import json,pathlib,os
for router in ('r1','r2'):
 p=pathlib.Path('/etc/h3c-acme/state')/router
 try:s=json.loads((p/'status.json').read_text())
 except (OSError,ValueError):continue
 if s.get('state') in ('deployed-and-saved','unchanged') and not s.get('requires_review') and not (p/'last-deployed.json').exists():
  (p/'last-deployed.json').write_text(json.dumps(s));(p/'last-deployed.json').chmod(0o600)
PY
touch /etc/crontabs/root
tmp="$(mktemp /tmp/h3c-cron.XXXXXX)"
trap 'rm -f "$tmp"' EXIT INT TERM
awk '!/\/usr\/libexec\/unit-h3c-manager.py/' /etc/crontabs/root > "$tmp"
printf '%s\n' '17 * * * * /usr/bin/python3 /usr/libexec/unit-h3c-manager.py pending >/dev/null 2>&1' '23 6 * * * /usr/bin/python3 /usr/libexec/unit-h3c-manager.py audit >/dev/null 2>&1' >> "$tmp"
if ! cmp -s "$tmp" /etc/crontabs/root; then
 cat "$tmp" > /etc/crontabs/root
 /etc/init.d/cron reload
fi
python3 /usr/libexec/unit-h3c-patch-acme-ui.py || logger -t h3c-acme 'ACME view version unsupported: DDNS candidate filtering was not applied'
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.json
/etc/init.d/rpcd reload
printf '%s\n' 'Installed. Sign in to LuCI again to load the new ACL. Fresh installations remain disabled until private configuration and router acceptance are complete.'
