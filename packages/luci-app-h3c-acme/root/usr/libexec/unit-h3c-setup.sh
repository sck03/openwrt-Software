#!/bin/sh
set -eu
umask 077
mkdir -p /etc/h3c-acme/state
chmod 700 /etc/h3c-acme /etc/h3c-acme/state
mkdir -p /etc/acme/curl
if [ ! -f /etc/acme/curl/.curlrc ]; then
 printf 'connect-timeout = 10\nmax-time = 45\nipv4\n' > /etc/acme/curl/.curlrc
fi
if [ ! -f /etc/h3c-acme/routers.json ]; then
 cp /etc/h3c-acme/routers.example.json /etc/h3c-acme/routers.json
fi
chmod 600 /etc/h3c-acme/routers.json
python3 - <<'PY'
import json,pathlib,re
config=json.loads(pathlib.Path('/etc/h3c-acme/routers.json').read_text())
routers=config.get('routers')
if not isinstance(routers,dict) or len(routers)>32:raise SystemExit('Invalid H3C target list')
for router in routers:
 if not isinstance(router,str) or router=='all' or not re.fullmatch(r'[a-z][a-z0-9_-]{0,7}',router):raise SystemExit('Invalid H3C target id')
 account=pathlib.Path('/etc/acme/accounts')/router
 account.mkdir(mode=0o700,parents=True,exist_ok=True);account.chmod(0o700)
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
python3 /usr/libexec/unit-h3c-patch-acme-runtime.py || logger -t h3c-acme 'ACME hook version unsupported: isolated job lock support was not applied'
python3 /usr/libexec/unit-ddns-ipv6-fix.py || logger -t h3c-acme 'Custom Dynu provider layout unsupported: IPv6 success matching unchanged'
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.json
/etc/init.d/rpcd reload
printf '%s\n' 'Installed. Sign in to LuCI again to load the new ACL. Fresh installations remain disabled until private configuration and router acceptance are complete.'
