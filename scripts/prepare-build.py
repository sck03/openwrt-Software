#!/usr/bin/env python3
"""Assemble noarch package roots using only versioned source files."""
import hashlib,shutil,subprocess,sys
from pathlib import Path
repo=Path(__file__).resolve().parents[1];out=Path(sys.argv[1]).resolve()
out.mkdir(parents=True,exist_ok=True)
for name in ('luci-app-socat','luci-app-h3c-acme','luci-app-haproxy-manager'):
 source=repo/'packages'/name;root=out/name
 if root.exists():raise SystemExit('Use a fresh build directory: '+str(root))
 shutil.copytree(source/'root',root,ignore=shutil.ignore_patterns('__pycache__','*.pyc'));shutil.copytree(source/'htdocs',root/'www')
i18n=out/'luci-i18n-socat-zh-cn';i18n.mkdir()
subprocess.run([sys.executable,str(repo/'scripts/po-to-lmo.py'),str(repo/'packages/luci-app-socat/po/zh_Hans/socat.po'),str(i18n/'usr/lib/lua/luci/i18n/socat.zh-cn.lmo')],check=True)
defaults=i18n/'etc/uci-defaults/luci-i18n-socat-zh-cn';defaults.parent.mkdir(parents=True,exist_ok=True)
defaults.write_text("#!/bin/sh\nuci -q set luci.languages.zh_cn='简体中文 (Chinese Simplified)'\nuci -q commit luci\nexit 0\n",encoding='utf8')
for root in (out/'luci-app-socat',out/'luci-app-h3c-acme',out/'luci-app-haproxy-manager',i18n):
 name=root.name;meta=root/'lib/apk/packages';meta.mkdir(parents=True)
 files=[p for p in root.rglob('*') if p.is_file()]
 for p in files:
  rel=p.relative_to(root).as_posix()
  executable=rel.startswith(('etc/init.d/','etc/uci-defaults/','usr/libexec/','etc/hotplug.d/'))
  p.chmod(0o755 if executable else 0o644)
 if name=='luci-app-socat':
  config=root/'etc/config/luci_socat'
  (meta/(name+'.conffiles')).write_text('/etc/config/luci_socat\n')
  (meta/(name+'.conffiles_static')).write_text('/etc/config/luci_socat '+hashlib.sha256(config.read_bytes()).hexdigest()+'\n')
 if name=='luci-app-h3c-acme':(meta/(name+'.conffiles')).write_text('/etc/h3c-acme/routers.json\n')
 if name=='luci-app-haproxy-manager':(meta/(name+'.conffiles')).write_text('/etc/haproxy-manager/settings.json\n')
 listing=meta/(name+'.list');listing.touch()
 listing.write_text('\n'.join(sorted('/'+p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()))+'\n')
print('Prepared package roots in '+str(out))
