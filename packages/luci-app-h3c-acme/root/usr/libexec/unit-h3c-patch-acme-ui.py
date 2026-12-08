#!/usr/bin/python3
"""Keep DDNS discovery, showing only valid domains not already configured."""
import re,sys
from pathlib import Path
path=Path(sys.argv[1] if len(sys.argv)>1 else '/www/luci-static/resources/view/acme/acme.js')
text=path.read_text();marker='/* h3c-ddns-candidates-v1 */'
if marker in text:print('ACME DDNS candidate filter already installed');sys.exit(0)
backup=path.with_suffix('.js.before-h3c-ui')
# Recover the feature from the exact backup if the earlier removal was applied.
if '_import_ddns' not in text and backup.exists():text=backup.read_text()
if "L.resolveDefault(uci.load('ddns'))," not in text:raise SystemExit('Unsupported ACME UI layout; no file changed')
updated=text.replace("L.resolveDefault(uci.load('ddns')),","L.resolveDefault(uci.load('ddns')),L.resolveDefault(uci.load('acme')),")
needle="o.onclick=function(){_importDdns(ddnsDomains);};}"
if updated.count(needle)!=1:raise SystemExit('Unsupported DDNS control; no file changed')
updated=updated.replace(needle,needle+"else{o=s.option(form.DummyValue,'_ddns_no_candidates',_('Found DDNS domains'));o.default='没有待导入的域名（现有域名已配置或不是有效域名）';}")
start="function _collectDdnsDomains(){let ddnsDomains=[];"
replacement="function _collectDdnsDomains(){let ddnsDomains=[];let configured=new Set();for(let cert of uci.sections('acme','cert')){let names=Array.isArray(cert.domains)?cert.domains:String(cert.domains||'').split(/\\s+/);for(let n of names)configured.add(n.toLowerCase());}"
if updated.count(start)!=1:raise SystemExit('Unsupported DDNS collector; no file changed')
updated=updated.replace(start,replacement)
old="if(credentials.length>0){ddnsDomains.push({sectionId:ddnsService['.name'],domains:[ddnsService['domain'],ddnsService['domain']],dnsApi:dnsApi,credentials:credentials,});}"
new="let candidate=String(ddnsService.lookup_host||ddnsService.domain||'').trim().toLowerCase();if(credentials.length>0&&/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\\.)+[a-z]{2,}$/.test(candidate)&&!configured.has(candidate)){configured.add(candidate);ddnsDomains.push({sectionId:ddnsService['.name'],domains:[candidate],dnsApi:dnsApi,credentials:credentials,});}"
if updated.count(old)!=1:raise SystemExit('Unsupported DDNS candidate construction; no file changed')
updated=updated.replace(old,new).replace("o.placeholder='acme.sh default (60 days)'","o.placeholder='由已安装的 acme.sh 决定'")
if not backup.exists():backup.write_text(text)
path.write_text(marker+'\n'+updated)
print('DDNS discovery retained; invalid/already-configured candidates filtered; DDNS configuration unchanged')
