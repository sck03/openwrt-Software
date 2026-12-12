import importlib.util,unittest,json,copy
from pathlib import Path
spec=importlib.util.spec_from_file_location('ddns_ipv6',Path(__file__).resolve().parents[1]/'packages/luci-app-h3c-acme/root/usr/libexec/unit-ddns-ipv6-fix.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class DynuIPv6Regression(unittest.TestCase):
 def test_preserves_urls_ipv4_and_credentials_and_is_idempotent(self):
  p={'name':'dynu.com','ipv4':{'url':'https://api.dynu.com/nic/update?myip=[IP]&myipv6=no','answer':'ipv4'},'ipv6':{'url':'https://api.dynu.com/nic/update?myip=no&myipv6=[IP]','answer':'ipv4-only'},'custom':'preserved'};before=copy.deepcopy(p);fixed=m.transform(p)
  self.assertEqual(p,before);self.assertEqual(fixed['ipv4'],p['ipv4']);self.assertEqual(fixed['ipv6']['url'],p['ipv6']['url']);self.assertEqual(fixed['ipv6']['answer'],m.ANSWER);self.assertEqual(m.transform(fixed),fixed)
 def test_unknown_layout_is_rejected(self):
  with self.assertRaises(ValueError):m.transform({'name':'another-provider'})

import importlib.machinery
loader=importlib.machinery.SourceFileLoader('wan_ipv6',str(Path(__file__).resolve().parents[1]/'packages/luci-app-h3c-acme/root/usr/libexec/unit-wan-ipv6-address'));spec=importlib.util.spec_from_loader(loader.name,loader);wan=importlib.util.module_from_spec(spec);loader.exec_module(wan)
class WanIPv6AddressTests(unittest.TestCase):
 def test_renumbering_ignores_deprecated_old_prefix(self):
  status={'up':True,'ipv6-address':[{'address':'2001:db8:1::254','preferred':0,'valid':600},{'address':'2400:cb00:2::254','preferred':600,'valid':1200}]}
  self.assertEqual(wan.select_address(status),'2400:cb00:2::254')
 def test_rejects_down_link_local_ula_and_expired_addresses(self):
  for status in [{'up':False,'ipv6-address':[{'address':'2400:cb00::254','preferred':600,'valid':1200}]},{'up':True,'ipv6-address':[{'address':a,'preferred':600,'valid':1200} for a in ['fe80::254','fd00::254']]},{'up':True,'ipv6-address':[{'address':'2400:cb00::254','preferred':600,'valid':0}]}]:
   with self.assertRaises(ValueError):wan.select_address(status)
