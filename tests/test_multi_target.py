"""Verify gateway isolation, ownership, and strict target validation."""
import copy
import unittest
from test_deployment import m, BASE

BACKUP = {'host':'192.168.18.2','domains':['oa3.opik.net'],'gateway':'UNIT_DYNU','vpn_port':12443,'manage_https':False}
CONFIG = BASE.replace('return\n','sslvpn gateway UNIT_DYNU\n ip address 0.0.0.0 port 12443\n ssl server-policy OLD_BACKUP\n service enable\n#\nreturn\n')

class MultiTargetTests(unittest.TestCase):
 def test_four_targets_are_strictly_pinned(self):
  for target,(router,gateway,port,web,domains) in m.TARGETS.items():
   entry={'host':m.ALLOWED[router][0],'domains':domains,'gateway':gateway,'vpn_port':port,'manage_https':web}
   m.validate_target(target,entry)
   for field,value in [('gateway','UNIT_GW;bad'),('vpn_port',443),('manage_https',not web),('domains',domains+['foreign.example'])]:
    invalid=dict(entry);invalid[field]=value
    with self.subTest(target=target,field=field),self.assertRaises(m.GuardError):m.validate_target(target,invalid)
 def test_backup_bind_never_changes_primary_or_management(self):
  cli=object.__new__(m.RouterCLI);cli.entry=BACKUP;commands=[]
  def record(cmd,allow_error=False):commands.append(cmd);return '<UNIT-R2>'
  cli.run=record
  cli.bind({'vpn':'ut-r2d-0123456789abcdef','web':'uw-r2d-0123456789abcdef','http':True})
  self.assertIn('sslvpn gateway UNIT_DYNU',commands)
  self.assertNotIn('sslvpn gateway UNIT_GW',commands)
  self.assertFalse(any('https' in cmd or 'http ' in cmd for cmd in commands))
  commands.clear();cli.create_policies(m.names_for('r2d','0'*64))
  self.assertEqual(len([cmd for cmd in commands if cmd.startswith('ssl server-policy ')]),1)
 def test_protected_config_detects_other_gateway_and_https_mutation(self):
  names=m.names_for('r2d','0'*64)
  before=m.protected_config(CONFIG,names,BACKUP)
  expected=CONFIG.replace(' ssl server-policy OLD_BACKUP',' ssl server-policy '+names['vpn'])
  self.assertEqual(before,m.protected_config(expected,names,BACKUP))
  for changed in [expected.replace('UNIT-R2-TLS','CHANGED'),expected.replace('UNIT-R2-WEB','CHANGED')]:
   self.assertNotEqual(before,m.protected_config(changed,names,BACKUP))
 def test_binding_selects_target_gateway_and_checks_port(self):
  self.assertEqual(m.bindings(CONFIG,BACKUP)['vpn'],'OLD_BACKUP')
  with self.assertRaises(m.GuardError):m.bindings(CONFIG,{**BACKUP,'vpn_port':11445})
  self.assertEqual(m.tls_ports(BACKUP),[12443])
 def test_cleanup_never_claims_sibling_namespace(self):
  active=m.names_for('r2','1'*64);old=m.names_for('r2','2'*64);backup=m.names_for('r2d','3'*64)
  config=CONFIG
  for names in (active,old,backup):
   config=config.replace('return\n','pki domain '+names['domain']+'\n usage ssl-server\n#\nreturn\n')
  plans,_=m.cleanup_candidates(config,'r2',active)
  self.assertEqual([p['names']['domain'] for p in plans],[old['domain']])
 def test_target_signature_changes_when_endpoint_changes(self):
  changed=copy.deepcopy(BACKUP);changed['vpn_port']=11445
  self.assertNotEqual(m.target_signature(BACKUP),m.target_signature(changed))

if __name__=='__main__':unittest.main(verbosity=2)
