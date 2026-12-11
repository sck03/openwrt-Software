import base64,datetime as dt,importlib.util,json,struct,sys,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
try:
 import fcntl
except ImportError:
 sys.modules['fcntl']=types.SimpleNamespace(LOCK_EX=2,LOCK_NB=4,flock=lambda *_:None)
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('h3c_manager',ROOT/'packages/luci-app-h3c-acme/root/usr/libexec/unit-h3c-manager.py')
manager=importlib.util.module_from_spec(spec);spec.loader.exec_module(manager)
from test_deployment import m as worker

def ssh_pin():
 key=b'k'*32
 alg=b'ssh-ed25519'
 return base64.b64encode(struct.pack('>I',len(alg))+alg+struct.pack('>I',len(key))+key).decode()

def target(**kw):
 value={'adapter':'comware-sslvpn-v1','adapter_reviewed':True,'enabled':True,'label':'Branch router','host':'192.0.2.31','username':'operator','password':'long-test-password','host_key':{'type':'ssh-ed25519','base64':ssh_pin()},'domains':['vpn.branch.example'],'certificate':'/etc/ssl/acme/vpn.branch.example.crt','fullchain':'/etc/ssl/acme/vpn.branch.example.fullchain.crt','private_key':'/etc/ssl/acme/vpn.branch.example.key','acme_config':'/etc/acme/vpn.branch.example/vpn.branch.example.conf','gateway':'BRANCH_VPN','vpn_port':11443,'manage_https':False,'dns_provider':'dns_cf'}
 value.update(kw);return value

class GenericTargetTests(unittest.TestCase):
 def test_custom_comware_target_validates_but_does_not_expand_cli_surface(self):
  entry=target()
  worker.validate_target('branch1',entry)
  names=worker.names_for('branch1','a'*64)
  self.assertEqual(names['domain'],'ua-branch1-'+'a'*16)
  self.assertLessEqual(len(names['key']),31)
  with self.assertRaises(worker.GuardError):worker.validate_target('all',entry)
  for change in ({'gateway':'BRANCH;save safely force'},{'adapter_reviewed':False},{'host_key':{'type':'ssh-ed25519','base64':'REPLACE_WITH_VERIFIED_PIN'}}):
   bad=target(**change)
   with self.subTest(change=change),self.assertRaises(worker.GuardError):worker.validate_target('branch1',bad)

 def test_ssl_vpn_only_target_does_not_require_or_rebind_device_https(self):
  config='''sslvpn gateway BRANCH_VPN\n ip address 0.0.0.0 port 11443\n ssl server-policy OLD_VPN\n service enable\n#\nreturn\n'''
  self.assertEqual(worker.bindings(config,target(manage_https=False)),{'vpn':'OLD_VPN','web':None,'http':False})

 def test_new_target_is_saved_paused_and_requires_fresh_read_only_audit_to_enable(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td);config=root/'routers.json'
   config.write_text(json.dumps({'deployment_enabled':False,'state_dir':str(root/'state'),'routers':{}}))
   with patch.object(manager,'CONFIG',config),patch.object(manager,'LOCK',root/'lock'),patch.object(manager,'ACME_ACCOUNTS',root/'accounts'),patch.object(manager,'RUNTIME',root/'runtime'):
    candidate=target();candidate.pop('enabled')
    result=manager.save_target('branch1',candidate)
    self.assertTrue(result['saved']);self.assertFalse(result['enabled'])
    saved=json.loads(config.read_text())['routers']['branch1']
    self.assertFalse(saved['enabled'])
    if sys.platform!='win32':self.assertEqual((root/'accounts/branch1').stat().st_mode & 0o777,0o700)
    self.assertTrue(manager.set_target_enabled('branch1',True)['error'])
    audit={'state':'audit-ok','target_signature':manager.target_signature(saved),'checked_at':dt.datetime.now(dt.timezone.utc).isoformat()}
    manager.write(root/'runtime/branch1-audit.json',audit)
    self.assertTrue(manager.set_target_enabled('branch1',True)['enabled'])
    self.assertTrue(json.loads(config.read_text())['routers']['branch1']['enabled'])

 def test_sensitive_update_pauses_and_invalidates_prior_audit_without_echoing_secrets(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td);entry=target();config=root/'routers.json'
   config.write_text(json.dumps({'deployment_enabled':True,'state_dir':str(root/'state'),'routers':{'branch1':entry}}))
   changed=target(host='192.0.2.32',host_key={'type':'ssh-ed25519','base64':ssh_pin()},password='');changed.pop('enabled')
   with patch.object(manager,'CONFIG',config),patch.object(manager,'LOCK',root/'lock'),patch.object(manager,'ACME_ACCOUNTS',root/'accounts'),patch.object(manager,'RUNTIME',root/'runtime'):
    old_audit={'state':'audit-ok','target_signature':manager.target_signature(entry),'checked_at':dt.datetime.now(dt.timezone.utc).isoformat()}
    manager.write(root/'runtime/branch1-audit.json',old_audit)
    self.assertTrue(manager.save_target('branch1',changed)['saved'])
    saved=json.loads(config.read_text())['routers']['branch1']
    self.assertFalse(saved['enabled']);self.assertEqual(saved['password'],entry['password'])
    self.assertEqual(saved['host_key'],entry['host_key'])
    self.assertTrue(manager.set_target_enabled('branch1',True)['error'])
    with patch.object(manager.subprocess,'run'):
     row=manager.status()['routers'][0]
    self.assertNotIn('password',row);self.assertNotIn('host_key',row)
    self.assertNotIn(entry['password'],json.dumps(row))

 def test_untrusted_fields_and_password_shortcuts_are_rejected(self):
  with self.assertRaisesRegex(ValueError,'密码'):
   manager.validate_target_edit('branch1',target(password='REPLACE_PRIVATELY'))
  with self.assertRaisesRegex(ValueError,'all'):
   manager.validate_target_edit('all',target())
  self.assertIn('error',manager.save_target('branch1',{**target(),'cli':'display current-configuration'}))
  self.assertIn('error',manager.save_target('branch1',{**target(),'enabled':True}))

if __name__=='__main__':unittest.main(verbosity=2)
