"""Cleanup changes real ownership/reference graphs; no router connections."""
import copy,re,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from test_deployment import m,make_fixture,FakeCLI

class CleanupCLI(FakeCLI):
 def __init__(self,entry,bundle,old_ca=None,foreign_ca=False,fail_delete=False):
  super().__init__(entry);self.active_names=m.names_for('r2',bundle['sha256']);self.old=m.names_for('r2','0123456789abcdef')
  self.import_certificate(bundle,self.active_names,set());self.create_policies(self.active_names);self.bind(self.active_names)
  for n in (self.old,):
   self.config=self.config.replace('return\n',f"pki domain {n['domain']}\n public-key rsa general name {n['key']} length 3072\n usage ssl-server\n#\nreturn\n")
   self.create_policies(n)
  self.ca={self.active_names['domain']:[bundle['root']],self.old['domain']:[old_ca or bundle['root']],'unit-r2-vpn':[]}
  if foreign_ca:
   self.config=self.config.replace('return\n','pki domain foreign-ca\n revocation-check method crl none\n#\nreturn\n');self.ca['foreign-ca']=[old_ca]
  self.local={self.old['domain']:[bundle['leaf']]};self.keys={self.old['key']};self.saved=self.config;self.mutations=[];self.context=None;self.fail_delete=fail_delete
 def export_certificates(self,d,kind):return self.ca.get(d,[]) if kind=='ca' else self.local.get(d,[])
 def remove_domain(self,d):
  if self.fail_delete:raise m.GuardError('Injected cleanup failure')
  self.config=self.config.replace(m.named_block(self.config,'pki domain',d),'');self.ca.pop(d,None);self.local.pop(d,None);self.mutations.append('delete-domain')
 def remove_key(self,k):self.keys.remove(k);self.mutations.append('delete-key')
 def run(self,cmd,allow_error=False):
  if cmd in ('system-view','return','quit'):return '<UNIT-R2>'
  if cmd.startswith('undo ssl server-policy '):
   self.config=self.config.replace(m.named_block(self.config,'ssl server-policy',cmd.split()[-1]),'');self.mutations.append('delete-policy');return '<UNIT-R2>'
  if cmd.startswith('pki delete-certificate domain '):self.local[cmd.split()[-2]]=[];return '<UNIT-R2>'
  if cmd.startswith('pki domain '):self.context=cmd.split()[-1];return '<UNIT-R2>'
  if cmd=='undo public-key':
   b=m.named_block(self.config,'pki domain',self.context);self.config=self.config.replace(b,re.sub(r'(?m)^ public-key .+\n','',b));return '<UNIT-R2>'
  return super().run(cmd,allow_error)

class CleanupTests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.p=Path(self.t.name)
  self.entry,self.bundle,self.ca=make_fixture(self.p)
  self.settings={'state_dir':str(self.p/'state'),'ca_bundle':str(self.ca)}
 def clean(self,fake):
  status={'state':'deployed-and-saved','sha256':self.bundle['sha256'],'requires_review':False}
  with patch.object(m,'verify_live'):
   result=m.cleanup_committed('r2',self.entry,self.bundle,self.settings,fake,status)
  return result,status
 def test_success_removes_old_leaf_key_policies_and_saves_once(self):
  f=CleanupCLI(self.entry,self.bundle);r,s=self.clean(f)
  self.assertEqual(r['state'],'clean');self.assertNotIn(f.old['domain'],f.config);self.assertFalse(f.keys);self.assertEqual(f.mutations.count('save'),1);self.assertEqual(f.config,f.saved)
  self.assertEqual(m.bindings(f.config)['vpn'],f.active_names['vpn'])
 def test_cleanup_failure_never_rolls_back_new_certificate(self):
  f=CleanupCLI(self.entry,self.bundle,fail_delete=True);r,s=self.clean(f)
  self.assertTrue(s['requires_review']);self.assertTrue(s['cleanup_pending']);self.assertNotIn('save',f.mutations);self.assertEqual(m.bindings(f.config)['vpn'],f.active_names['vpn'])
 def test_foreign_reference_prevents_deletion_case_insensitive(self):
  f=CleanupCLI(self.entry,self.bundle);f.config=f.config.replace('return\n','other-service\n ssl server-policy '+f.old['vpn'].upper()+'\n#\nreturn\n');f.saved=f.config
  r,s=self.clean(f);self.assertEqual(r['retained'][0]['reason'],'still-referenced');self.assertFalse(f.mutations)
 def test_no_six_generation_limit(self):
  f=CleanupCLI(self.entry,self.bundle)
  for i in range(7):
   n=m.names_for('r2',format(i+20,'016x'));f.config=f.config.replace('return\n','pki domain '+n['domain']+'\n usage ssl-server\n#\nreturn\n')
  plans,_=m.cleanup_candidates(f.config,'r2',f.active_names);self.assertEqual(len(plans),8)
 def test_shared_ca_only_is_kept_but_old_leaf_and_key_are_deleted(self):
  extra=self.p/'extra';extra.mkdir();_,other,_=make_fixture(extra)
  f=CleanupCLI(self.entry,self.bundle,old_ca=other['root'],foreign_ca=True);r,s=self.clean(f)
  self.assertEqual(r['state'],'clean');self.assertIn('pki domain '+f.old['domain'],f.config);self.assertFalse(f.local[f.old['domain']]);self.assertFalse(f.keys);self.assertNotIn('ssl server-policy '+f.old['vpn'],f.config)
 def test_unsaved_config_performs_zero_cleanup_mutations(self):
  f=CleanupCLI(self.entry,self.bundle);f.saved=f.saved.replace(' dialer-group 3',' dialer-group 2');r,s=self.clean(f)
  self.assertEqual(r['state'],'deferred');self.assertFalse(f.mutations);self.assertFalse(s['requires_review'])

if __name__=='__main__':unittest.main(verbosity=2)
