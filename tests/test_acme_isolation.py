"""Native hook compatibility, independent failure reporting and secret exclusion."""
import importlib.util,json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from test_manager import m
spec=importlib.util.spec_from_file_location('runtime_patch',Path(__file__).parent.parent/'packages/luci-app-h3c-acme/root/usr/libexec/unit-h3c-patch-acme-runtime.py')
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)

class IsolationTests(unittest.TestCase):
 def test_patch_is_atomic_in_memory_and_idempotent(self):
  source='#!/bin/sh\n'+p.CLIENT+'\n'+p.ORIGINAL+'\nflock "$lock_file" "$ACME" "$@"\n'
  result=p.transform(source)
  self.assertIn(p.REPLACEMENT,result);self.assertIn(p.WRAPPER,result)
  self.assertEqual(p.transform(result),result)
  self.assertIn('flock "$lock_file" "$ACME"',result)
 def test_unknown_upstream_layout_refused(self):
  for source in (p.CLIENT,p.ORIGINAL,p.CLIENT+'\n'+p.ORIGINAL+'\n'+p.ORIGINAL):
   with self.subTest(source=source),self.assertRaises(ValueError):p.transform(source)
 def test_partial_previous_patch_can_be_completed(self):
  self.assertIn(p.WRAPPER,p.transform(p.CLIENT+'\n'+p.REPLACEMENT))
 def test_failure_event_only_changes_matching_target_and_never_exposes_log(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td);config=root/'routers.json';state=root/'state';runtime=root/'runtime'
   entries={'r1':{'domains':['vpn1.example']},'r1d':{'domains':['oa1.example']}}
   config.write_text(json.dumps({'routers':entries,'state_dir':str(state)}))
   log=runtime/'acme/r1/last.log';log.parent.mkdir(parents=True);log.write_text('Authorization: SECRET-VALUE\nInvalid client credentials')
   with patch.object(m,'CONFIG',config),patch.object(m,'RUNTIME',runtime),patch.dict(os.environ,{'ACTION':'renew-failed','main_domain':'vpn1.example'}):
    self.assertEqual(m.acme_event()['recorded'],['r1'])
   result=json.loads((state/'r1/acme.json').read_text(encoding='utf-8'))
   self.assertFalse(result['success']);self.assertIn('授权失败',result['reason'])
   self.assertNotIn('SECRET',json.dumps(result));self.assertFalse((state/'r1d').exists())
 def test_success_and_unknown_events(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td);config=root/'routers.json';config.write_text(json.dumps({'routers':{'r2d':{'domains':['oa3.example']}},'state_dir':str(root/'state')}))
   with patch.object(m,'CONFIG',config),patch.dict(os.environ,{'ACTION':'renewed','main_domain':'oa3.example'}):
    self.assertEqual(m.acme_event()['recorded'],['r2d'])
   result=json.loads((root/'state/r2d/acme.json').read_text());self.assertTrue(result['success'])
   before=(root/'state/r2d/acme.json').read_bytes()
   with patch.object(m,'CONFIG',config),patch.dict(os.environ,{'ACTION':'prepare','main_domain':'oa3.example'}):
    self.assertFalse(m.acme_event()['recorded'])
   self.assertEqual(before,(root/'state/r2d/acme.json').read_bytes())

if __name__=='__main__':unittest.main(verbosity=2)
