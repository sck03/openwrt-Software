import base64,hashlib,importlib.util,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('manager',Path(__file__).parent.parent/'packages/luci-app-h3c-acme/root/usr/libexec/unit-h3c-manager.py')
m=importlib.util.module_from_spec(spec)
# Linux-only lock module is replaced only for offline Windows tests.
import sys,types
if 'fcntl' not in sys.modules:
 try:import fcntl
 except ImportError:sys.modules['fcntl']=types.SimpleNamespace(flock=lambda *a:None,LOCK_EX=1,LOCK_NB=2)
spec.loader.exec_module(m)
class Tests(unittest.TestCase):
 def test_unchanged_fingerprint_does_not_spawn_worker_or_write_persistent_state(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td);certificate=root/'cert.pem';certificate.write_text('-----BEGIN CERTIFICATE-----\n'+base64.b64encode(b'offline-fixture').decode()+'\n-----END CERTIFICATE-----\n')
   cfg=root/'routers.json';state=root/'state/r1';state.mkdir(parents=True)
   stored={'state':'deployed-and-saved','sha256':m.leaf_sha(certificate),'requires_review':False,'cleanup_version':1}
   status=state/'status.json';status.write_text(json.dumps(stored));before=status.read_bytes();modified=status.stat().st_mtime_ns
   cfg.write_text(json.dumps({'deployment_enabled':True,'state_dir':str(root/'state'),'routers':{'r1':{'certificate':str(certificate),'password':'fixture','host_key':{'base64':'fixture'}}}}))
   real_open=open
   def local_open(path,*args,**kw):return real_open(root/'lock' if str(path).startswith('/var/lock') else path,*args,**kw)
   with patch.object(m,'CONFIG',cfg),patch.object(m,'RUNTIME',root/'runtime'),patch('builtins.open',side_effect=local_open),patch.object(m.subprocess,'run') as worker:
    self.assertEqual(m.run('pending'),0);worker.assert_not_called()
   self.assertEqual(status.read_bytes(),before);self.assertEqual(status.stat().st_mtime_ns,modified)
   runtime=json.loads((root/'runtime/r1.json').read_text());self.assertEqual(runtime['save_commands'],0);self.assertEqual(runtime['ssh_connections'],0)
if __name__=='__main__':unittest.main(verbosity=2)
