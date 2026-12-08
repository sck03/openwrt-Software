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
 def archive_fixture(self,root):
  state=root/'state';state.mkdir();certificate='-----BEGIN CERTIFICATE-----\n'+base64.b64encode(b'current-certificate').decode()+'\n-----END CERTIFICATE-----\n'
  cert=root/'cert.pem';cert.write_text(certificate);sha=m.leaf_sha(cert)
  for digest in (sha,'a'*64,'b'*64):
   folder=state/'versions'/digest;folder.mkdir(parents=True)
   for name in m.ARCHIVE_FILES:(folder/name).write_text(certificate if name=='certificate.pem' else 'private fixture')
  stored={'state':'deployed-and-saved','sha256':sha,'cleanup':{'state':'clean'}}
  (state/'last-deployed.json').write_text(json.dumps({'sha256':sha}))
  return state,sha,stored
 def test_archive_keeps_only_current_success_without_ssh(self):
  with tempfile.TemporaryDirectory() as td:
   state,sha,stored=self.archive_fixture(Path(td))
   with patch.object(m.subprocess,'run') as worker:r=m.prune_archives(state,stored,sha);worker.assert_not_called()
   self.assertEqual(r['deleted'],2);self.assertEqual([p.name for p in (state/'versions').iterdir()],[sha])
   self.assertEqual(m.prune_archives(state,stored,sha)['deleted'],0)
 def test_incomplete_deployment_or_cleanup_keeps_all_archives(self):
  for flags in ({'requires_review':True},{'cleanup_pending':True},{'state':'rollback-requires-operator'},{'cleanup':{'state':'deferred'}}):
   with self.subTest(flags=flags),tempfile.TemporaryDirectory() as td:
    state,sha,stored=self.archive_fixture(Path(td));stored.update(flags)
    self.assertEqual(m.prune_archives(state,stored,sha)['state'],'deferred');self.assertEqual(len(list((state/'versions').iterdir())),3)
 def test_new_uncommitted_certificate_keeps_all_archives(self):
  with tempfile.TemporaryDirectory() as td:
   state,sha,stored=self.archive_fixture(Path(td))
   self.assertEqual(m.prune_archives(state,stored,'c'*64)['state'],'deferred');self.assertEqual(len(list((state/'versions').iterdir())),3)
 def test_missing_current_archive_keeps_old_archives(self):
  with tempfile.TemporaryDirectory() as td:
   state,sha,stored=self.archive_fixture(Path(td));(state/'versions'/sha/'after.cfg').unlink()
   self.assertEqual(m.prune_archives(state,stored,sha)['reason'],'current-archive-incomplete');self.assertEqual(len(list((state/'versions').iterdir())),3)
 def test_unknown_content_is_not_deleted(self):
  with tempfile.TemporaryDirectory() as td:
   state,sha,stored=self.archive_fixture(Path(td));(state/'versions'/('b'*64)/'operator-notes.txt').write_text('keep')
   self.assertEqual(m.prune_archives(state,stored,sha)['state'],'deferred');self.assertEqual(len(list((state/'versions').iterdir())),3)
 def test_symlink_is_not_followed(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td);state,sha,stored=self.archive_fixture(root);outside=root/'outside';outside.mkdir();(outside/'private_key.pem').write_text('keep')
   try:(state/'versions'/('c'*64)).symlink_to(outside,target_is_directory=True)
   except OSError:self.skipTest('Symlink creation unavailable on this host')
   self.assertEqual(m.prune_archives(state,stored,sha)['state'],'deferred');self.assertEqual((outside/'private_key.pem').read_text(),'keep')
 def test_unchanged_fingerprint_does_not_spawn_worker_or_write_persistent_state(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td);certificate=root/'cert.pem';certificate.write_text('-----BEGIN CERTIFICATE-----\n'+base64.b64encode(b'offline-fixture').decode()+'\n-----END CERTIFICATE-----\n')
   cfg=root/'routers.json';state=root/'state/r1';state.mkdir(parents=True)
   entry={'certificate':str(certificate),'password':'fixture','host_key':{'base64':'fixture'}}
   stored={'state':'deployed-and-saved','sha256':m.leaf_sha(certificate),'target_signature':m.target_signature(entry),'requires_review':False,'cleanup_version':2}
   status=state/'status.json';status.write_text(json.dumps(stored));before=status.read_bytes();modified=status.stat().st_mtime_ns
   cfg.write_text(json.dumps({'deployment_enabled':True,'state_dir':str(root/'state'),'routers':{'r1':entry}}))
   real_open=open
   def local_open(path,*args,**kw):return real_open(root/'lock' if str(path).startswith('/var/lock') else path,*args,**kw)
   with patch.object(m,'CONFIG',cfg),patch.object(m,'RUNTIME',root/'runtime'),patch('builtins.open',side_effect=local_open),patch.object(m.subprocess,'run') as worker:
    self.assertEqual(m.run('pending'),0);worker.assert_not_called()
   self.assertEqual(status.read_bytes(),before);self.assertEqual(status.stat().st_mtime_ns,modified)
   runtime=json.loads((root/'runtime/r1.json').read_text());self.assertEqual(runtime['save_commands'],0);self.assertEqual(runtime['ssh_connections'],0)
 def test_failed_primary_does_not_skip_backup_or_other_router(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td);cert=root/'cert.pem';cert.write_text('-----BEGIN CERTIFICATE-----\n'+base64.b64encode(b'fixture').decode()+'\n-----END CERTIFICATE-----\n')
   entries={target:{'certificate':str(cert),'password':'fixture','host_key':{'base64':'fixture'}} for target in ('r1','r1d','r2','r2d')}
   cfg=root/'routers.json';cfg.write_text(json.dumps({'deployment_enabled':True,'state_dir':str(root/'state'),'routers':entries}))
   real_open=open
   def local_open(path,*args,**kw):return real_open(root/'lock' if str(path).startswith('/var/lock') else path,*args,**kw)
   responses=[types.SimpleNamespace(returncode=1,stdout='{}\n',stderr='')]+[types.SimpleNamespace(returncode=0,stdout='{}\n',stderr='') for _ in range(3)]
   with patch.object(m,'CONFIG',cfg),patch.object(m,'RUNTIME',root/'runtime'),patch('builtins.open',side_effect=local_open),patch.object(m.subprocess,'run',side_effect=responses) as worker:
    self.assertEqual(m.run('pending'),1)
    self.assertEqual([call.args[0][-1] for call in worker.call_args_list],['r1','r1d','r2','r2d'])
if __name__=='__main__':unittest.main(verbosity=2)
