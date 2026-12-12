import importlib.util,json,sys,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
if sys.platform=='win32':
 sys.modules.setdefault('fcntl',types.SimpleNamespace(LOCK_EX=2,LOCK_NB=4,flock=lambda *_:None))
SOURCE=Path(__file__).resolve().parents[1]/'packages/luci-app-haproxy-manager/root/usr/libexec/haproxy-manager.py'
spec=importlib.util.spec_from_file_location('haproxy_manager',SOURCE)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def configuration():
 return {'revision':1,'enabled':True,'listeners':[{'id':'web','enabled':True,'mode':'http','bind':'127.0.0.1','port':18443,'backendHost':'192.0.2.10','backendPort':8080,'certificates':[],'gatePolicy':False,'healthPath':'/health'}]}
class ManagerRegression(unittest.TestCase):
 def test_ipv4_and_ipv6_listeners_share_port_without_overlapping_wildcards(self):
  c=configuration();c['listeners'].append(dict(c['listeners'][0],id='v6',bind='::'))
  m.validate(c)
  c['listeners'].append(dict(c['listeners'][0],id='v6_specific',bind='2001:db8::1'))
  with self.assertRaisesRegex(ValueError,'冲突'):m.validate(c)
  c=configuration();c['listeners'][0]['bind']='::ffff:127.0.0.1'
  with self.assertRaises(ValueError):m.validate(c)
 def test_ipv6_build_uses_v6only_and_brackets_backend_and_health_host(self):
  c=configuration();c['listeners'][0].update(bind='::',backendHost='2001:db8::10')
  with tempfile.TemporaryDirectory() as folder,patch.object(m,'BASE',Path(folder)),patch.object(m,'command'):
   stage,_,_=m.build(m.validate(c));text=(stage/'haproxy.cfg').read_text()
   self.assertIn('bind [::]:18443 v6only',text)
   self.assertIn('server target [2001:db8::10]:8080 check',text)
   self.assertIn('hdr Host [2001:db8::10]:8080',text)
 def test_ipv6_port_check_uses_separate_family_and_v6only(self):
  c=configuration();c['listeners'][0]['bind']='::'
  with patch.object(m,'running',return_value=False),patch.object(m.socket,'socket') as factory:
   sock=factory.return_value.__enter__.return_value;sock.family=m.socket.AF_INET6
   m.check_ports(c)
   factory.assert_called_once_with(m.socket.AF_INET6,m.socket.SOCK_STREAM)
   sock.setsockopt.assert_called_once_with(m.socket.IPPROTO_IPV6,m.socket.IPV6_V6ONLY,1)
   sock.bind.assert_called_once_with(('::',18443))
 def test_status_lists_actual_certificate_dns_names(self):
  domain='primary.example.com'
  details='subject=CN = '+domain+'\nX509v3 Subject Alternative Name:\n    DNS:'+domain+', DNS:backup.example.com, URI:https://example.net/DNS:ignored.example.net\n'
  with patch.object(m,'load',return_value={'listeners':[]}),patch.object(m,'active',return_value={'certificates':{domain:'digest'}}),patch.object(m,'running',return_value=False),patch.object(m,'command',return_value=details) as command:
   self.assertEqual(m.status()['certificates'],[{'domain':domain,'details':details,'dnsNames':[domain,'backup.example.com']}])
   self.assertEqual(command.call_args.args[0][-2:],['-ext','subjectAltName'])
   command.side_effect=ValueError('missing certificate')
   self.assertEqual(m.status()['certificates'],[{'domain':domain,'details':'证书状态不可用','dnsNames':[]}])
 def test_reject_conflicting_ports_and_non_https_gate(self):
  c=configuration();c['listeners'].append(dict(c['listeners'][0],id='second'))
  with self.assertRaises(ValueError):m.validate(c)
  c=configuration();c['listeners'][0]['gatePolicy']=True
  with self.assertRaises(ValueError):m.validate(c)
 def test_reject_command_or_configuration_injection(self):
  for key,value in [('id','web\nfrontend injected'),('healthPath','/health\n  server injected 127.0.0.1:22'),('backendHost','127.0.0.1\n  bind :22')]:
   c=configuration();c['listeners'][0][key]=value
   with self.assertRaises(ValueError):m.validate(c)
 def test_certificate_fallback_does_not_accumulate_private_keys(self):
  with tempfile.TemporaryDirectory() as folder:
   source=Path(folder)/'old.pem';out=Path(folder)/'new.pem'
   certificate=b'-----BEGIN CERTIFICATE-----\ncertificate\n-----END CERTIFICATE-----'
   private='-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n'
   source.write_bytes(certificate+b'\n'+private.encode())
   def command(args,**_):
    if '-pubkey' in args or '-pubout' in args:return 'public key'
    if args[1]=='pkey':return private
    return ''
   with patch.object(m,'command',command):
    m.check_certificate(source,source,['example.com'],out)
    m.check_certificate(out,out,['example.com'],source)
   self.assertEqual(out.read_bytes(),source.read_bytes())
   self.assertEqual(source.read_bytes().count(b'BEGIN PRIVATE KEY'),1)
 def test_revision_conflict_never_calls_service(self):
  with tempfile.TemporaryDirectory() as folder:
   config=Path(folder)/'settings.json';config.write_text(json.dumps(configuration()))
   with patch.object(m,'CONFIG',config),patch.object(m,'BASE',Path(folder)/'runtime'),patch.object(m,'command') as command:
    c=configuration();c['revision']=2
    with self.assertRaisesRegex(ValueError,'配置已更新'):m.apply(c)
    command.assert_not_called()
 @unittest.skipIf(sys.platform=='win32','Linux服务使用Unix套接字和符号链接，在Linux CI验证回退')
 def test_failed_reload_restores_previous_revision_and_generation(self):
  with tempfile.TemporaryDirectory() as folder:
   base=Path(folder)/'runtime';base.mkdir();old=base/'generation-old';old.mkdir()
   (base/'current').symlink_to(old,target_is_directory=True)
   config=Path(folder)/'settings.json';original=configuration();config.write_text(json.dumps(original))
   new=base/'generation-new';new.mkdir();calls=[]
   with patch.object(m,'CONFIG',config),patch.object(m,'BASE',base),patch.object(m,'check_ports'),patch.object(m,'build',return_value=(new,'new-digest',[])),patch.object(m,'running',return_value=True),patch.object(m,'ready',return_value=False),patch.object(m.time,'sleep'),patch.object(m,'command',side_effect=lambda args:calls.append(args)):
    with self.assertRaisesRegex(ValueError,'没有成功加载'):m.apply(original)
   self.assertEqual(json.loads(config.read_text())['revision'],1)
   self.assertEqual(original['revision'],1)
   self.assertEqual((base/'current').resolve(),old)
   self.assertFalse(new.exists())
   self.assertEqual([v[-1] for v in calls],['reload','reload'])
 def test_occupied_port_never_persists_or_starts_service(self):
  with tempfile.TemporaryDirectory() as folder:
   config=Path(folder)/'settings.json';config.write_text(json.dumps(configuration()));before=config.read_bytes()
   with patch.object(m,'CONFIG',config),patch.object(m,'BASE',Path(folder)/'runtime'),patch.object(m,'check_ports',side_effect=ValueError('occupied')),patch.object(m,'command') as command:
    with self.assertRaises(ValueError):m.apply(configuration())
    command.assert_not_called()
   self.assertEqual(config.read_bytes(),before)
 def test_disabled_fresh_config_keeps_service_stopped_and_disabled(self):
  with tempfile.TemporaryDirectory() as folder:
   base=Path(folder)/'runtime';config=Path(folder)/'settings.json';c=configuration();c['enabled']=False;c['listeners'][0]['enabled']=False;config.write_text(json.dumps(c));calls=[]
   with patch.object(m,'CONFIG',config),patch.object(m,'BASE',base),patch.object(m,'running',return_value=False),patch.object(m,'command',side_effect=lambda args:calls.append(args)),patch.object(m,'cleanup'):
    self.assertTrue(m.apply(None)['ok'])
   self.assertEqual(calls,[[m.INIT,'stop'],[m.INIT,'disable']])
 def test_successful_apply_enables_service_for_boot_after_ready(self):
  with tempfile.TemporaryDirectory() as folder:
   base=Path(folder)/'runtime';config=Path(folder)/'settings.json';c=configuration();config.write_text(json.dumps(c));stage=base/'generation-new';stage.mkdir(parents=True);calls=[]
   with patch.object(m,'CONFIG',config),patch.object(m,'BASE',base),patch.object(m,'check_ports'),patch.object(m,'build',return_value=(stage,'new-digest',[])),patch.object(m,'running',return_value=False),patch.object(m,'ready',return_value=True),patch.object(m,'switch'),patch.object(m,'cleanup'),patch.object(m,'command',side_effect=lambda args:calls.append(args)):
    self.assertTrue(m.apply(c)['ok'])
   self.assertEqual(calls,[[m.INIT,'start'],[m.INIT,'enable']])
   self.assertEqual(json.loads(config.read_text())['revision'],2)
if __name__=='__main__':unittest.main()
