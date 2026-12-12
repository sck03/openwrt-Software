#!/usr/bin/python3
"""Small, on-demand control plane. No third-party imports on the no-op path."""
import base64,datetime as dt,fcntl,hashlib,json,os,re,subprocess,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from unit_h3c_targets import (ADAPTER, DEFAULT_SSH_PORT, audit_problem, default_cert_paths, ssh_endpoint,
                             target_signature, valid_domains, valid_target_id, validate_profile)
CONFIG=Path('/etc/h3c-acme/routers.json')
RUNTIME=Path('/tmp/h3c-acme')
LOCK=Path('/var/lock/unit-h3c-manager.lock')
ACME_ACCOUNTS=Path('/etc/acme/accounts')
WORKER='/usr/libexec/unit-h3c-acme.py'

EDITABLE_TARGET_FIELDS=frozenset(('adapter','adapter_reviewed','label','host','ssh_port','username','password',
                                  'host_key','domains','certificate','fullchain','private_key','gateway','vpn_port',
                                  'manage_https','dns_provider','acme_config'))
AUDIT_MESSAGES={
 'adapter-review-required':'请先核实设备兼容性并保存目标。',
 'certificate-unavailable':'没有可读的 ACME 叶证书，请先签发并检查路径。',
 'audit-required':'请先对当前目标完成只读核对。',
 'audit-outdated':'目标设置或本地证书已变化，请重新核对。',
 'audit-expired':'只读核对已过期，请重新核对（有效期 24 小时）。',
 'requires-review':'上次部署需要人工核查，请先恢复并检查设备。',
}

def read(path,default=None):
 try:
  data=json.loads(Path(path).read_text(encoding='utf-8'))
  if isinstance(data,dict):return data
 except (OSError,ValueError):pass
 return {} if default is None else default

def public_data(value):
 if isinstance(value,dict):return {key:public_data(item) for key,item in value.items() if key not in ('target_signature','password','private_key','host_key')}
 if isinstance(value,list):return [public_data(item) for item in value]
 return value

def write(path,data):
 path=Path(path);path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 fd,name=tempfile.mkstemp(prefix='.'+path.name+'.',dir=path.parent)
 try:
  with os.fdopen(fd,'w',encoding='utf-8') as f:json.dump(data,f,ensure_ascii=False);f.flush();os.fsync(f.fileno())
  os.chmod(name,0o600);os.replace(name,path)
 finally:
  if os.path.exists(name):os.unlink(name)

def now():return dt.datetime.now(dt.timezone.utc).isoformat()

def lock_path():
 LOCK.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 return LOCK

def validate_target_edit(target,entry):
 if not valid_target_id(target):raise ValueError('目标编号须为 1–8 位小写英文、数字、下划线或连字符，且不能为 all')
 return validate_profile(entry)

def leaf_sha(path):
 raw=Path(path).read_bytes()
 m=re.search(rb'-----BEGIN CERTIFICATE-----\s+(.*?)-----END CERTIFICATE-----',raw,re.S)
 if not m:raise ValueError('No certificate')
 return hashlib.sha256(base64.b64decode(m[1])).hexdigest()

def configured_enabled(target,entry):
 value=entry.get('enabled',target in ('r1','r1d','r2','r2d') and 'adapter' not in entry)
 if type(value) is not bool:raise ValueError('目标启用标记必须为布尔值')
 return value

def save_target(target,candidate):
 if not valid_target_id(target):return {'error':'目标编号格式无效'}
 if not isinstance(candidate,dict):return {'error':'目标配置无效'}
 if set(candidate)-EDITABLE_TARGET_FIELDS:return {'error':'目标配置包含不支持的字段'}
 if candidate.get('adapter',ADAPTER)!=ADAPTER:return {'error':'不支持此适配器'}
 with open(lock_path(),'a') as lock:
  try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:return {'error':'已有证书检查或部署任务运行中'}
  cfg=read(CONFIG)
  routes=cfg.get('routers')
  if not isinstance(routes,dict):return {'error':'现有目标配置格式无效'}
  old=routes.get(target,{})
  if not isinstance(old,dict):return {'error':'现有目标配置格式无效'}
  if target not in routes and len(routes)>=32:return {'error':'最多支持32个目标'}
  entry={**old,**candidate,'adapter':ADAPTER}
  entry.setdefault('ssh_port',DEFAULT_SSH_PORT)
  entry.setdefault('adapter_reviewed',False)
  if candidate.get('password','')=='':entry['password']=old.get('password','')
  pin=candidate.get('host_key',{})
  endpoint_changed=not old or (entry.get('host'),entry['ssh_port'])!=(old.get('host'),old.get('ssh_port',DEFAULT_SSH_PORT))
  if endpoint_changed and (not isinstance(pin,dict) or not pin.get('base64')):
   return {'error':'新目标或更换 SSH 地址/端口时须重新填写经核验的 SSH 主机公钥'}
  if isinstance(pin,dict) and not pin.get('base64'):
   entry['host_key']=old.get('host_key')
  if valid_domains(entry.get('domains')):
   for field,path in default_cert_paths(entry['domains'][0]).items():
    if entry.get(field) in (None,''):entry[field]=path
  changed=not old or target_signature(old)!=target_signature(entry)
  try:
   entry['enabled']=False if changed else configured_enabled(target,old)
   validate_target_edit(target,entry)
  except ValueError as exc:return {'error':str(exc)}
  accounts=ACME_ACCOUNTS
  account=accounts/target
  if accounts.is_symlink() or (accounts.exists() and not accounts.is_dir()) or account.is_symlink() or (account.exists() and not account.is_dir()):return {'error':'ACME 账户目录不是安全的普通目录'}
  accounts.mkdir(mode=0o700,parents=True,exist_ok=True);accounts.chmod(0o700)
  account.mkdir(mode=0o700,exist_ok=True);account.chmod(0o700)
  routes[target]=entry
  write(CONFIG,cfg)
  return {'saved':True,'target':target,'enabled':entry['enabled'],'requires_read_only_audit':not entry['enabled']}

ARCHIVE_FILES=frozenset(('before.cfg','before-state.json','certificate.pem','fullchain.pem','private_key.pem','certificate-readback.txt','after.cfg'))

def prune_archives(state_dir,stored,current_sha):
 """Keep one committed deployment archive. Only remove known flat file sets.

 Runs locally under the manager lock, without SSH or persistent status writes.
 Failed/incomplete deployment evidence and unrecognized paths are never removed.
 """
 state_dir=Path(state_dir);versions=state_dir/'versions'
 result={'policy':'latest-successful-only','deleted':0,'state':'deferred'}
 if (stored.get('requires_review') or stored.get('cleanup_pending') or
     stored.get('state') not in ('deployed-and-saved','unchanged') or
     stored.get('cleanup',{}).get('state')!='clean' or stored.get('sha256')!=current_sha):
  result['reason']='deployment-or-cleanup-not-complete';return result
 deployed=read(state_dir/'last-deployed.json')
 if deployed.get('sha256')!=current_sha:
  result['reason']='last-successful-deployment-mismatch';return result
 if not re.fullmatch('[0-9a-f]{64}',current_sha or ''):
  result['reason']='invalid-certificate-fingerprint';return result
 if not versions.exists():result.update(state='clean',retained=0);return result
 if state_dir.is_symlink() or versions.is_symlink():
  result['reason']='unexpected-symlink';return result
 root=versions.resolve();keep=versions/current_sha
 if keep.is_symlink() or not keep.is_dir() or keep.resolve().parent!=root:
  result['reason']='current-successful-archive-missing';return result
 current=list(keep.iterdir())
 if {p.name for p in current}!=ARCHIVE_FILES or any(p.is_symlink() or not p.is_file() for p in current):
  result['reason']='current-archive-incomplete';return result
 if leaf_sha(keep/'certificate.pem')!=current_sha:
  result['reason']='current-archive-certificate-mismatch';return result
 removals=[]
 for folder in versions.iterdir():
  if folder==keep:continue
  if (not re.fullmatch('[0-9a-f]{64}',folder.name) or folder.is_symlink() or
      not folder.is_dir() or folder.resolve().parent!=root):
   result['reason']='unrecognized-archive-path';return result
  files=list(folder.iterdir())
  if any(p.is_symlink() or not p.is_file() or p.name not in ARCHIVE_FILES or p.resolve().parent!=folder.resolve() for p in files):
   result['reason']='unrecognized-archive-content';return result
  removals.append((folder,files))
 for folder,files in removals:
  for path in files:path.unlink()
  folder.rmdir();result['deleted']+=1
 result.update(state='clean',retained=1)
 return result

def status():
 cfg=read(CONFIG);rows=[];routes=cfg.get('routers',{})
 for router,entry in (routes.items() if isinstance(routes,dict) else ()):
  if not valid_target_id(router) or not isinstance(entry,dict):
   rows.append({'router':'invalid','state':'invalid-target-config','enabled':False});continue
  stored=read(Path(cfg['state_dir'])/router/'status.json')
  deployed=read(Path(cfg['state_dir'])/router/'last-deployed.json')
  if not deployed and stored.get('state') in ('deployed-and-saved','unchanged') and not stored.get('requires_review'):deployed=stored
  runtime=public_data(read(RUNTIME/(router+'.json')));audit_raw=read(RUNTIME/(router+'-audit.json'));audit=public_data(audit_raw)
  domains=entry.get('domains',[]) if isinstance(entry.get('domains',[]),list) else []
  cert_path=entry.get('certificate','')
  try:sha=leaf_sha(cert_path) if cert_path else None
  except (OSError,ValueError,TypeError):sha=None
  primary=domains[0] if domains else ''
  conf=Path(entry.get('acme_config',str(Path('/etc/acme')/primary/(primary+'.conf')) if primary else '/nonexistent'))
  try:text=conf.read_text()
  except OSError:text=''
  match=re.search(r"(?m)^Le_NextRenewTime='(\d+)'$",text)
  renew=dt.datetime.fromtimestamp(int(match[1]),dt.timezone.utc).isoformat() if match else None
  issued=re.search(r"(?m)^Le_CertCreateTimeStr='([^']+)'$",text)
  try:
   proc=subprocess.run(['openssl','x509','-in',cert_path,'-noout','-enddate','-issuer'],capture_output=True,text=True,timeout=4)
   end=re.search(r'(?m)^notAfter=(.+)$',proc.stdout);issuer=re.search(r'(?m)^issuer=(.+)$',proc.stdout)
   issued_expires=dt.datetime.strptime(end[1],'%b %d %H:%M:%S %Y %Z').replace(tzinfo=dt.timezone.utc).isoformat() if end else None
  except Exception:issued_expires=None;issuer=None
  pin=entry.get('host_key',{})
  try:pin_fingerprint=hashlib.sha256(base64.b64decode(pin.get('base64',''),validate=True)).hexdigest() if isinstance(pin,dict) else None
  except (ValueError,TypeError):pin_fingerprint=None
  try:is_enabled=configured_enabled(router,entry)
  except ValueError:is_enabled=False
  try:_,ssh_port,_=ssh_endpoint(entry)
  except (KeyError,ValueError):ssh_port=None
  problem='requires-review' if stored.get('requires_review') else audit_problem(entry,audit_raw,sha)
  audit_view=dict(audit);audit_view.pop('target_signature',None)
  rows.append({'router':router,'label':entry.get('label',router.upper()),'host':entry.get('host',''),'domains':domains,'certificate_sha256':sha,
    'enabled':is_enabled,'configured':bool(isinstance(entry.get('password'),str) and entry.get('password') and not entry['password'].startswith('REPLACE_') and pin_fingerprint),'adapter':entry.get('adapter','legacy-comware-pinned'),
    'adapter_reviewed':entry.get('adapter_reviewed',router in ('r1','r1d','r2','r2d')),'username':entry.get('username',''),'ssh_port':ssh_port,'host_key_type':pin.get('type','') if isinstance(pin,dict) else '',
   'host_key_fingerprint':pin_fingerprint,'certificate':cert_path,'fullchain':entry.get('fullchain',''),'private_key':entry.get('private_key',''),'acme_config':str(conf),
    'gateway':entry.get('gateway','UNIT_GW'),'vpn_port':entry.get('vpn_port',11443),'manage_https':entry.get('manage_https',True),'dns_provider':entry.get('dns_provider','dns_cf'),
    'issued_at':issued[1] if issued else None,'issued_expires':issued_expires,'issuer':issuer[1] if issuer else None,
    'deployed_sha256':deployed.get('sha256'),'state':stored.get('state','not-deployed'),
    'requires_review':stored.get('requires_review',False),'expires':deployed.get('expires'),
    'deployed_at':deployed.get('updated_at'),'next_renewal':renew,'runtime':runtime,'audit':audit_view,'acme':read(Path(cfg['state_dir'])/router/'acme.json'),
    'retained_versions':len(list((Path(cfg['state_dir'])/router/'versions').glob('*'))),'archive_retention':runtime.get('archive_retention',{}),'cleanup':stored.get('cleanup',{}),'ca_certificates':stored.get('ca_certificates',[]),
    'synchronized':bool(sha and sha==deployed.get('sha256') and stored.get('target_signature')==target_signature(entry) and not stored.get('requires_review') and not stored.get('cleanup_pending')),
    'audit_matches_config':problem is None,'audit_blocker':AUDIT_MESSAGES.get(problem)})
 try:
  hook=Path('/usr/lib/acme/hook').read_text()
  isolated='lock_file="${ACME_LOCK_FILE:-$state_dir/acme-sh.lock}"' in hook and 'ACME=/usr/libexec/unit-h3c-acme-client.sh' in hook
 except OSError:isolated=False
 return {'enabled':cfg.get('deployment_enabled',False),'routers':rows,'isolated_acme_runtime':isolated,
  'schedule':{'acme':'每天 00:00 检查是否到续期时间','retry':'每小时第 17 分钟仅检查本地指纹，待部署时才连接 H3C','audit':'每天 06:23 只读核对在线证书，不导入、不重启、不保存'},
  'busy':busy()}

def busy():
 with open(lock_path(),'a') as lock:
  try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);return False
  except BlockingIOError:return True

def run(mode,target=None):
 if mode not in ('pending','audit'):return 1
 if target is not None and not valid_target_id(target):return 1
 os.umask(0o077);RUNTIME.mkdir(mode=0o700,exist_ok=True)
 with open(lock_path(),'a') as lock:
  try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:return 0
  cfg=read(CONFIG);failed=False
  if not isinstance(cfg.get('routers'),dict) or len(cfg['routers'])>32:return 1
  if target is not None and target not in cfg.get('routers',{}):return 1
  for router,entry in cfg['routers'].items():
   if target is not None and router!=target:continue
   result={'checked_at':now(),'mode':mode,'router':router}
   if not valid_target_id(router) or not isinstance(entry,dict):
    result['state']='invalid-target-config';failed=True;print(json.dumps(result),flush=True);continue
   try:enabled=configured_enabled(router,entry)
   except ValueError as exc:result.update(state='invalid-target-config',reason=str(exc));failed=True;print(json.dumps(result),flush=True);continue
   if not enabled and not (mode=='audit' and target==router):
    result['state']='disabled';print(json.dumps(result),flush=True);continue
   stored=read(Path(cfg['state_dir'])/router/'status.json')
   result_path=RUNTIME/(router+('-audit' if mode=='audit' else '')+'.json')
   try:
    if mode=='audit' and entry.get('adapter') and entry.get('adapter_reviewed') is not True:
     result['state']='adapter-review-required';failed=True
    elif entry.get('password','').startswith('REPLACE_') or entry.get('host_key',{}).get('base64','').startswith('REPLACE_'):
     result['state']='not-configured';failed |= mode=='audit'
    elif mode=='pending':
     sha=leaf_sha(entry['certificate']);result['certificate_sha256']=sha
     if not cfg.get('deployment_enabled'):result['state']='paused'
     elif stored.get('requires_review'):result['state']='requires-review'
     elif sha==stored.get('sha256') and stored.get('target_signature')==target_signature(entry) and stored.get('state') in ('deployed-and-saved','unchanged') and stored.get('cleanup_version')==2 and not stored.get('cleanup_pending'):
      result.update(state='unchanged-local-no-ssh-no-save',ssh_connections=0,save_commands=0)
     else:
      args=[sys.executable,WORKER,'--apply','--router',router]
      proc=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=600)
      result.update(state='deployment-finished' if proc.returncode==0 else 'deployment-deferred-or-failed',exit=proc.returncode)
      result['details']=[json.loads(line) for line in proc.stdout.splitlines() if line.startswith('{')][-2:]
      failed |= proc.returncode!=0
     if cfg.get('deployment_enabled'):
      result['archive_retention']=prune_archives(Path(cfg['state_dir'])/router,read(Path(cfg['state_dir'])/router/'status.json'),sha)
    else:
     sha=leaf_sha(entry['certificate']);result['certificate_sha256']=sha
     args=[sys.executable,WORKER,'--audit','--router',router]
     proc=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=180)
     reports=[json.loads(line) for line in proc.stdout.splitlines() if line.startswith('{')][-2:]
     report=next((item for item in reversed(reports) if item.get('router')==router),{})
     passed=(proc.returncode==0 and report.get('state')=='audit-ok' and report.get('sha256')==sha
             and report.get('running_equals_saved') is True and report.get('save_commands')==0
             and type(report.get('live_matches_certificate')) is bool)
     result.update(state='audit-ok' if passed else 'audit-failed',exit=proc.returncode,save_commands=0,details=reports)
     if passed:result.update(target_signature=target_signature(entry),live_matches_certificate=report['live_matches_certificate'])
     failed |= not passed
   except Exception as exc:result.update(state='check-failed',error_type=type(exc).__name__);failed=True
   write(result_path,result)
   print(json.dumps(result),flush=True)
  return int(failed)

def set_enabled(value):
 if type(value) is not bool:return {'error':'invalid-enabled'}
 with open(lock_path(),'a') as lock:
  try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:return {'error':'busy'}
  cfg=read(CONFIG)
  if value:
   for target,entry in cfg.get('routers',{}).items():
    if configured_enabled(target,entry) and entry.get('adapter')==ADAPTER and entry.get('adapter_reviewed') is not True:
     return {'error':'存在未确认 Comware 适配器的启用目标'}
  if value and any(row.get('requires_review') for row in status()['routers']):return {'error':'requires-review'}
  if cfg.get('deployment_enabled')!=value:cfg['deployment_enabled']=value;write(CONFIG,cfg)
  return {'enabled':value}

def set_target_enabled(target,value):
 if not valid_target_id(target) or type(value) is not bool:return {'error':'invalid-target-or-enabled'}
 with open(lock_path(),'a') as lock:
  try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:return {'error':'busy'}
  cfg=read(CONFIG);entry=cfg.get('routers',{}).get(target)
  if not isinstance(entry,dict):return {'error':'unknown-target'}
  try:old_enabled=configured_enabled(target,entry)
  except ValueError:return {'error':'invalid-target-config'}
  if value and not old_enabled:
   audit=read(RUNTIME/(target+'-audit.json'))
   try:sha=leaf_sha(entry['certificate'])
   except (KeyError,OSError,ValueError,TypeError):sha=None
   stored=read(Path(cfg['state_dir'])/target/'status.json')
   problem='requires-review' if stored.get('requires_review') else audit_problem(entry,audit,sha)
   if problem:return {'error':AUDIT_MESSAGES[problem]}
  if old_enabled!=value:
   entry['enabled']=value
   write(CONFIG,cfg)
  return {'target':target,'enabled':value}

def launch(mode,target=None):
 if mode not in ('pending','audit'):return {'error':'invalid-mode'}
 if target is not None and not valid_target_id(target):return {'error':'invalid-target'}
 if target is not None and target not in read(CONFIG).get('routers',{}):return {'error':'unknown-target'}
 if busy():return {'started':False,'busy':True}
 RUNTIME.mkdir(mode=0o700,exist_ok=True)
 # Fixed arguments only. No caller-supplied executable, command or path.
 with open(RUNTIME/'last-job.log','w') as log:
  args=[sys.executable,__file__,mode]
  if target is not None:args.append(target)
  p=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True)
 return {'started':True,'pid':p.pid}

def acme_event():
 event=os.environ.get('ACTION','');domain=os.environ.get('main_domain','')
 if event not in ('issued','renewed','issue-failed','renew-failed'):return {'recorded':False}
 cfg=read(CONFIG);recorded=[]
 for target,entry in cfg.get('routers',{}).items():
  if not valid_target_id(target) or not isinstance(entry,dict):continue
  if not entry.get('domains') or entry['domains'][0]!=domain:continue
  state={'event':event,'checked_at':now(),'domain':domain,'success':event in ('issued','renewed')}
  if not state['success']:state['reason']=acme_failure_reason(target)
  write(Path(cfg['state_dir'])/target/'acme.json',state);recorded.append(target)
 return {'recorded':recorded}

def acme_failure_reason(target):
 # Only emit fixed categories, never provider responses, tokens or log excerpts.
 if not valid_target_id(target):return '未知证书目标。'
 try:
  with open(RUNTIME/'acme'/target/'last.log','rb') as stream:
   stream.seek(0,2);size=stream.tell();stream.seek(max(0,size-65536))
   text=stream.read().decode('utf-8','replace').lower()
 except OSError:text=''
 categories=(
  (r'ratelimited|rate.?limit|too many|quota','服务商或 CA 限额，稍后按计划重试。'),
  (r'invalid.?client|unauthori[sz]ed|forbidden|invalid.*token|authentication|access denied|invalid.*credentials','DNS API 授权失败，请检查该入口的服务商凭据和权限。'),
  (r'timeout|timed out|could not resolve|couldn.t connect|connection refused|cannot init api','DNS 或 CA 网络连接失败，请检查解析和出站连接。'),
  (r'no txt|incorrect txt|nxdomain|dns problem|invalid domain|error add txt|error adding txt|dns validation|challenge.*invalid','DNS TXT 验证失败，请检查该入口的验证记录及 DNS API 权限。'),
  (r'caa','域名 CAA 策略未允许当前 CA。'),
 )
 for pattern,reason in categories:
  if re.search(pattern,text):return reason+' 现有证书继续保留。'
 return 'ACME 签发或续期失败；现有证书继续保留。请在系统日志中筛选 acme-acmesh 查看原因。'

if __name__=='__main__':
 os.umask(0o077)
 mode=sys.argv[1]
 if mode in ('pending','audit'):sys.exit(run(mode,sys.argv[2] if len(sys.argv)>2 else None))
 if mode=='status':print(json.dumps(status()))
 elif mode=='launch':print(json.dumps(launch(sys.argv[2],sys.argv[3] if len(sys.argv)>3 and sys.argv[3] else None)))
 elif mode=='enable':print(json.dumps(set_enabled(sys.argv[2]=='1')))
 elif mode=='acme-event':print(json.dumps(acme_event()))
