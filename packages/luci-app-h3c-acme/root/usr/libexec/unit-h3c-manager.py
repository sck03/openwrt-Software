#!/usr/bin/python3
"""Small, on-demand control plane. No third-party imports on the no-op path."""
import argparse,base64,datetime as dt,fcntl,hashlib,json,os,re,subprocess,sys,time
from pathlib import Path
CONFIG=Path('/etc/h3c-acme/routers.json')
RUNTIME=Path('/tmp/h3c-acme')
WORKER='/usr/libexec/unit-h3c-acme.py'

def read(path,default=None):
 try:return json.loads(Path(path).read_text())
 except (FileNotFoundError,ValueError):return {} if default is None else default

def write(path,data):
 path=Path(path);path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 tmp=path.with_suffix('.tmp');fd=os.open(tmp,os.O_CREAT|os.O_TRUNC|os.O_WRONLY,0o600)
 with os.fdopen(fd,'w') as f:json.dump(data,f,ensure_ascii=False)
 os.replace(tmp,path)

def now():return dt.datetime.now(dt.timezone.utc).isoformat()

def target_signature(entry):
 fields={key:entry.get(key) for key in ('host','domains','gateway','vpn_port','manage_https','certificate','fullchain','private_key')}
 return hashlib.sha256(json.dumps(fields,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def leaf_sha(path):
 raw=Path(path).read_bytes()
 m=re.search(rb'-----BEGIN CERTIFICATE-----\s+(.*?)-----END CERTIFICATE-----',raw,re.S)
 if not m:raise ValueError('No certificate')
 return hashlib.sha256(base64.b64decode(m[1])).hexdigest()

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
 cfg=read(CONFIG);rows=[]
 for router,entry in cfg.get('routers',{}).items():
  stored=read(Path(cfg['state_dir'])/router/'status.json')
  deployed=read(Path(cfg['state_dir'])/router/'last-deployed.json')
  if not deployed and stored.get('state') in ('deployed-and-saved','unchanged') and not stored.get('requires_review'):deployed=stored
  runtime=read(RUNTIME/(router+'.json'));audit=read(RUNTIME/(router+'-audit.json'))
  try:sha=leaf_sha(entry['certificate'])
  except (OSError,ValueError):sha=None
  conf=Path(entry.get('acme_config',str(Path('/etc/acme')/entry['domains'][0]/(entry['domains'][0]+'.conf'))))
  try:text=conf.read_text()
  except OSError:text=''
  match=re.search(r"(?m)^Le_NextRenewTime='(\d+)'$",text)
  renew=dt.datetime.fromtimestamp(int(match[1]),dt.timezone.utc).isoformat() if match else None
  issued=re.search(r"(?m)^Le_CertCreateTimeStr='([^']+)'$",text)
  try:
   proc=subprocess.run(['openssl','x509','-in',entry['certificate'],'-noout','-enddate','-issuer'],capture_output=True,text=True,timeout=4)
   end=re.search(r'(?m)^notAfter=(.+)$',proc.stdout);issuer=re.search(r'(?m)^issuer=(.+)$',proc.stdout)
   issued_expires=dt.datetime.strptime(end[1],'%b %d %H:%M:%S %Y %Z').replace(tzinfo=dt.timezone.utc).isoformat() if end else None
  except Exception:issued_expires=None;issuer=None
  rows.append({'router':router,'label':entry.get('label',router.upper()),'host':entry['host'],'domains':entry['domains'],'certificate_sha256':sha,
    'gateway':entry.get('gateway','UNIT_GW'),'vpn_port':entry.get('vpn_port',11443),'manage_https':entry.get('manage_https',True),'dns_provider':entry.get('dns_provider','dns_cf'),
    'issued_at':issued[1] if issued else None,'issued_expires':issued_expires,'issuer':issuer[1] if issuer else None,
    'deployed_sha256':deployed.get('sha256'),'state':stored.get('state','not-deployed'),
    'requires_review':stored.get('requires_review',False),'expires':deployed.get('expires'),
    'deployed_at':deployed.get('updated_at'),'next_renewal':renew,'runtime':runtime,'audit':audit,'acme':read(Path(cfg['state_dir'])/router/'acme.json'),
    'retained_versions':len(list((Path(cfg['state_dir'])/router/'versions').glob('*'))),'archive_retention':runtime.get('archive_retention',{}),'cleanup':stored.get('cleanup',{}),'ca_certificates':stored.get('ca_certificates',[]),
    'synchronized':bool(sha and sha==deployed.get('sha256') and stored.get('target_signature')==target_signature(entry) and not stored.get('requires_review') and not stored.get('cleanup_pending'))})
 try:
  hook=Path('/usr/lib/acme/hook').read_text()
  isolated='lock_file="${ACME_LOCK_FILE:-$state_dir/acme-sh.lock}"' in hook and 'ACME=/usr/libexec/unit-h3c-acme-client.sh' in hook
 except OSError:isolated=False
 return {'enabled':cfg.get('deployment_enabled',False),'routers':rows,'isolated_acme_runtime':isolated,
  'schedule':{'acme':'每天 00:00 检查是否到续期时间','retry':'每小时第 17 分钟仅检查本地指纹，待部署时才连接 H3C','audit':'每天 06:23 只读核对在线证书，不导入、不重启、不保存'},
  'busy':busy()}

def busy():
 Path('/var/lock').mkdir(exist_ok=True)
 with open('/var/lock/unit-h3c-manager.lock','a') as lock:
  try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);return False
  except BlockingIOError:return True

def run(mode):
 os.umask(0o077);RUNTIME.mkdir(mode=0o700,exist_ok=True)
 with open('/var/lock/unit-h3c-manager.lock','a') as lock:
  try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:return 0
  cfg=read(CONFIG);failed=False
  for router,entry in cfg['routers'].items():
   result={'checked_at':now(),'mode':mode,'router':router}
   stored=read(Path(cfg['state_dir'])/router/'status.json')
   try:
    if entry.get('password','').startswith('REPLACE_') or entry.get('host_key',{}).get('base64','').startswith('REPLACE_'):
     result['state']='not-configured';write(RUNTIME/(router+'.json'),result);continue
    sha=leaf_sha(entry['certificate']);result['certificate_sha256']=sha
    if mode=='pending':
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
     args=[sys.executable,WORKER,'--audit','--router',router]
     proc=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=180)
     result.update(state='audit-ok' if proc.returncode==0 else 'audit-failed',exit=proc.returncode,save_commands=0)
     result['details']=[json.loads(line) for line in proc.stdout.splitlines() if line.startswith('{')][-2:]
     failed |= proc.returncode!=0
   except Exception as exc:result.update(state='check-failed',error_type=type(exc).__name__);failed=True
   write(RUNTIME/(router+('-audit' if mode=='audit' else '')+'.json'),result)
   print(json.dumps(result),flush=True)
  return int(failed)

def set_enabled(value):
 with open('/var/lock/unit-h3c-manager.lock','a') as lock:
  try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:return {'error':'busy'}
  cfg=read(CONFIG)
  if value and any(row['requires_review'] for row in status()['routers']):return {'error':'requires-review'}
  if cfg.get('deployment_enabled')!=value:cfg['deployment_enabled']=value;write(CONFIG,cfg)
  return {'enabled':value}

def launch(mode):
 if busy():return {'started':False,'busy':True}
 RUNTIME.mkdir(mode=0o700,exist_ok=True)
 # Fixed arguments only. No caller-supplied executable, command or path.
 with open(RUNTIME/'last-job.log','w') as log:
  p=subprocess.Popen([sys.executable,__file__,mode],stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True)
 return {'started':True,'pid':p.pid}

def acme_event():
 event=os.environ.get('ACTION','');domain=os.environ.get('main_domain','')
 if event not in ('issued','renewed','issue-failed','renew-failed'):return {'recorded':False}
 cfg=read(CONFIG);recorded=[]
 for target,entry in cfg.get('routers',{}).items():
  if not entry.get('domains') or entry['domains'][0]!=domain:continue
  state={'event':event,'checked_at':now(),'domain':domain,'success':event in ('issued','renewed')}
  if not state['success']:state['reason']=acme_failure_reason(target)
  write(Path(cfg['state_dir'])/target/'acme.json',state);recorded.append(target)
 return {'recorded':recorded}

def acme_failure_reason(target):
 # Only emit fixed categories, never provider responses, tokens or log excerpts.
 if target not in ('r1','r1d','r2','r2d'):return '未知证书目标。'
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
 if mode in ('pending','audit'):sys.exit(run(mode))
 if mode=='status':print(json.dumps(status()))
 elif mode=='launch':print(json.dumps(launch(sys.argv[2])))
 elif mode=='enable':print(json.dumps(set_enabled(sys.argv[2]=='1')))
 elif mode=='acme-event':print(json.dumps(acme_event()))
