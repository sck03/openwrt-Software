#!/usr/bin/python3
"""Own one HAProxy instance; leave firmware HAProxy, router NAT and ACME orders intact."""
import contextlib,fcntl,hashlib,ipaddress,json,os,re,shutil,socket,subprocess,sys,tempfile,time
from pathlib import Path
CONFIG=Path('/etc/haproxy-manager/settings.json')
BASE=Path('/tmp/haproxy-manager')
INIT='/etc/init.d/haproxy-manager'
DOMAIN=re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
def command(args,timeout=8):
 r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,text=True)
 if r.returncode:raise ValueError('命令校验失败：'+Path(args[0]).name+' '+r.stderr.strip()[-500:])
 return r.stdout

def atomic(path,data,mode=0o600):
 path.parent.mkdir(parents=True,exist_ok=True)
 fd,temp=tempfile.mkstemp(prefix='.'+path.name,dir=path.parent)
 try:
  with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
  os.chmod(temp,mode);os.replace(temp,path)
 finally:
  if os.path.exists(temp):os.unlink(temp)
def load():return json.loads(CONFIG.read_text())
def running():
 try:
  v=json.loads(command(['ubus','call','service','list','{"name":"haproxy-manager"}']))
  return bool(v.get('haproxy-manager',{}).get('instances',{}).get('main',{}).get('running'))
 except Exception:return False

def validate(c):
 if not isinstance(c,dict) or set(c)!={'revision','enabled','listeners'} or type(c['enabled']) is not bool or type(c['revision']) is not int or c['revision']<1:raise ValueError('配置结构或版本无效')
 if not isinstance(c['listeners'],list) or len(c['listeners'])>32:raise ValueError('最多支持32条规则')
 seen=set();listeners=[];groups={}
 for x in c['listeners']:
  keys={'id','enabled','mode','bind','port','backendHost','backendPort','certificates','gatePolicy','healthPath'}
  if not isinstance(x,dict) or set(x)!=keys:raise ValueError('规则字段不完整')
  if not isinstance(x['id'],str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,31}',x['id']) or x['id'] in seen:raise ValueError('规则名称必须是唯一的英文标识')
  seen.add(x['id'])
  if type(x['enabled']) is not bool or type(x['gatePolicy']) is not bool or x['mode'] not in ('https','http','tcp'):raise ValueError('规则类型无效')
  for p in ('port','backendPort'):
   if type(x[p]) is not int or not 1<=x[p]<=65535:raise ValueError('端口范围为1–65535')
  bind=ipaddress.ip_address(x['bind']);backend=ipaddress.ip_address(x['backendHost'])
  if '%' in x['bind'] or '%' in x['backendHost'] or getattr(bind,'ipv4_mapped',None) or getattr(backend,'ipv4_mapped',None):raise ValueError('请使用独立的IPv4或IPv6地址，不支持作用域后缀或IPv4映射地址')
  if bind.is_multicast or backend.is_unspecified or backend.is_multicast:raise ValueError('监听或后端地址无效')
  if x['enabled']:
   for address,port in listeners:
    if port==x['port'] and address.version==bind.version and (address==bind or address.is_unspecified or bind.is_unspecified):raise ValueError('启用规则的监听地址和端口冲突')
   listeners.append((bind,x['port']))
  if x['gatePolicy'] and x['mode']!='https':raise ValueError('道闸策略必须使用HTTPS入口')
  if not isinstance(x['healthPath'],str):raise ValueError('健康检查路径必须是字符串')
  if x['healthPath'] and not re.fullmatch(r'/[A-Za-z0-9/_.,~-]{0,255}',x['healthPath']):raise ValueError('健康检查只能填写不带参数的URL路径')
  if not isinstance(x['certificates'],list) or len(x['certificates'])>16:raise ValueError('证书组数量无效')
  domains=set()
  for group in x['certificates']:
   if not isinstance(group,list) or not 1<=len(group)<=16:raise ValueError('每个证书组至少包含一个域名')
   for domain in group:
    if not isinstance(domain,str) or not DOMAIN.fullmatch(domain) or domain in domains:raise ValueError('域名格式无效或重复，不支持通配符')
    domains.add(domain)
   if group[0] in groups and groups[group[0]]!=group:raise ValueError('同一ACME证书的域名组必须一致')
   groups[group[0]]=group
  if x['mode']=='https' and not x['certificates']:raise ValueError('HTTPS规则至少需要一个ACME证书组')
 return c

def check_certificate(cert,key,hosts,out):
 command(['openssl','x509','-in',str(cert),'-noout','-checkend','0'])
 for host in hosts:command(['openssl','x509','-in',str(cert),'-noout','-checkhost',host])
 command(['openssl','verify','-CAfile','/etc/ssl/certs/ca-certificates.crt','-untrusted',str(cert),str(cert)])
 public=command(['openssl','x509','-in',str(cert),'-noout','-pubkey'])
 private=command(['openssl','pkey','-in',str(key),'-pubout'])
 if public.strip()!=private.strip():raise ValueError('证书与私钥不匹配')
 chain=re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',cert.read_bytes(),re.S)
 if not chain:raise ValueError('证书链为空')
 private_pem=command(['openssl','pkey','-in',str(key)]).encode()
 out.write_bytes(b'\n'.join(chain)+b'\n'+private_pem);out.chmod(0o600)

def endpoint(host,port):
 return ('['+host+']' if ipaddress.ip_address(host).version==6 else host)+':'+str(port)

def build(c):
 BASE.mkdir(mode=0o700,parents=True,exist_ok=True)
 stage=Path(tempfile.mkdtemp(prefix='generation-',dir=BASE)); warnings=[]; certdata={}
 lines=['global','  stats socket '+str(stage/'ready.sock')+' mode 600 level admin expose-fd listeners','  hard-stop-after 15m','  maxconn 256','  nbthread 2','  ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets','defaults','  mode http','  timeout connect 4s','  timeout client 30s','  timeout server 30s','  timeout http-request 8s','  timeout http-keep-alive 10s','  retries 0']
 try:
  for x in c['listeners']:
   if not x['enabled']:continue
   name=x['id'];port=x['port'];mode=x['mode'];domainlist=[]
   if mode=='https':
    crts=[]
    for group in x['certificates']:
     first=group[0];output=stage/(first+'.pem');source=Path('/etc/acme')/first
     try:check_certificate(source/'fullchain.cer',source/(first+'.key'),group,output)
     except Exception:
      previous=BASE/'current'/(first+'.pem')
      try:check_certificate(previous,previous,group,output);warnings.append(first+'：新证书不可用，继续使用有效旧证书')
      except Exception:warnings.append(first+'：证书不可用，此组域名暂停服务');continue
     crts.append(str(output));domainlist.extend(group);certdata[first]=hashlib.sha256(output.read_bytes()).hexdigest()
    if not crts:raise ValueError(name+'：没有可用证书，请先在ACME页面签发')
    certlist=stage/(name+'-certs.txt');certlist.write_text('\n'.join(dict.fromkeys(crts))+'\n')
   lines+=['','frontend fm_'+name,'  mode '+('tcp' if mode=='tcp' else 'http')]
   bind='  bind '+endpoint(x['bind'],port)
   if ipaddress.ip_address(x['bind']).version==6:bind+=' v6only'
   if mode=='https':bind+=' ssl crt-list '+str(certlist)+' strict-sni alpn h2,http/1.1'
   lines.append(bind)
   if mode=='https':
    hosts=[h+':'+str(port) for h in domainlist]+(domainlist if port==443 else [])
    lines+=['  acl known_host hdr(host),lower -m str '+' '.join(hosts),'  acl known_sni ssl_fc_sni,lower -m str '+' '.join(domainlist),'  http-request deny deny_status 403 unless known_host known_sni']
   if mode!='tcp':
    lines+=['  http-request del-header Forwarded','  http-request del-header X-Forwarded-For','  http-request del-header CF-Connecting-IP','  http-request del-header X-Gate-Entry','  http-request set-header X-Real-IP %[src]','  http-request set-header X-Forwarded-Proto '+('https' if mode=='https' else 'http'),'  http-request set-header X-Forwarded-Host %[req.hdr(host)]','  http-request set-header X-Forwarded-Port '+str(port)]
   if x['gatePolicy']:
    lines+=['  acl hidden_path path_beg /health/ /data/ /debug/ /metrics /setup /api/setup','  http-request deny deny_status 404 if hidden_path','  http-request set-header X-Gate-Entry direct','  http-response set-header Cache-Control "no-store, no-transform"']
   lines+=['  default_backend bm_'+name,'','backend bm_'+name,'  mode '+('tcp' if mode=='tcp' else 'http')]
   health='/health/ready' if x['gatePolicy'] else x['healthPath']
   if health and mode!='tcp':
    lines+=['  option httpchk','  http-check send meth GET uri '+health+' ver HTTP/1.1 hdr Host '+endpoint(x['backendHost'],x['backendPort']),'  http-check expect status 200']
    if x['gatePolicy']:lines+=['  http-check expect string "direct-video-tunnel-no-video-v1"']
   lines+=['  server target '+endpoint(x['backendHost'],x['backendPort'])+' check inter 10s fall 2 rise 2']
  (stage/'haproxy.cfg').write_text('\n'.join(lines)+'\n')
  command(['/usr/sbin/haproxy','-c','-f',str(stage/'haproxy.cfg')])
  digest=hashlib.sha256(json.dumps([c,certdata],sort_keys=True).encode()).hexdigest()
  (stage/'metadata.json').write_text(json.dumps({'digest':digest,'config':c,'certificates':certdata,'warnings':warnings}))
  return stage,digest,warnings
 except Exception:shutil.rmtree(stage);raise

def switch(stage):
 temp=BASE/'next';temp.unlink(missing_ok=True);temp.symlink_to(stage);os.replace(temp,BASE/'current')
def active():
 try:return json.loads((BASE/'current/metadata.json').read_text())
 except (OSError,ValueError):return {}
def check_ports(c):
 owned={(x['bind'],x['port']) for x in active().get('config',{}).get('listeners',[]) if x['enabled']} if running() else set()
 for x in c['listeners']:
  if not x['enabled'] or (x['bind'],x['port']) in owned:continue
  with socket.socket(socket.AF_INET6 if ipaddress.ip_address(x['bind']).version==6 else socket.AF_INET,socket.SOCK_STREAM) as sock:
   if sock.family==socket.AF_INET6:sock.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
   try:sock.bind((x['bind'],x['port']))
   except OSError:raise ValueError('监听端口被其他服务占用或地址不存在：'+x['bind']+':'+str(x['port']))
def cleanup():
 current=(BASE/'current').resolve()
 for item in BASE.glob('generation-*'):
  if item.is_dir() and not item.is_symlink() and item!=current and item.parent.resolve()==BASE.resolve():shutil.rmtree(item)

@contextlib.contextmanager
def locked():
 BASE.mkdir(parents=True,mode=0o700,exist_ok=True)
 with (BASE/'manager.lock').open('w') as f:
  try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:raise ValueError('已有配置或证书更新正在进行，请稍后刷新')
  yield

def apply(request,prepare=False):
 with locked():
  old=load();c=validate(json.loads(json.dumps(request if request is not None else old)))
  if request is not None:
   if c['revision']!=old['revision']:raise ValueError('配置已更新，请刷新后重试')
   c['revision']+=1
  on=c['enabled'] and any(x['enabled'] for x in c['listeners'])
  if not on:
   if prepare:raise ValueError('代理未启用')
   command([INIT,'stop'])
   if running():raise ValueError('服务尚未停止，原配置保留')
   command([INIT,'disable'])
   if request is not None:atomic(CONFIG,json.dumps(c,ensure_ascii=False,indent=2).encode()+b'\n')
   (BASE/'current').unlink(missing_ok=True);cleanup();return {'ok':True,'message':'代理已停止'}
  check_ports(c);stage,digest,warnings=build(c)
  previous=(BASE/'current').resolve() if (BASE/'current').exists() else None
  if active().get('digest')==digest and running() and not prepare:shutil.rmtree(stage);return {'ok':True,'message':'配置与证书未变化','warnings':warnings}
  was_running=running();switch(stage)
  try:
   if request is not None:atomic(CONFIG,json.dumps(c,ensure_ascii=False,indent=2).encode()+b'\n')
   if not prepare:
    command([INIT,'reload' if was_running else 'start'])
    for _ in range(20):
     if ready(stage):break
     time.sleep(.1)
    if not ready(stage):raise ValueError('新配置没有成功加载，恢复原配置')
    command([INIT,'enable'])
   cleanup()
  except Exception:
   if previous and previous.exists():switch(previous)
   else:(BASE/'current').unlink(missing_ok=True)
   if request is not None:atomic(CONFIG,json.dumps(old,ensure_ascii=False,indent=2).encode()+b'\n')
   if previous and was_running:
    with contextlib.suppress(Exception):command([INIT,'reload'])
   elif not was_running:
    with contextlib.suppress(Exception):command([INIT,'stop'])
   if stage.exists():shutil.rmtree(stage)
   raise
  return {'ok':True,'message':'配置已校验并应用','warnings':warnings}

def ready(stage):
 try:
  with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
   sock.settimeout(.3);sock.connect(str(stage/'ready.sock'));sock.sendall(b'show info\n')
   return b'Name: HAProxy' in sock.recv(4096)
 except OSError:return False

def status():
 c=load();a=active();rows=[]
 for x in c['listeners']:
  reachable=False
  if x['enabled']:
   try:
    with socket.create_connection((x['backendHost'],x['backendPort']),.4):reachable=True
   except OSError:pass
  rows.append({'id':x['id'],'backendReachable':reachable})
 certificates=[]
 for domain in a.get('certificates',{}):
  try:
   details=command(['openssl','x509','-in',str(BASE/'current'/(domain+'.pem')),'-noout','-subject','-issuer','-dates','-fingerprint','-sha256','-ext','subjectAltName'])
  except Exception:details='证书状态不可用'
  san=details.partition('X509v3 Subject Alternative Name:')[2]
  names=list(dict.fromkeys(re.findall(r'(?:^|[,\n])\s*DNS:([^,\s]+)',san)))
  certificates.append({'domain':domain,'details':details,'dnsNames':names})
 return {'config':c,'running':running() and ready(BASE/'current'),'rules':rows,'warnings':a.get('warnings',[]),'certificates':certificates,'activeRevision':a.get('config',{}).get('revision'),'service':'haproxy-manager'}
if __name__=='__main__':
 try:
  action=sys.argv[1];result=status() if action=='status' else apply(None,prepare=action=='prepare') if action in ('prepare','reload') else {'error':'unsupported action'}
  print(json.dumps(result,ensure_ascii=False))
 except Exception as e:print(json.dumps({'error':str(e)},ensure_ascii=False));sys.exit(1)
