#!/usr/bin/env python3
"""Validated-bundle deployment for the two authorized Comware routers.

Default is offline certificate validation. --apply additionally requires an
explicit deployment_enabled=true configuration and reviewed_import_adapter=true.
No TLS verification is disabled except while fingerprinting a rollback target.
"""
import argparse
import base64
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
import warnings

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

ALLOWED = {
    'r1': ('192.168.18.18', ['vpn1.zjbridgegroup.com', 'vpn2.zjbridgegroup.com', 'oa1.opik.net', 'oa2.opik.net']),
    'r2': ('192.168.18.2', ['vpn3.zjbridgegroup.com', 'oa3.opik.net']),
}
TARGETS = {
    'r1': ('r1', 'UNIT_GW', 11443, True, ['vpn1.zjbridgegroup.com', 'vpn2.zjbridgegroup.com']),
    'r1d': ('r1', 'UNIT_DYNU', 12443, False, ['oa1.opik.net', 'oa2.opik.net']),
    'r2': ('r2', 'UNIT_GW', 11443, True, ['vpn3.zjbridgegroup.com']),
    'r2d': ('r2', 'UNIT_DYNU', 12443, False, ['oa3.opik.net']),
}
PROMPT = re.compile(r'(?:^|\n)(?:<[^<>\r\n]{1,110}>|\[[^\[\]\r\n]{1,150}\])\s*$')
ERROR = re.compile(r'Unrecognized command|Incomplete command|Too many parameters|Wrong parameter|Permission denied|Ambiguous command|Invalid command|Error:|Failed to', re.I)
PEM = re.compile(rb'-----BEGIN CERTIFICATE-----\s+.*?-----END CERTIFICATE-----', re.S)
SAFE = re.compile(r'[A-Za-z0-9_-]{1,31}\Z')
TARGET_ID = re.compile(r'[a-z][a-z0-9_-]{0,7}\Z')
DOMAIN = re.compile(r'(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')


class GuardError(RuntimeError):
    pass


class Deferred(GuardError):
    pass


def require(ok, message):
    if not ok:
        raise GuardError(message)


def timestamp():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def certs(data):
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        return [x509.load_pem_x509_certificate(x) for x in PEM.findall(data)]


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def atomic(path, content):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(path.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(content if isinstance(content, bytes) else content.encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def json_write(path, value):
    atomic(path, json.dumps(value, ensure_ascii=False, indent=2))


def validate_bundle(entry, ca_file, openssl='openssl', min_days=7):
    paths = {name: Path(entry[name]) for name in ('certificate', 'private_key', 'fullchain')}
    # Read once. All subsequent validation/import uses this immutable snapshot.
    raw = {name: path.read_bytes() for name, path in paths.items()}
    leafs = certs(raw['certificate'])
    chain = certs(raw['fullchain'])
    require(len(leafs) == 1 and 1 <= len(chain) <= 8, 'Invalid certificate file/chain count')
    leaf = leafs[0]
    require(fingerprint(chain[0]) == fingerprint(leaf), 'Leaf/fullchain mismatch')
    require(len({fingerprint(c) for c in chain}) == len(chain), 'Duplicate chain certificate')
    now = dt.datetime.now(dt.timezone.utc)
    require(leaf.not_valid_before_utc <= now, 'Certificate is not valid yet')
    require(leaf.not_valid_after_utc > now + dt.timedelta(days=min_days), 'Certificate expires too soon')
    actual = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    require(set(actual) == set(entry['domains']), 'Certificate DNS SAN does not match the configured router')
    require(not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca, 'Server certificate is a CA')
    eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    require(ExtendedKeyUsageOID.SERVER_AUTH in eku, 'Missing TLS server authentication EKU')
    key = serialization.load_pem_private_key(raw['private_key'], password=None)
    require(isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 2048, 'H3C adapter requires RSA >=2048')
    encode = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    require(encode(key.public_key()) == encode(leaf.public_key()), 'Certificate/private key mismatch')
    for child, issuer in zip(chain, chain[1:]):
        child.verify_directly_issued_by(issuer)
    root = None
    for candidate in certs(Path(ca_file).read_bytes()):
        try:
            chain[-1].verify_directly_issued_by(candidate)
            candidate.verify_directly_issued_by(candidate)
            root = candidate
            break
        except (ValueError, TypeError, InvalidSignature):
            # InvalidSignature and nonmatching issuers are expected while searching.
            continue
    require(root is not None, 'No trusted root in the configured system bundle')
    for issuer in chain[1:]+[root]:
        require(issuer.not_valid_after_utc > now + dt.timedelta(days=min_days), 'CA certificate expires too soon; obtain a replacement chain')
    with tempfile.TemporaryDirectory(prefix='h3c-cert-check-') as td:
        leaf_path, chain_path = Path(td)/'leaf.pem', Path(td)/'chain.pem'
        leaf_path.write_bytes(pem(leaf))
        chain_path.write_bytes(b''.join(pem(c) for c in chain[1:]))
        for name in entry['domains']:
            args = [openssl, 'verify', '-purpose', 'sslserver', '-verify_hostname', name, '-CAfile', str(ca_file)]
            if len(chain) > 1:
                args += ['-untrusted', str(chain_path)]
            proc = subprocess.run(args+[str(leaf_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
            require(proc.returncode == 0, 'Public chain, validity, or hostname verification failed')
    return {'leaf':leaf, 'chain':chain, 'root':root, 'key':key, 'raw':raw, 'sha256':fingerprint(leaf)}


def config_body(text):
    lines = text.replace('\r', '').replace('\x00', '').splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.strip() == '#')
        end = next(i for i in range(start, len(lines)) if lines[i].strip() == 'return')
    except StopIteration:
        raise GuardError('Device configuration output is incomplete')
    return '\n'.join(line.rstrip() for line in lines[start:end+1])+'\n'


def no_sessions(text):
    # Fail closed: only the empirically observed empty-session output is accepted.
    lines = [x.strip() for x in text.replace('\r','').splitlines() if x.strip()]
    return bool(lines) and all(x == 'display sslvpn session' or re.fullmatch(r'<[^<>]+>', x) for x in lines)


def target_gateway(entry=None):
    return (entry or {}).get('gateway', 'UNIT_GW')


def manages_https(entry=None):
    return (entry or {}).get('manage_https', True)


def tls_ports(entry):
    port = entry.get('vpn_port', 11443)
    return [443, port] if manages_https(entry) else [port]


def target_signature(entry):
    fields = {key: entry.get(key) for key in ('host', 'domains', 'gateway', 'vpn_port', 'manage_https', 'certificate', 'fullchain', 'private_key')}
    if entry.get('adapter') == 'comware-sslvpn-v1':
        fields.update({key: entry.get(key) for key in ('adapter', 'adapter_reviewed', 'username', 'password', 'host_key', 'acme_config')})
    return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def validate_target(target, entry):
    require(isinstance(target, str) and TARGET_ID.fullmatch(target) and target != 'all', 'Invalid deployment target id')
    require(isinstance(entry, dict), 'Invalid deployment target configuration')
    if 'gateway' not in entry:
        require(target in ALLOWED and entry['host'] == ALLOWED[target][0] and entry['domains'] == ALLOWED[target][1], 'Unexpected legacy deployment target/domains')
        return
    if 'adapter' not in entry:
        require(target in TARGETS, 'Unknown legacy deployment target; select an explicit adapter')
        router, gateway, port, web, domains = TARGETS[target]
        require(entry['host'] == ALLOWED[router][0] and entry['domains'] == domains and
                entry['gateway'] == gateway and entry.get('vpn_port') == port and
                entry.get('manage_https') is web, 'Unexpected legacy deployment target/gateway/domains')
        return

    # A constrained adapter profile, not an arbitrary H3C command editor.
    # New targets remain opt-in and require explicit acceptance before contact.
    require(entry.get('adapter') == 'comware-sslvpn-v1', 'Unsupported H3C adapter')
    require(entry.get('adapter_reviewed') is True,
            'The Comware adapter has not been reviewed for this target')
    host = entry.get('host')
    require(isinstance(host, str) and 1 <= len(host) <= 253, 'Invalid router host')
    try:
        address = ipaddress.ip_address(host)
        require(not (address.is_unspecified or address.is_multicast), 'Invalid router address')
    except ValueError:
        require(bool(DOMAIN.fullmatch(host.lower())), 'Router host must be an IP address or DNS name')
    require(isinstance(entry.get('username'), str) and re.fullmatch(r'[A-Za-z0-9_.@-]{1,64}', entry['username']), 'Invalid SSH username')
    require(isinstance(entry.get('password'), str) and 1 <= len(entry['password']) <= 256 and not entry['password'].startswith('REPLACE_') and '\n' not in entry['password'] and '\r' not in entry['password'], 'Router password is not configured')
    pin = entry.get('host_key')
    require(isinstance(pin, dict) and pin.get('type') in ('ssh-rsa', 'ssh-ed25519', 'ecdsa-sha2-nistp256'), 'Unsupported pinned SSH host-key type')
    require(isinstance(pin.get('base64'),str) and not pin['base64'].startswith('REPLACE_'),'A verified SSH host-key pin is required')
    try:
        pinned_key = base64.b64decode(pin.get('base64', ''), validate=True)
    except (ValueError, TypeError):
        pinned_key = b''
    require(16 <= len(pinned_key) <= 4096, 'A verified SSH host-key pin is required')
    domains = entry.get('domains')
    require(isinstance(domains, list) and 1 <= len(domains) <= 8 and
            all(isinstance(x, str) and DOMAIN.fullmatch(x) for x in domains) and len(set(domains)) == len(domains),
            'One to eight unique, lowercase DNS domains are required')
    require(isinstance(entry.get('gateway'), str) and SAFE.fullmatch(entry['gateway']), 'Invalid SSL-VPN gateway name')
    port = entry.get('vpn_port')
    require(type(port) is int and 1 <= port <= 65535, 'Invalid SSL-VPN port')
    require(type(entry.get('manage_https')) is bool, 'manage_https must be explicitly true or false')
    for key in ('certificate', 'fullchain', 'private_key'):
        value = entry.get(key)
        require(isinstance(value, str) and value.startswith('/etc/ssl/acme/') and '..' not in Path(value).parts and '\n' not in value,
                'Certificate paths must remain under /etc/ssl/acme')
    acme_config = entry.get('acme_config')
    if acme_config is not None:
        require(isinstance(acme_config, str) and acme_config.startswith('/etc/acme/') and '..' not in Path(acme_config).parts and '\n' not in acme_config,
                'ACME configuration path must remain under /etc/acme')


def bindings(config, entry=None):
    match = re.search(r'(?im)^sslvpn gateway '+re.escape(target_gateway(entry))+r'\n((?: .+\n)*)', config)
    require(match is not None and re.search(r'^ service enable$', match[1], re.M), 'Expected VPN gateway is not enabled')
    if entry and 'vpn_port' in entry:
        require(re.search(r'^ ip address 0\.0\.0\.0 port '+str(entry['vpn_port'])+r'$', match[1], re.M), 'Unexpected VPN listener address/port')
    vpn = re.search(r'^ ssl server-policy (\S+)$', match[1], re.M|re.I)
    web = re.search(r'^ ip https ssl-server-policy (\S+)$', config, re.M|re.I)
    if manages_https(entry):
        require(re.search(r'^ ip https enable$', config, re.M), 'HTTPS is not enabled')
    result = {'vpn':vpn[1] if vpn else None, 'web':web[1] if web and manages_https(entry) else None, 'http':bool(re.search(r'^ ip http enable$',config,re.M))}
    for value in (result['vpn'], result['web']):
        require(value is None or SAFE.fullmatch(value), 'Unsupported policy name')
    return result


def names_for(router, sha):
    require(isinstance(router, str) and TARGET_ID.fullmatch(router), 'Invalid deployment target id')
    suffix = sha[:16]
    return {'domain':f'ua-{router}-{suffix}', 'key':f'uk-{router}-{suffix}', 'vpn':f'ut-{router}-{suffix}', 'web':f'uw-{router}-{suffix}'}


def protected_config(config, names, entry=None):
    owned = [('pki domain',names['domain']),('ssl server-policy',names['vpn'])]
    if manages_https(entry):
        owned.append(('ssl server-policy',names['web']))
    for kind, name in owned:
        config = re.sub(r'(?im)^'+kind+' '+re.escape(name)+r'\n(?: .+\n)*#\n', '', config)
    if manages_https(entry):
        config = re.sub(r'(?im)^ ip https ssl-server-policy \S+\n', '', config)
    def strip_gateway(m):
        return re.sub(r'(?im)^ ssl server-policy \S+\n','',m[0])
    return re.sub(r'(?im)^sslvpn gateway '+re.escape(target_gateway(entry))+r'\n(?: .+\n)*',strip_gateway,config)


def tls_fingerprint(host, port, name, ca_file=None):
    if ca_file:
        ctx = ssl.create_default_context(cafile=ca_file)
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host,port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=name) as stream:
            return hashlib.sha256(stream.getpeercert(binary_form=True)).hexdigest()


class RouterCLI:
    def __init__(self, entry):
        import paramiko
        self.entry = entry
        self.client = paramiko.SSHClient()
        key_types = {'ssh-rsa':paramiko.RSAKey,'ssh-ed25519':paramiko.Ed25519Key,'ecdsa-sha2-nistp256':paramiko.ECDSAKey}
        pin = entry['host_key']
        key = key_types[pin['type']](data=base64.b64decode(pin['base64'],validate=True))
        self.client.get_host_keys().add(entry['host'],pin['type'],key)
        self.client.set_missing_host_key_policy(paramiko.RejectPolicy())
        self.client.connect(entry['host'],username=entry['username'],password=entry['password'],allow_agent=False,look_for_keys=False,timeout=10,auth_timeout=15)
        self.ch = self.client.invoke_shell(term='vt100',width=220,height=100)
        self.receive()
        self.run('screen-length disable')

    def close(self):
        self.client.close()

    def receive(self, patterns=None, timeout=45):
        patterns = patterns or [('done',PROMPT)]
        data = bytearray()
        deadline = time.monotonic()+timeout
        while time.monotonic() < deadline:
            if self.ch.recv_ready():
                data.extend(self.ch.recv(65536))
                require(len(data)<2_000_000,'Unexpected SSH response size')
                text = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',data.decode('utf8','replace')).replace('\r','').replace('\x00','')
                text = re.sub(r'.\x08','',text)
                for label, pattern in patterns:
                    if pattern.search(text):
                        return label,text
            elif self.ch.closed:
                break
            else:
                time.sleep(.03)
        raise GuardError('SSH dialogue incomplete; no automatic command replay')

    def run(self, cmd, allow_error=False):
        require('\n' not in cmd and '\r' not in cmd,'Invalid command boundary')
        self.ch.sendall(cmd+'\n')
        _,text = self.receive()
        if not allow_error and ERROR.search(text):
            atomic('/tmp/unit-h3c-command-error.txt',text)
            raise GuardError('Device command rejected: '+cmd)
        return text

    def existing_ca(self, config):
        known = set()
        self.run('system-view')
        try:
            for domain in re.findall(r'(?im)^pki domain (\S+)\s*$',config):
                require(SAFE.fullmatch(domain),'Unsupported existing PKI domain name')
                text = self.run('pki export domain '+domain+' pem ca',allow_error=True)
                known.update(fingerprint(c) for c in certs(text.encode()))
        finally:
            self.run('return')
        return known

    def export_certificates(self, domain, kind):
        require(SAFE.fullmatch(domain) and kind in ('ca','local'), 'Invalid certificate export')
        self.run('system-view')
        try:
            return certs(self.run('pki export domain '+domain+' pem '+kind,allow_error=True).encode())
        finally:
            self.run('return')

    def confirmed_remove(self, command, question):
        self.ch.sendall(command+'\n')
        label,text=self.receive([('confirm',re.compile(question+r'\s*\[Y/N\]\s*:',re.I)),('done',PROMPT)])
        if label=='confirm':
            self.ch.sendall('y\n')
            _,text=self.receive()
        require(not ERROR.search(text), 'Certificate cleanup command rejected')

    def remove_domain(self, domain):
        require(SAFE.fullmatch(domain), 'Invalid cleanup domain')
        self.confirmed_remove('undo pki domain '+domain,r'Confirm to delete the CA certificates\?')

    def remove_key(self, key):
        require(re.fullmatch(r'uk-[a-z][a-z0-9_-]{0,7}-[0-9a-f]{16}|unit-r2-vpn-20261207',key), 'Refuse to delete an unowned or default SSH key')
        self.confirmed_remove('public-key local destroy rsa name '+key,r'Confirm to destroy the key pair\?')
        require(not re.search(r'(?im)^\s*Key name\s*:',self.run('display public-key local rsa public name '+key)), 'Old private key still exists')

    def import_certificate(self, bundle, names, existing_ca):
        commands = ['system-view','pki domain '+names['domain'],'usage ssl-server','revocation-check method crl none',
                    'root-certificate fingerprint sha1 '+bundle['root'].fingerprint(hashes.SHA1()).hex(),'quit']
        for command in commands:
            self.run(command)
        secret = secrets.token_hex(24)
        encrypted = bundle['key'].private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.TraditionalOpenSSL,serialization.BestAvailableEncryption(secret.encode()))
        issuer_list = bundle['chain'][1:]
        if fingerprint(bundle['root']) not in {fingerprint(c) for c in issuer_list}:
            issuer_list = issuer_list+[bundle['root']]
        # Embed the complete issuer chain in each new domain. A synthetic on-device
        # test verified duplicate CA imports and deletion of the older domain.
        # This removes the new leaf's dependency on an older managed domain.
        payload = encrypted+pem(bundle['leaf'])+b''.join(pem(c) for c in issuer_list)
        self.ch.sendall('pki import domain '+names['domain']+' pem local\n')
        self.receive([('paste',re.compile(r'Ctrl\+C on a line by itself',re.I))])
        for line in payload.splitlines(keepends=True):
            self.ch.sendall(line)
            time.sleep(.015)
        self.ch.sendall(b'\x03')
        patterns = [('overwrite',re.compile('overwrite',re.I)),
                    ('trust',re.compile(r'Do you.*(?:accept|trust)|Is.*fingerprint.*correct',re.I)),
                    ('password',re.compile(r'(?:challenge password|input (?:the )?password)\s*:',re.I)),
                    ('key',re.compile(r'Please enter the key pair name.*(?:\]:|name:)\s*$',re.I|re.S)),
                    ('done',PROMPT)]
        seen = set()
        for _ in range(8):
            label,text = self.receive(patterns)
            if label in ('overwrite','trust'):
                self.ch.sendall('n\n')
                raise GuardError('Unexpected certificate replacement/trust prompt refused')
            if label == 'done':
                tail = text.rsplit('-----END CERTIFICATE-----',1)[-1]
                require(not re.search(r'failed|error|invalid|incorrect|unable',tail,re.I),'Certificate import rejected')
                self.run('return')
                return
            require(label not in seen,'Repeated certificate import prompt')
            seen.add(label)
            self.ch.sendall((secret if label=='password' else names['key'])+'\n')
        raise GuardError('Unexpected certificate import dialogue')

    def create_policies(self,names):
        self.run('system-view')
        policies = [names['vpn']] + ([names['web']] if manages_https(self.entry) else [])
        for name in policies:
            for cmd in ['ssl server-policy '+name,'pki-domain '+names['domain'],'certificate-chain-sending enable','version ssl3.0 tls1.0 tls1.1 disable','quit']:
                self.run(cmd)
        self.run('return')

    def bind(self, policies):
        # Comware rejects return when already in user view. Either outcome must
        # leave the same verified user prompt before changing any binding.
        text=self.run('return',allow_error=True)
        require(re.search(r'(?:^|\n)<[^<>\r\n]{1,110}>\s*$',text),'Cannot establish user view for binding')
        self.run('system-view')
        for cmd in ['sslvpn gateway '+target_gateway(self.entry),'undo service enable',
                    'ssl server-policy '+policies['vpn'] if policies['vpn'] else 'undo ssl server-policy',
                    'service enable','quit']:
            self.run(cmd)
        if not manages_https(self.entry):
            self.run('return')
            return
        if policies['http']:
            self.run('undo ip http enable')
        self.run('undo ip https enable')
        self.run('ip https ssl-server-policy '+policies['web'] if policies['web'] else 'undo ip https ssl-server-policy')
        if policies['http']:
            self.enable_web('http')
        self.enable_web('https')
        self.run('return')

    def enable_web(self,protocol):
        require(protocol in ('http','https'),'Unexpected web protocol')
        for attempt in range(3):
            # The first enable can return a transient failure while old sockets
            # close. Read actual state before deciding whether a retry is needed.
            self.run('ip '+protocol+' enable',allow_error=True)
            state=self.run('display ip '+protocol)
            if 'Operation status : Enabled' in state:return
            require('Operation status : Disabled' in state,'Unrecognized web server state')
            time.sleep(1)
        raise GuardError('Web server did not enable: '+protocol)


def verify_live(entry,bundle,ca_file):
    for port in tls_ports(entry):
        for name in entry['domains']:
            require(tls_fingerprint(entry['host'],port,name,ca_file)==bundle['sha256'],'Live TLS certificate differs from the desired certificate')


def named_block(config, kind, name):
    match=re.search(r'(?m)^'+re.escape(kind+' '+name)+r'\n(?: .+\n)*#\n',config)
    return match[0] if match else ''


def has_reference(config, name):
    return bool(re.search(r'(?<![A-Za-z0-9_-])'+re.escape(name)+r'(?![A-Za-z0-9_-])',config,re.I))


def cleanup_candidates(config, router, active, legacy=False):
    """Build only unreferenced, owned objects; never infer ownership from age."""
    require(isinstance(router, str) and TARGET_ID.fullmatch(router), 'Invalid cleanup target id')
    candidates=[];retained=[]
    for domain in re.findall(r'(?m)^pki domain (ua-'+re.escape(router)+r'-[0-9a-f]{16})$',config):
        if domain!=active['domain']:candidates.append(names_for(router,domain.rsplit('-',1)[1]))
    if router=='r2' and legacy and named_block(config,'pki domain','unit-r2-vpn'):
        candidates.append({'domain':'unit-r2-vpn','key':'unit-r2-vpn-20261207','vpn':'unit-r2-tls','web':'unit-r2-web'})
    safe=[]
    for names in candidates:
        domain=names['domain'];block=named_block(config,'pki domain',domain);remaining=config
        policies=[];blocked=False
        for label in ('vpn','web'):
            policy=names[label];pb=named_block(remaining,'ssl server-policy',policy)
            if pb:
                if has_reference(remaining.replace(pb,''),policy) or ' pki-domain '+domain+'\n' not in pb:
                    blocked=True;break
                remaining=remaining.replace(pb,'');policies.append(policy)
        if blocked or has_reference(remaining.replace(block,''),domain) or has_reference(remaining.replace(block,''),names['key']):
            retained.append({'domain':domain,'reason':'still-referenced'});continue
        keys=re.findall(r'^ public-key rsa general name (\S+)(?: length \d+)?$',block,re.M)
        if keys and keys!=[names['key']]:
            retained.append({'domain':domain,'reason':'unexpected-key-binding'});continue
        safe.append({'names':names,'policies':policies,'has_key':bool(keys)})
    return safe,retained


def cleanup_committed(router, entry, bundle, settings, cli, status):
    """Cleanup is a second transaction, only after verified saved activation.

    A cleanup failure must never roll back to a certificate already removed.
    Preserve a journal; unexpected partial changes require operator review.
    """
    state_dir=Path(settings['state_dir'])/router
    result={'checked_at':timestamp(),'state':'checking','deleted_domains':[],'retained':[],'save_commands':0}
    mutated=False
    try:
        before=config_body(cli.run('display current-configuration'))
        require(before==config_body(cli.run('display saved-configuration')),'Unsaved config before cleanup')
        active=names_for(router,bundle['sha256'])
        live=bindings(before,entry)
        require(live['vpn']==active['vpn'] and (not manages_https(entry) or live['web']==active['web']),'Cleanup requires the verified active TLS policies')
        verify_live(entry,bundle,settings['ca_bundle'])
        plans,retained=cleanup_candidates(before,router,active,settings.get('cleanup_legacy_r2',False))
        result['retained']=retained
        if plans:
            ppp=cli.run('display pppoe-client session summary')
            domains=re.findall(r'(?m)^pki domain (\S+)$',before)
            inventory={d:cli.export_certificates(d,'ca') for d in domains}
            available={fingerprint(c) for c in bundle['chain'][1:]+[bundle['root']]}
            expected=before;operations=[]
            candidate_domains={p['names']['domain'] for p in plans}
            for plan in plans:
                names=plan['names'];domain=names['domain']
                others={fingerprint(c) for d,chain in inventory.items() if d not in candidate_domains for c in chain}
                needed=({fingerprint(c) for c in inventory[domain]} & others)-available
                keep_ca=bool(needed)
                local=cli.export_certificates(domain,'local')
                for policy in plan['policies']:expected=expected.replace(named_block(expected,'ssl server-policy',policy),'')
                old=named_block(expected,'pki domain',domain)
                expected=expected.replace(old,re.sub(r'(?m)^ public-key .+\n','',old) if keep_ca else '')
                if keep_ca and not local and not plan['has_key'] and not plan['policies']:
                    result['retained'].append({'domain':domain,'reason':'CA-only-used-by-another-domain'});continue
                operations.append(dict(plan,keep_ca=keep_ca,has_local=bool(local)))
            if operations:
                # Store exact config and public CA evidence before destructive work.
                atomic(state_dir/'cleanup-before.cfg',before)
                json_write(state_dir/'cleanup-journal.json',{'state':'in-progress','sha256':bundle['sha256'],'operations':operations,'expected_config':expected})
                for domain,chain in inventory.items():atomic(state_dir/'cleanup-ca'/(domain+'.pem'),b''.join(pem(c) for c in chain))
                require(before==config_body(cli.run('display current-configuration')),'Config changed before cleanup')
                status['requires_review']=True
                status['cleanup_pending']=True
                status['cleanup']={'state':'in-progress','checked_at':timestamp()}
                json_write(state_dir/'status.json',status)
                mutated=True
                for plan in operations:
                    names=plan['names'];domain=names['domain'];cli.run('system-view')
                    for policy in plan['policies']:cli.run('undo ssl server-policy '+policy)
                    if plan['keep_ca']:
                        if plan['has_local']:cli.run('pki delete-certificate domain '+domain+' local')
                        if plan['has_key']:
                            cli.run('pki domain '+domain);cli.run('undo public-key');cli.run('quit')
                        result['retained'].append({'domain':domain,'reason':'CA-only-used-by-another-domain'})
                    else:
                        cli.remove_domain(domain);result['deleted_domains'].append(domain)
                    if plan['has_key']:cli.remove_key(names['key'])
                    cli.run('return')
                require(config_body(cli.run('display current-configuration'))==expected,'Unexpected configuration change during cleanup')
                for domain,chain in inventory.items():
                    if domain not in result['deleted_domains']:
                        require({fingerprint(c) for c in cli.export_certificates(domain,'ca')}=={fingerprint(c) for c in chain},'Remaining CA chain changed during cleanup')
                for plan in operations:
                    if plan['keep_ca']:require(not cli.export_certificates(plan['names']['domain'],'local'),'Old server certificate still exists')
                verify_live(entry,bundle,settings['ca_bundle'])
                require('Operation state: Up' in cli.run('display sslvpn gateway name '+target_gateway(entry)),'VPN gateway changed during cleanup')
                require(ppp==cli.run('display pppoe-client session summary'),'PPPoE changed during cleanup')
                cli.run('save safely force');result['save_commands']=1
                require(expected==config_body(cli.run('display saved-configuration')),'Cleanup saved config mismatch')
                json_write(state_dir/'cleanup-journal.json',{'state':'complete','sha256':bundle['sha256'],'result':result})
        result['state']='clean'
        status['cleanup_version']=2;status['cleanup_pending']=False;status['requires_review']=False
    except Exception as exc:
        result.update(state='requires-review' if mutated else 'deferred',error_type=type(exc).__name__)
        if isinstance(exc,GuardError):result['reason']=str(exc)
        status['cleanup_pending']=True
        if mutated:status['requires_review']=True
    status['cleanup']=result
    json_write(state_dir/'status.json',status)
    return result


def deploy(router, entry, bundle, settings, cli_factory=RouterCLI):
    state_dir = Path(settings['state_dir'])/router
    state_path = state_dir/'status.json'
    names = names_for(router,bundle['sha256'])
    status = {'router':router,'sha256':bundle['sha256'],'target_signature':target_signature(entry),'gateway':target_gateway(entry),'vpn_port':entry.get('vpn_port',11443),'checked_at':timestamp(),'state':'checking','names':names,
              'ca_certificates':[{'subject':c.subject.rfc4514_string(),'sha256':fingerprint(c),'expires':c.not_valid_after_utc.isoformat()} for c in bundle['chain'][1:]+[bundle['root']]]}
    def record(state):
        status['state']=state
        status['updated_at']=timestamp()
        json_write(state_path,status)
    if state_path.exists():
        prior=json.loads(state_path.read_text())
        require(not prior.get('requires_review'), 'Earlier incomplete deployment requires inspection')
    cli = cli_factory(entry)
    mutated = False
    switched = False
    committed = False
    old = None
    before = None
    ppp = None
    old_tls = None
    try:
        before = config_body(cli.run('display current-configuration'))
        saved = config_body(cli.run('display saved-configuration'))
        require(before==saved,'Existing unsaved device changes; deployment deferred')
        ppp = cli.run('display pppoe-client session summary')
        old=bindings(before,entry)
        old_tls={port:tls_fingerprint(entry['host'],port,entry['domains'][0]) for port in tls_ports(entry)}
        if all(value==bundle['sha256'] for value in old_tls.values()):
            verify_live(entry,bundle,settings['ca_bundle'])
            status['expires']=bundle['leaf'].not_valid_after_utc.isoformat()
            status['requires_review']=False
            record('unchanged')
            if not (state_dir/'last-deployed.json').exists():json_write(state_dir/'last-deployed.json',status)
            committed=True
            cleanup_committed(router,entry,bundle,settings,cli,status)
            return status
        if not no_sessions(cli.run('display sslvpn session')):
            record('deferred-active-vpn-sessions')
            raise Deferred('VPN sessions present or unrecognized session output')
        require(all(not re.search(r'(?im)^(?:pki domain|ssl server-policy) '+re.escape(name)+r'\s*$',before) for name in names.values()),'Certificate staging object already exists; manual inspection required')
        backup=state_dir/'versions'/bundle['sha256']
        atomic(backup/'before.cfg',before)
        json_write(backup/'before-state.json',{'bindings':old,'tls_sha256':old_tls,'pppoe':ppp})
        for name,data in bundle['raw'].items():
            atomic(backup/(name+'.pem'),data)
        known_ca=cli.existing_ca(before)
        # Set the journal before any mutation so a crash cannot be retried blindly.
        status['requires_review']=True
        record('staging')
        mutated=True
        cli.import_certificate(bundle,names,known_ca)
        cli.create_policies(names)
        info=cli.run('display pki certificate domain '+names['domain']+' local')
        require(entry['domains'][0].lower() in info.lower(),'Imported certificate readback is unexpected')
        atomic(backup/'certificate-readback.txt',info)
        staged=config_body(cli.run('display current-configuration'))
        require(protected_config(before,names,entry)==protected_config(staged,names,entry),'Unexpected change while staging certificate')
        require(ppp==cli.run('display pppoe-client session summary'),'PPPoE changed while staging')
        if not no_sessions(cli.run('display sslvpn session')):
            record('staged-requires-review-active-vpn')
            raise Deferred('A VPN session appeared; staged objects kept inactive for review')
        record('switching')
        switched=True
        cli.bind({'vpn':names['vpn'],'web':names['web'],'http':old['http']})
        verify_live(entry,bundle,settings['ca_bundle'])
        require('Operation state: Up' in cli.run('display sslvpn gateway name '+target_gateway(entry)),'VPN gateway is not up')
        after=config_body(cli.run('display current-configuration'))
        require(protected_config(before,names,entry)==protected_config(after,names,entry),'Unexpected configuration changed')
        require(ppp==cli.run('display pppoe-client session summary'),'PPPoE session changed')
        record('verified-saving')
        cli.run('save safely force')
        require(after==config_body(cli.run('display saved-configuration')),'Saved config differs from verified running config')
        atomic(backup/'after.cfg',after)
        status['requires_review']=False
        status['expires']=bundle['leaf'].not_valid_after_utc.isoformat()
        status['pppoe_unchanged']=True
        record('deployed-and-saved')
        json_write(state_dir/'last-deployed.json',status)
        committed=True
        cleanup_committed(router,entry,bundle,settings,cli,status)
        return status
    except Exception as exc:
        # Do not include device transcripts, import secrets or private keys in logs.
        status['error_type']=type(exc).__name__
        status['requires_review']=mutated
        if committed:
            # Never rebind an old domain after committed cleanup may have deleted it.
            status['requires_review']=True
            record('active-new-certificate-cleanup-requires-review')
        elif switched:
            try:
                cli.bind(old)
                for port,expected in old_tls.items():
                    require(tls_fingerprint(entry['host'],port,entry['domains'][0])==expected,'Rollback TLS mismatch')
                restored=config_body(cli.run('display current-configuration'))
                require(protected_config(before,names,entry)==protected_config(restored,names,entry),'Rollback changed protected configuration')
                require(ppp==cli.run('display pppoe-client session summary'),'Rollback PPPoE mismatch')
                cli.run('save safely force')
                require(restored==config_body(cli.run('display saved-configuration')),'Rollback saved config mismatch')
                record('old-bindings-restored-staged-objects-require-review')
            except Exception:
                record('rollback-requires-operator')
        elif mutated:
            record('inactive-staging-requires-review')
        elif not isinstance(exc,Deferred):
            record('failed-before-mutation')
        raise
    finally:
        cli.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',default='/etc/h3c-acme/routers.json')
    parser.add_argument('--router',default='all',help='Configured deployment target id, or all')
    parser.add_argument('--apply',action='store_true')
    parser.add_argument('--audit',action='store_true',help='Read-only TLS and saved-configuration check')
    args=parser.parse_args()
    require(not(args.apply and args.audit),'Choose apply or audit')
    path=Path(args.config)
    settings=json.loads(path.read_text())
    require(isinstance(settings.get('routers'),dict) and len(settings['routers'])<=32,'Invalid or oversized deployment target list')
    require(args.router=='all' or (isinstance(args.router,str) and TARGET_ID.fullmatch(args.router) and args.router!='all' and args.router in settings['routers']),'Unknown deployment target')
    if args.apply:
        require(os.name=='posix' and os.geteuid()==0,'Application requires root on N1')
        require(path.stat().st_mode & 0o077 == 0,'Private router config must have mode 600')
        require(settings.get('deployment_enabled') is True,'Deployment is disabled')
        require(settings.get('reviewed_import_adapter') is True,'Public-certificate import adapter has not been accepted')
    import contextlib
    with contextlib.ExitStack() as stack:
        if args.apply:
            import fcntl
            lock=stack.enter_context(open('/var/lock/unit-h3c-acme.lock','a'))
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        failures=[]
        for router,entry in settings['routers'].items():
            if args.router not in ('all',router):
                continue
            try:
                require(isinstance(router,str) and TARGET_ID.fullmatch(router) and router!='all','Invalid deployment target id')
                configured_enabled=entry.get('enabled',router in TARGETS and 'adapter' not in entry)
                require(type(configured_enabled) is bool,'Target enabled flag must be boolean')
                if not configured_enabled:
                    if args.apply:
                        raise GuardError('Target is disabled; enable it only after a successful read-only audit')
                    if not args.audit:
                        print(json.dumps({'router':router,'state':'disabled'},ensure_ascii=False))
                        continue
                    if entry.get('adapter') and entry.get('adapter_reviewed') is not True:
                        print(json.dumps({'router':router,'state':'adapter-review-required'},ensure_ascii=False))
                        continue
                validate_target(router,entry)
                bundle=validate_bundle(entry,settings['ca_bundle'],settings.get('openssl','openssl'))
                if args.audit:
                    verify_live(entry,bundle,settings['ca_bundle'])
                    cli=RouterCLI(entry)
                    try:
                        current=config_body(cli.run('display current-configuration'))
                        require(current==config_body(cli.run('display saved-configuration')),'Running and saved configuration differ')
                        require('Operation state: Up' in cli.run('display sslvpn gateway name '+target_gateway(entry)),'VPN gateway is not up')
                        ca_status=[]
                        for domain in re.findall(r'(?m)^pki domain (\S+)$',current):
                            for issuer in cli.export_certificates(domain,'ca'):
                                ca_status.append({'domain':domain,'subject':issuer.subject.rfc4514_string(),'expires':issuer.not_valid_after_utc.isoformat(),'days_remaining':(issuer.not_valid_after_utc-dt.datetime.now(dt.timezone.utc)).days})
                    finally:cli.close()
                    result={'router':router,'state':'audit-ok','sha256':bundle['sha256'],'tls_ports':tls_ports(entry),'gateway':target_gateway(entry),'domains':entry['domains'],'running_equals_saved':True,'save_commands':0,'ca_certificates':ca_status,'ca_warnings':[c for c in ca_status if c['days_remaining']<=45]}
                elif args.apply:
                    result=deploy(router,entry,bundle,settings)
                    if result.get('cleanup_pending') or result.get('requires_review'):failures.append(router)
                else:
                    result={'router':router,'sha256':bundle['sha256'],'domains':entry['domains'],'state':'validated-offline-no-device-access','expires':bundle['leaf'].not_valid_after_utc.isoformat()}
                print(json.dumps(result,ensure_ascii=False))
            except Exception as exc:
                failures.append(router)
                result={'router':router,'state':'deferred' if isinstance(exc,Deferred) else 'failed','error_type':type(exc).__name__}
                if isinstance(exc,GuardError):result['reason']=str(exc)
                print(json.dumps(result,ensure_ascii=False))
        return 1 if failures else 0


if __name__=='__main__':
    try:
        raise SystemExit(main())
    except GuardError as error:
        print(json.dumps({'state':'refused','reason':str(error)},ensure_ascii=False))
        raise SystemExit(1)
