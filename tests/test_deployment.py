"""Offline safety tests: no network access and no device mutations."""
import copy
import datetime as dt
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID,NameOID

HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('deployment',HERE.parent/'packages/luci-app-h3c-acme/root/usr/libexec/unit-h3c-acme.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
BASE='''#
 version 7.1.064
#
sysname UNIT-R2
#
pki domain unit-r2-vpn
 usage ssl-server
#
ssl server-policy unit-r2-tls
 pki-domain unit-r2-vpn
#
ssl server-policy unit-r2-web
 pki-domain unit-r2-vpn
#
ip http enable
 ip http enable
 ip https ssl-server-policy UNIT-R2-WEB
 ip https enable
#
sslvpn gateway UNIT_GW
 ip address 0.0.0.0 port 11443
 ssl server-policy UNIT-R2-TLS
 service enable
#
interface Dialer3
 dialer-group 3
#
return
'''
EMPTY='display sslvpn session\n<UNIT-R2>'
PPP='display pppoe-client session summary\n3 51468 GE0/0 VA0 SESSION\n<UNIT-R2>'


class FakeCLI:
    def __init__(self,entry,active=False,race=False,unsaved=False,foreign=False):
        self.config=BASE
        self.saved=BASE+' ' if unsaved else BASE
        self.active=active;self.race=race;self.foreign=foreign
        self.session_checks=0;self.mutations=[];self.live='old';self.closed=False
    def run(self,cmd,allow_error=False):
        if cmd=='display current-configuration':return self.config
        if cmd=='display saved-configuration':return self.saved
        if cmd=='display pppoe-client session summary':return PPP
        if cmd=='display sslvpn session':
            self.session_checks+=1
            return 'Username: bridge\nTotal users: 1\n<UNIT-R2>' if self.active or self.race and self.session_checks>1 else EMPTY
        if cmd.startswith('display pki certificate'):return 'vpn3.zjbridgegroup.com'
        if cmd.startswith('display sslvpn gateway'):return 'Operation state: Up'
        if cmd=='save safely force':self.saved=self.config;self.mutations.append('save');return '<UNIT-R2>'
        raise AssertionError('Unexpected command '+cmd)
    def close(self):self.closed=True
    def existing_ca(self,config):return set()
    def import_certificate(self,bundle,names,existing):
        self.mutations.append('import')
        self.config=self.config.replace('return\n',f"pki domain {names['domain']}\n usage ssl-server\n#\nreturn\n")
    def create_policies(self,names):
        self.mutations.append('policies')
        for name in (names['vpn'],names['web']):
            self.config=self.config.replace('return\n',f"ssl server-policy {name}\n pki-domain {names['domain']}\n#\nreturn\n")
        if self.foreign:self.config=self.config.replace(' dialer-group 3',' dialer-group 2')
    def bind(self,policies):
        self.mutations.append('bind:'+policies['vpn'])
        import re
        self.config=re.sub(r'(?m)^ ssl server-policy \S+', ' ssl server-policy '+policies['vpn'],self.config)
        self.config=re.sub(r'(?m)^ ip https ssl-server-policy \S+', ' ip https ssl-server-policy '+policies['web'],self.config)
        self.live='new' if policies['vpn'].startswith('ut-') else 'old'


def make_fixture(directory):
    now=dt.datetime.now(dt.timezone.utc)
    root_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    root_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Offline test root')])
    root=(x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name).public_key(root_key.public_key()).serial_number(1)
          .not_valid_before(now-dt.timedelta(days=1)).not_valid_after(now+dt.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True,path_length=1),critical=True)
          .sign(root_key,hashes.SHA256()))
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    names=m.ALLOWED['r2'][1]
    leaf=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,names[0])])).issuer_name(root_name)
          .public_key(key.public_key()).serial_number(2).not_valid_before(now-dt.timedelta(hours=1)).not_valid_after(now+dt.timedelta(days=90))
          .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
          .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]),critical=False)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False).sign(root_key,hashes.SHA256()))
    entry={'host':'192.168.18.2','domains':names.copy()}
    files={'certificate':m.pem(leaf),'fullchain':m.pem(leaf),'private_key':key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())}
    for name,data in files.items():
        path=directory/(name+'.pem');path.write_bytes(data);entry[name]=str(path)
    ca=directory/'ca.pem';ca.write_bytes(m.pem(root))
    bundle={'leaf':leaf,'chain':[leaf],'root':root,'key':key,'raw':files,'sha256':m.fingerprint(leaf)}
    return entry,bundle,ca


class DeploymentTests(unittest.TestCase):
    def test_h3c_nul_padded_prompt_is_recognized(self):
        class Channel:
            closed=False
            def recv_ready(self):return True
            def recv(self,n):return b'\r\n<UNIT-R2>\x00\x00'
        cli=object.__new__(m.RouterCLI);cli.ch=Channel()
        label,text=cli.receive(timeout=.1)
        self.assertEqual(label,'done')
        self.assertNotIn('\x00',text)
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.directory=Path(self.temp.name)
        self.entry,self.bundle,self.ca=make_fixture(self.directory)
        self.settings={'state_dir':str(self.directory/'state'),'ca_bundle':str(self.ca)}
    def run_deploy(self,fake,fail_tls=False):
        def tls(*args,**kwargs):return self.bundle['sha256'] if fake.live=='new' else 'old'
        def verify(*args):
            if fail_tls:raise m.GuardError('Injected certificate-chain failure')
        with patch.object(m,'tls_fingerprint',side_effect=tls),patch.object(m,'verify_live',side_effect=verify):
            return m.deploy('r2',self.entry,self.bundle,self.settings,cli_factory=lambda _:fake)
    def test_read_empty_sessions_fails_closed(self):
        self.assertTrue(m.no_sessions(EMPTY))
        self.assertFalse(m.no_sessions(''))
        self.assertFalse(m.no_sessions('Total users: 0\n<UNIT-R2>'))
        self.assertFalse(m.no_sessions('Username bridge\n<UNIT-R2>'))
    def test_active_session_causes_zero_mutations(self):
        fake=FakeCLI(self.entry,active=True)
        with self.assertRaises(m.Deferred):self.run_deploy(fake)
        self.assertEqual(fake.mutations,[])
        self.assertTrue(fake.closed)
    def test_unsaved_changes_cause_zero_mutations(self):
        fake=FakeCLI(self.entry);fake.saved=BASE.replace('dialer-group 3','dialer-group 1')
        with self.assertRaises(m.GuardError):self.run_deploy(fake)
        self.assertEqual(fake.mutations,[])
    def test_session_appearing_after_staging_never_switches(self):
        fake=FakeCLI(self.entry,race=True)
        with self.assertRaises(m.Deferred):self.run_deploy(fake)
        self.assertEqual(fake.mutations,['import','policies'])
        self.assertEqual(fake.live,'old')
    def test_foreign_config_change_never_switches(self):
        fake=FakeCLI(self.entry,foreign=True)
        with self.assertRaises(m.GuardError):self.run_deploy(fake)
        self.assertEqual(fake.live,'old')
        self.assertNotIn('save',fake.mutations)
    def test_verified_deployment_saves_and_is_idempotent(self):
        fake=FakeCLI(self.entry)
        result=self.run_deploy(fake)
        self.assertEqual(result['state'],'deployed-and-saved')
        self.assertEqual(fake.saved,fake.config)
        mutations=fake.mutations.copy()
        result=self.run_deploy(fake)
        self.assertEqual(result['state'],'unchanged')
        self.assertEqual(fake.mutations,mutations)
    def test_tls_failure_restores_old_binding_and_saves_rollback(self):
        fake=FakeCLI(self.entry)
        with self.assertRaises(m.GuardError):self.run_deploy(fake,fail_tls=True)
        self.assertEqual(fake.live,'old')
        self.assertEqual(m.bindings(fake.config),m.bindings(BASE))
        self.assertEqual(fake.config,fake.saved)
        status=json.loads((Path(self.settings['state_dir'])/'r2/status.json').read_text())
        self.assertTrue(status['requires_review'])
        count=len(fake.mutations)
        with self.assertRaises(m.GuardError):self.run_deploy(fake)
        self.assertEqual(len(fake.mutations),count)
    def test_key_mismatch_rejected_before_openssl(self):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        Path(self.entry['private_key']).write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        with patch.object(m.subprocess,'run') as verify:
            with self.assertRaises(m.GuardError):m.validate_bundle(self.entry,self.ca)
            verify.assert_not_called()
    def test_wrong_router_names_rejected_before_openssl(self):
        self.entry['domains']=m.ALLOWED['r1'][1]
        with patch.object(m.subprocess,'run') as verify:
            with self.assertRaises(m.GuardError):m.validate_bundle(self.entry,self.ca)
            verify.assert_not_called()
    def test_openssl_rejection_stops_certificate(self):
        with patch.object(m.subprocess,'run',return_value=type('Result',(),{'returncode':1})()):
            with self.assertRaises(m.GuardError):m.validate_bundle(self.entry,self.ca)
    def test_fixture_chain_verifies_with_local_openssl(self):
        import shutil
        openssl=shutil.which('openssl')
        if not openssl:
            candidate=Path('C:/Program Files/Git/usr/bin/openssl.exe')
            if candidate.exists():openssl=str(candidate)
        if not openssl:self.skipTest('Local OpenSSL unavailable')
        result=m.validate_bundle(self.entry,self.ca,openssl)
        self.assertEqual(result['sha256'],self.bundle['sha256'])
    def test_snapshot_config_normalization_keeps_protected_changes(self):
        names=m.names_for('r2',self.bundle['sha256'])
        fake=FakeCLI(self.entry);fake.import_certificate(self.bundle,names,set());fake.create_policies(names)
        self.assertEqual(m.protected_config(BASE,names),m.protected_config(fake.config,names))
        changed=fake.config.replace(' dialer-group 3',' dialer-group 1')
        self.assertNotEqual(m.protected_config(BASE,names),m.protected_config(changed,names))


if __name__=='__main__':unittest.main(verbosity=2)
