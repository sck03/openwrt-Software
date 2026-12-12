"""Shared Comware target schema for the LuCI control plane and SSH worker."""
import base64
import datetime as dt
import hashlib
import ipaddress
import json
import re
from pathlib import PurePosixPath

ADAPTER = 'comware-sslvpn-v1'
TARGET_ID = re.compile(r'[a-z][a-z0-9_-]{0,7}\Z')
DOMAIN = re.compile(r'(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
POLICY_NAME = re.compile(r'[A-Za-z0-9_-]{1,31}\Z')
KEY_TYPES = ('ssh-rsa', 'ssh-ed25519', 'ecdsa-sha2-nistp256')
DEFAULT_SSH_PORT = 22
CERT_ROOT = PurePosixPath('/etc/ssl/acme')
ACME_ROOT = PurePosixPath('/etc/acme')
CERT_FIELDS = ('certificate', 'fullchain', 'private_key')
AUDIT_LIFETIME = dt.timedelta(hours=24)


def valid_target_id(target):
    return isinstance(target, str) and target != 'all' and bool(TARGET_ID.fullmatch(target))


def valid_domains(domains):
    return (isinstance(domains, list) and 1 <= len(domains) <= 8
            and all(isinstance(name, str) and DOMAIN.fullmatch(name) for name in domains)
            and len(set(domains)) == len(domains))


def port(value, name):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError(f'{name}端口须为 1–65535 的整数')
    return value


def ssh_endpoint(entry):
    host, number = entry['host'], port(entry.get('ssh_port', DEFAULT_SSH_PORT), 'SSH ')
    return host, number, host if number == DEFAULT_SSH_PORT else f'[{host}]:{number}'


def pinned_key(pin):
    if not isinstance(pin, dict) or set(pin) != {'type', 'base64'} or pin['type'] not in KEY_TYPES:
        raise ValueError('SSH 主机密钥类型无效')
    text = pin.get('base64')
    if not isinstance(text, str) or len(text) > 5500:
        raise ValueError('必须填写经人工核验的 SSH 主机公钥')
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError:
        raw = b''
    algorithm_length = int.from_bytes(raw[:4], 'big')
    algorithm = pin['type'].encode('ascii')
    if not (16 <= len(raw) <= 4096 and algorithm_length == len(algorithm)
            and raw[4:4 + algorithm_length] == algorithm and len(raw) > 4 + algorithm_length):
        raise ValueError('SSH 主机公钥格式无效，或公钥和所选算法不匹配')
    return raw


def default_cert_paths(primary):
    if not valid_domains([primary]):
        raise ValueError('请先填写有效的 ACME 首域名')
    return {'certificate': str(CERT_ROOT / f'{primary}.crt'),
            'fullchain': str(CERT_ROOT / f'{primary}.fullchain.crt'),
            'private_key': str(CERT_ROOT / f'{primary}.key'),
            'acme_config': str(ACME_ROOT / primary / f'{primary}.conf')}


def valid_path(value, root):
    if not isinstance(value, str) or len(value) > 512 or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return False
    path = PurePosixPath(value)
    return path != root and path.is_relative_to(root) and '..' not in path.parts


def validate_profile(entry, *, require_review=False):
    if not isinstance(entry, dict) or entry.get('adapter') != ADAPTER:
        raise ValueError('只支持 Comware SSL-VPN 适配器')
    if type(entry.get('adapter_reviewed')) is not bool or type(entry.get('enabled', False)) is not bool:
        raise ValueError('启用和适配器确认必须为布尔值')
    if (require_review or entry.get('enabled')) and not entry['adapter_reviewed']:
        raise ValueError('请先确认设备使用兼容的 Comware SSL-VPN 配置')
    host = entry.get('host')
    if not isinstance(host, str) or not 1 <= len(host) <= 253:
        raise ValueError('管理地址须为 IP 地址或 DNS 名称')
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not DOMAIN.fullmatch(host.lower()):
            raise ValueError('管理地址须为 IP 地址或 DNS 名称') from None
    else:
        if address.is_unspecified or address.is_multicast:
            raise ValueError('管理地址不能是未指定地址或组播地址')
    port(entry.get('ssh_port', DEFAULT_SSH_PORT), 'SSH ')
    user, password = entry.get('username'), entry.get('password')
    if not isinstance(user, str) or not re.fullmatch(r'[A-Za-z0-9_.@-]{1,64}', user):
        raise ValueError('SSH 用户名格式无效')
    if not isinstance(password, str) or not 1 <= len(password) <= 256 or password.startswith('REPLACE_') or any(ch in password for ch in '\r\n\0'):
        raise ValueError('必须配置有效的 SSH 密码')
    pinned_key(entry.get('host_key'))
    if not valid_domains(entry.get('domains')):
        raise ValueError('请填写 1–8 个不重复的小写 DNS 域名')
    gateway = entry.get('gateway')
    if not isinstance(gateway, str) or not POLICY_NAME.fullmatch(gateway):
        raise ValueError('SSL-VPN 网关名称无效')
    port(entry.get('vpn_port'), 'SSL-VPN ')
    if type(entry.get('manage_https')) is not bool:
        raise ValueError('必须明确选择是否同时管理设备 HTTPS')
    if any(not valid_path(entry.get(field), CERT_ROOT) for field in CERT_FIELDS):
        raise ValueError('证书、链和私钥文件必须位于 /etc/ssl/acme 下')
    if entry.get('acme_config') is not None and not valid_path(entry['acme_config'], ACME_ROOT):
        raise ValueError('ACME 配置文件必须位于 /etc/acme 下')
    label, provider = entry.get('label', ''), entry.get('dns_provider', '')
    if not isinstance(label, str) or len(label) > 64 or any(ord(ch) < 32 for ch in label):
        raise ValueError('显示名称长度或字符无效')
    if not isinstance(provider, str) or (provider and not re.fullmatch(r'[a-z0-9_-]{1,32}', provider)):
        raise ValueError('DNS 服务商标识无效')
    return entry


def target_signature(entry):
    # Preserve fingerprints for existing entries on SSH 22, including legacy entries.
    fields = {key: entry.get(key) for key in ('host', 'domains', 'gateway', 'vpn_port', 'manage_https', *CERT_FIELDS)}
    if entry.get('adapter') == ADAPTER:
        fields.update({key: entry.get(key) for key in ('adapter', 'adapter_reviewed', 'username', 'password', 'host_key', 'acme_config')})
        if entry.get('ssh_port', DEFAULT_SSH_PORT) != DEFAULT_SSH_PORT:
            fields['ssh_port'] = entry['ssh_port']
    return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def audit_problem(entry, record, certificate_sha256, now=None):
    if entry.get('adapter') == ADAPTER and entry.get('adapter_reviewed') is not True:
        return 'adapter-review-required'
    if not certificate_sha256:
        return 'certificate-unavailable'
    if record.get('state') != 'audit-ok':
        return 'audit-required'
    if record.get('target_signature') != target_signature(entry) or record.get('certificate_sha256') != certificate_sha256:
        return 'audit-outdated'
    try:
        stamp = dt.datetime.fromisoformat(record['checked_at'].replace('Z', '+00:00'))
        age = (now or dt.datetime.now(dt.timezone.utc)) - stamp
        if dt.timedelta() <= age <= AUDIT_LIFETIME:
            return None
    except (KeyError, ValueError, TypeError, AttributeError):
        pass
    return 'audit-expired'
