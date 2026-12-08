#!/usr/bin/env python3
"""Limit LuCI's DDNS selector to common and already configured providers."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import tempfile

DEFAULT_PAGE = Path('/www/luci-static/resources/view/ddns/overview.js')
PROVIDERS = [
    'cloudflare.com-v4', 'dynu.com', 'aliyun.com', 'dnspod.cn',
    'oray.com', '3322.org', 'no-ip.com', 'duckdns.org',
    'dynv6.com', 'he.net', 'namecheap.com', 'afraid.org-v2-token',
]
BEGIN = '/* unit-common-ddns-providers-v1:start */'
END = '/* unit-common-ddns-providers-v1:end */'
ORIGINAL = 'Object.keys(_this.services).sort().forEach(name=>service_name.value(name));'
PATTERN = re.compile(
    r'Object\.keys\(_this\.services\)\s*\.sort\(\)\s*'
    r'\.forEach\(name\s*=>\s*service_name\.value\(name\)\);'
)

def transform(source, restore=False):
    if BEGIN in source or END in source:
        if source.count(BEGIN) != 2 or source.count(END) != 2:
            raise ValueError('Ambiguous DDNS patch markers; no changes made')
        source = re.sub(re.escape(BEGIN) + r'.*?' + re.escape(END),
                        lambda match: ORIGINAL, source, flags=re.S)
    if restore:
        return source
    if len(PATTERN.findall(source)) != 2:
        raise ValueError('Unsupported LuCI DDNS layout; no changes made')
    replacement = BEGIN + '''
(function() {
    const allowed = new Set(''' + json.dumps(PROVIDERS) + ''');
    uci.sections('ddns', 'service', section => {
        if (section.service_name) allowed.add(section.service_name);
    });
    Object.keys(_this.services).filter(name => allowed.has(name)).sort()
        .forEach(name => service_name.value(name));
})();
''' + END
    return PATTERN.sub(lambda match: replacement, source, count=2)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--page', type=Path, default=DEFAULT_PAGE)
    parser.add_argument('--restore', action='store_true', help='Restore the full provider selector')
    parser.add_argument('--check', action='store_true', help='Validate only, without writing')
    args = parser.parse_args()
    path = args.page
    if path.is_symlink() or not path.is_file():
        raise SystemExit('Expected a regular LuCI DDNS page')
    original = path.read_bytes()
    updated = transform(original.decode('utf-8'), args.restore).encode('utf-8')
    if args.check:
        print(json.dumps({'supported': True, 'would_change': updated != original}))
        return
    if updated == original:
        print('DDNS provider list already in the requested state')
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    fd, temporary = tempfile.mkstemp(prefix='.ddns-provider-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(updated)
        os.chmod(temporary, mode)
        if path.read_bytes() != original:
            raise RuntimeError('DDNS page changed concurrently; no changes made')
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    print('Full DDNS provider list restored' if args.restore else 'Common DDNS provider list applied')

if __name__ == '__main__':
    main()
