#!/usr/bin/env python3
"""Allow isolated ACME job locks without changing the default for other orders."""
import os
from pathlib import Path
import re
import tempfile

ORIGINAL='lock_file="$state_dir/acme-sh.lock"'
REPLACEMENT='lock_file="${ACME_LOCK_FILE:-$state_dir/acme-sh.lock}"'
CLIENT='ACME=/usr/lib/acme/client/acme.sh'
WRAPPER='ACME=/usr/libexec/unit-h3c-acme-client.sh'

def transform(source):
    updated=source
    for original,replacement in ((ORIGINAL,REPLACEMENT),(CLIENT,WRAPPER)):
        if updated.count(replacement)==1 and original not in updated:
            continue
        if updated.count(original)!=1 or replacement in updated:
            raise ValueError('Unsupported ACME hook layout; original file preserved')
        updated=updated.replace(original,replacement)
    return updated

def main():
    path=Path('/usr/lib/acme/hook')
    if path.is_symlink() or not path.is_file():
        raise SystemExit('Expected regular ACME hook file')
    raw=path.read_bytes();updated=transform(raw.decode('utf-8')).encode('utf-8')
    if updated==raw:
        print('ACME per-order lock support already installed');return
    fd,name=tempfile.mkstemp(prefix='.unit-acme-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as stream:stream.write(updated)
        os.chmod(name,path.stat().st_mode & 0o777)
        if path.read_bytes()!=raw:raise RuntimeError('ACME hook changed concurrently')
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)
    print('ACME per-order lock support installed')

if __name__=='__main__':main()
