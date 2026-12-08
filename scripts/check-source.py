#!/usr/bin/env python3
"""Checks for the actual deployment logic, source syntax and private PEM leaks."""
import json
import re
import subprocess
import sys
from pathlib import Path

repo = Path(__file__).resolve().parents[1]
tracked = subprocess.check_output(['git', 'ls-files', '-z'], cwd=repo).decode().split('\0')
for name in filter(None, tracked):
    path = repo / name
    if path.suffix == '.apk':
        continue
    data = path.read_bytes()
    if re.search(rb'(?m)^-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----', data):
        raise SystemExit('Private PEM material must not be committed: ' + name)
    if path.suffix == '.json':
        json.loads(data)
    if path.suffix == '.py':
        compile(data, name, 'exec')
    if path.suffix == '.js':
        subprocess.run(['node', '--check', str(path)], check=True)
    if path.suffix == '.sh' or data.startswith(b'#!/bin/sh'):
        subprocess.run(['sh', '-n', str(path)], check=True)
for name in ('test_deployment.py', 'test_manager.py', 'test_cleanup.py'):
    subprocess.run([sys.executable, str(repo / 'tests' / name)], check=True)
print('Source checks and deployment regression tests passed')
