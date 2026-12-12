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
    if path.suffix == '.py' or data.startswith(b'#!/usr/bin/python3'):
        compile(data, name, 'exec')
    if path.suffix == '.js':
        subprocess.run(['node', '--check', str(path)], check=True)
    if path.suffix == '.sh' or data.startswith(b'#!/bin/sh'):
        subprocess.run(['sh', '-n', str(path)], check=True)
subprocess.run([sys.executable, '-B', '-m', 'unittest', 'discover', '-s', str(repo / 'tests'), '-v'], check=True)
subprocess.run(['node', '--test', *map(str, sorted((repo / 'tests').glob('test_*_view.cjs')))], check=True)
print('Source checks and deployment regression tests passed')
