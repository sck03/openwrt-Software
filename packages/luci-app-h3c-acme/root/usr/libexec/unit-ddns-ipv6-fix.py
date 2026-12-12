#!/usr/bin/python3
"""Repair Dynu IPv6 success matching without changing URLs or credentials."""
import argparse,json,os,tempfile
from pathlib import Path
ANSWER=r'^(good [0-9a-fA-F:]+|nochg( [0-9a-fA-F:]+)?)[[:space:]]*$'
def transform(provider):
 if not isinstance(provider,dict) or provider.get('name')!='dynu.com' or not isinstance(provider.get('ipv6'),dict) or not isinstance(provider['ipv6'].get('url'),str):raise ValueError('Unsupported Dynu provider layout')
 provider=json.loads(json.dumps(provider));provider['ipv6']['answer']=ANSWER
 return provider

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--path',type=Path,default=Path('/usr/share/ddns/custom/dynu.com.json'));args=parser.parse_args();path=args.path
 if not path.exists():print('No custom Dynu provider to repair');return
 if path.is_symlink():raise ValueError('Expected a regular Dynu provider file')
 original=path.read_bytes();data=(json.dumps(transform(json.loads(original)),indent=2)+'\n').encode()
 if json.loads(original)==json.loads(data):print('Dynu IPv6 success matching already correct');return
 fd,temp=tempfile.mkstemp(prefix='.dynu-ipv6-',dir=path.parent)
 try:
  with os.fdopen(fd,'wb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
  os.chmod(temp,path.stat().st_mode & 0o777)
  if path.read_bytes()!=original:raise RuntimeError('Dynu provider changed concurrently')
  os.replace(temp,path)
 finally:
  if os.path.exists(temp):os.unlink(temp)
 print('Dynu IPv6 success matching repaired')
if __name__=='__main__':main()
