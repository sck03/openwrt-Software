#!/usr/bin/env python3
# LMO format derived from OpenWrt LuCI lib/lmo.c and po2lmo.c. GPL-2.0-or-later.
import ast,struct,sys
from pathlib import Path
def hash32(data):
 mask=0xffffffff;h=len(data);p=0
 def u16(i):return data[i]|data[i+1]<<8
 def signed(i):return data[i] if data[i]<128 else data[i]-256
 for n in range(len(data)//4):
  h=(h+u16(p))&mask;t=((u16(p+2)<<11)^h)&mask
  h=((h<<16)^t)&mask;p+=4;h=(h+(h>>11))&mask
 rem=len(data)&3
 if rem==3:
  h=(h+u16(p))&mask;h=(h^(h<<16))&mask;h=(h^(signed(p+2)<<18))&mask;h=(h+(h>>11))&mask
 elif rem==2:
  h=(h+u16(p))&mask;h=(h^(h<<11))&mask;h=(h+(h>>17))&mask
 elif rem==1:
  h=(h+signed(p))&mask;h=(h^(h<<10))&mask;h=(h+(h>>1))&mask
 h=(h^(h<<3))&mask;h=(h+(h>>5))&mask;h=(h^(h<<4))&mask
 h=(h+(h>>17))&mask;h=(h^(h<<25))&mask;h=(h+(h>>6))&mask
 return h
entries=[];item={};field=None
for line in (Path(sys.argv[1])).read_text(encoding='utf-8').splitlines()+['msgid ""']:
 if line.startswith('msgid '):
  if item.get('id') and item.get('str'):entries.append((item['id'],item['str']))
  item={'id':ast.literal_eval(line[6:])};field='id'
 elif line.startswith('msgstr '):item['str']=ast.literal_eval(line[7:]);field='str'
 elif line.startswith('"') and field:item[field]+=ast.literal_eval(line)
 elif line.startswith(('msgctxt ','msgid_plural ','msgstr[')):raise ValueError('Unexpected plural/context entry')
payload=bytearray();index=[]
for key,value in entries:
 data=value.encode('utf-8');index.append((hash32(key.encode()),1,len(payload),len(data)))
 payload+=data+b'\0'*((-len(data))%4)
offset=len(payload)
for row in sorted(index):payload+=struct.pack('>IIII',*row)
payload+=struct.pack('>I',offset)
lmofile=Path(sys.argv[2]);lmofile.parent.mkdir(parents=True,exist_ok=True);lmofile.write_bytes(payload)
