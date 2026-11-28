#!/usr/bin/env python3
"""Executed side-by-side exact-import matrix using two explicit installations."""
import argparse,hashlib,json,os,subprocess
from pathlib import Path

OLD='326c8413983080e5477c28e2039897b6c182e6c44e669e626ce7bbc22895ab67'
NEW='ddafe87bcc3af37e02f8482af84b24bd7a159f4a6b319e3688f376d442105dc8'
ENV={'PATH':'/usr/bin:/bin','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'}

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()

def main():
 p=argparse.ArgumentParser()
 for name in ['sdk','old-sdk','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();sdk=a.sdk.resolve();old=a.old_sdk.resolve();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
 before={str(s):{str(f.relative_to(s)):sha(f) for f in s.rglob('*') if f.is_file()} for s in [old,sdk]}
 assert sha(old/'library/platform/linux/1.0/host.wbl')==OLD
 assert sha(sdk/'library/platform/linux/1.0/host.wbl')==NEW
 rows=[]
 def case(name,installation,hosthash,new=False,fail=False,target='x86_64-linux-hosted',wrong=None,compiler_sdk=None,trace=False):
  root=out/name;root.mkdir();(root/'fixture.bin').write_bytes(b'\x00\xff\x80')
  imports=f'import platform/linux/1.0/host.wbl {hosthash} as system as native\n'
  body='''set to Start for
    zero = 0
    three = 3
    get call native.BufferCreate for three to buffer, status
    if status ! 0
        fail 1
    end if
'''
  if new:
   body+='''    path 16b
    base = addressAT(path)
    value = 3343204147183249766
    aDDRESS(base) = value
    destination = base + 8
    value = 7235938
    aDDRESS(destination) = value
    n = 11
    get call native.FileOpen for path, n, zero, zero to fd, status
    if status ! 0
        fail 1
    end if
    get call native.RegularFileReadAt for fd, zero, buffer, zero, three to actual, status
    if status ! 0
        fail 1
    end if
    if actual ! three
        fail 1
    end if
    get call native.ResourceClose for fd to status
'''
  body+='''    get call native.ResourceClose for buffer to status
    if status ! 0
        fail 1
    end if
    success 0
done
'''
  if wrong=='input':body=body.replace('fd, zero, buffer, zero, three to actual, status','fd, zero, buffer, zero to actual, status')
  if wrong=='result':body=body.replace('fd, zero, buffer, zero, three to actual, status','fd, zero, buffer, zero, three to actual')
  if target!='x86_64-linux-hosted':body='set to Start for\n    zero = 0\n    get call native.RegularFileReadAt for zero, zero, zero, zero, zero to actual, status\n    success 0\ndone\n'
  source=imports+body;(root/'main.wbl').write_text(source)
  mf={'schema':'wbl-project-v1','name':name,'version':'0.0.0','root':'main.wbl','module':'app','target':target,'entry':'app.Start','entryKind':'set','sources':['.'],'libraryRoots':[str(installation/'library')],'profile':'debug','output':'app','cache':{'enabled':False},'dependencies':[{'alias':'native','name':'platform.linux.host','version':'1.0','sha256':hosthash,'path':str(installation/'library/platform/linux/1.0/host.wbl')}]}
  (root/'wbl.json').write_text(json.dumps(mf,indent=2)+'\n')
  c=(compiler_sdk or installation)/'bin/wblc';cmd=[str(c),'build','--project',str(root/'wbl.json'),'--no-cache']
  if trace:cmd=['strace','-f','-e','trace=%file','-o',str(root/'source-selection.strace'),*cmd]
  r=subprocess.run(cmd,cwd=root,env=ENV,capture_output=True,timeout=60)
  row={'name':name,'compiler':str(c),'command':cmd,'sdk':str(installation),'source_sha256':sha(root/'main.wbl'),'expected_rejection':fail,'exit':r.returncode,'stdout':r.stdout.decode(),'stderr':r.stderr.decode()};rows.append(row)
  assert (r.returncode!=0)==fail,row
  if fail:
   message=(r.stdout+r.stderr).decode()
   if name.startswith(('D-','E-')):assert 'E-LIB-HASH' in message,row
   elif name.startswith('F-'):assert 'expects 5 arguments' in message,row
   elif name.startswith('G-'):assert 'expects 2 results' in message,row
   elif name.startswith('H-'):assert 'RegularFileReadAt requires x86_64-linux-hosted' in message,row
  if not fail:
   run=subprocess.run([str(root/'app')],cwd=root,env=ENV,capture_output=True,timeout=8)
   row['runtime']={'exit':run.returncode,'stdout':run.stdout.hex(),'stderr':run.stderr.hex(),'sha256':sha(root/'app')};assert run.returncode==0,row
  if trace:
   lines=(root/'source-selection.strace').read_text();assert str(installation/'library/platform/linux/1.0/host.wbl') in lines
   for forbidden in ['/waferbyte-language/compiler-v3/library/','/waferbyte-developer-tools/wblls/','/waferbyte-developer-tools/wbldbg/',str(old/'library')]:assert forbidden not in lines,forbidden
   lock=json.loads((root/'wbl.lock').read_text())
   for lib in lock.get('libraries',[]):
    path=(root/lib['path']).resolve();assert installation/'library' in path.parents,path
   row['source_selection']='installed sources only; forbidden development/old roots absent'
  row['result']='PASS_EXPECTED_REJECTION' if fail else 'PASS'
 try:
  case('A-old-consumer-old-sdk',old,OLD)
  case('B-new-consumer-new-sdk',sdk,NEW,new=True,trace=True)
  case('C-updated-hosted-consumer',sdk,NEW)
  case('D-old-hash-new-source',sdk,OLD,fail=True)
  case('E-new-hash-old-source',old,NEW,new=True,fail=True)
  case('F-wrong-input-arity',sdk,NEW,new=True,fail=True,wrong='input')
  case('G-wrong-result-count',sdk,NEW,new=True,fail=True,wrong='result')
  for target in ['x86_64-freestanding','x86_64-uefi']:case('H-'+target,sdk,NEW,new=True,fail=True,target=target)
  case('old-explicit-source-new-compiler',old,OLD,compiler_sdk=sdk)
  for s in [old,sdk]:assert before[str(s)]=={str(f.relative_to(s)):sha(f) for f in s.rglob('*') if f.is_file()}
  result='PASS'
 finally:
  (out/'results.json').write_text(json.dumps({'schema':'wbl-host05r-exact-compatibility-v1','old_sdk':str(old),'new_sdk':str(sdk),'matrix':rows,'side_by_side_bytes_preserved':locals().get('result')=='PASS','result':locals().get('result','FAIL')},indent=2)+'\n')
 print('PASS side-by-side SDK compatibility and explicit exact-import rejections')

if __name__=='__main__':main()
