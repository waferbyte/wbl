#!/usr/bin/env python3
"""Side-by-side installed binary/vector exact-source compatibility; no repinning."""
import argparse,hashlib,json,os,subprocess
from pathlib import Path
OLD={'binary':'dcfd2a572e9501c51002afa1e916435610c0c833b67914deb894978a43a7c526','vector':'59e386e9b17909dd4fb6275ae90df8ab4d0f2fc7f98c83e9672ba35e24b0c654'}
NEW={'binary':'98275ef8e664daacc9fe779cec043f531200eff2b631f0530ce44264cd8668ef','vector':'c8b8613d48822ab3d0e7fa2a7d1541e6b5ba75c79d38058df499958ce7e0334b'}
PATHS={'binary':'std/1.0/binary/binary.wbl','vector':'std/1.0/collection/vector.wbl'}
ENV={'PATH':'/usr/bin:/bin','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'}
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def inventory(p):return {str(f.relative_to(p)):sha(f) for f in p.rglob('*') if f.is_file()}
def main():
 ap=argparse.ArgumentParser()
 for n in ['sdk','old-sdk','output']:ap.add_argument('--'+n,type=Path,required=True)
 a=ap.parse_args();sdk=a.sdk.resolve();old=a.old_sdk.resolve();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);before={str(p):inventory(p) for p in [old,sdk]};rows=[]
 for root,hashes in [(old,OLD),(sdk,NEW)]:
  for name,path in PATHS.items():assert sha(root/'library'/path)==hashes[name]
 def case(name,root,pins,fail=False,wrong=None,target='x86_64-linux-hosted',compiler=None,trace=False):
  p=out/name;p.mkdir();text=''.join(f'import {path} {pins[alias]} as system as {alias}\n' for alias,path in PATHS.items())
  body='''set to Start for
    source = 72623859790382856
    destination = 0
    set call binary.Copy for source, destination
    if destination ! source
        fail 11
    end if
    width = 8
    items __
    set call vector.Initialize for items, width
    set call vector.Append for items, source
    one = 1
    result = 0
    set call vector.Get for items, one, result
    if result ! source
        fail 12
    end if
    success 0
done
'''
  if wrong=='input':body=body.replace('binary.Copy for source, destination','binary.Copy for source')
  if wrong=='result':body=body.replace('    success 0','    get call binary.Compare for source, source to first, second\n    success 0')
  if wrong=='target':
   text+='import platform/linux/1.0/host.wbl '+sha(root/'library/platform/linux/1.0/host.wbl')+' as system as host\n'
   body='set to Start for\n    n = 1\n    get call host.BufferCreate for n to ticket, status\n    success 0\ndone\n'
  (p/'main.wbl').write_text(text+body)
  mf=dict(schema='wbl-project-v1',name=name,version='0.0.0',root='main.wbl',module='app',target=target,entry='app.Start',entryKind='set',sources=['.'],libraryRoots=[str(root/'library')],profile='debug',output='app',cache={'enabled':False},dependencies=[dict(alias=n,name='std.binary' if n=='binary' else 'std.collection.vector',version='1.0',sha256=pins[n],path=str(root/'library'/v)) for n,v in PATHS.items()])
  (p/'wbl.json').write_text(json.dumps(mf,indent=2)+'\n');compiler=compiler or root/'bin/wblc';cmd=[str(compiler),'build','--project',str(p/'wbl.json'),'--no-cache']
  if trace:cmd=['strace','-f','-e','trace=%file','-o',str(p/'selection.strace'),*cmd]
  r=subprocess.run(cmd,cwd=p,env=ENV,capture_output=True,timeout=60);row=dict(name=name,compiler=str(compiler),compiler_sha256=sha(compiler),library_root=str(root/'library'),pins=pins,command=cmd,source_sha256=sha(p/'main.wbl'),expected_rejection=fail,exit=r.returncode,stdout=r.stdout.decode(),stderr=r.stderr.decode());rows.append(row)
  assert (r.returncode!=0)==fail,row
  if name.startswith('hash-'):assert 'E-LIB-HASH' in row['stderr']+row['stdout'],row
  if not fail:
   run=subprocess.run([str(p/'app')],cwd=p,env=ENV,capture_output=True,timeout=10);row['run']=dict(exit=run.returncode,stdout=run.stdout.hex(),stderr=run.stderr.decode(),executable_sha256=sha(p/'app'));assert run.returncode==0,row
  if trace:
   data=(p/'selection.strace').read_text()
   for v in PATHS.values():assert str(root/'library'/v) in data
   for forbidden in ['/waferbyte-language/compiler-v3/library/','/waferbyte-developer-tools/wblls/',str(old/'library')]:assert forbidden not in data,forbidden
   lock=json.loads((p/'wbl.lock').read_text())
   for lib in lock.get('libraries',[]):assert root/'library' in (p/lib['path']).resolve().parents
   row['selection']='Packaged library only; no old/development fallback'
 try:
  case('old-compiler-old-sdk',old,OLD)
  case('new-compiler-new-sdk',sdk,NEW,trace=True)
  for module in PATHS:
   pins=dict(NEW);pins[module]=OLD[module];case('hash-old-'+module+'-new-source',sdk,pins,fail=True)
   pins=dict(OLD);pins[module]=NEW[module];case('hash-new-'+module+'-old-source',old,pins,compiler=sdk/'bin/wblc',fail=True)
  case('wrong-input',sdk,NEW,fail=True,wrong='input')
  case('wrong-result',sdk,NEW,fail=True,wrong='result')
  for target in ['x86_64-freestanding','x86_64-uefi']:case('unsupported-'+target,sdk,NEW,fail=True,wrong='target',target=target)
  case('explicit-old-source-new-compiler',old,OLD,compiler=sdk/'bin/wblc')
  # Probe the existing resolver with explicit paths; this does not introduce
  # fallback search rules or equate the two source identities.
  p=out/'explicit-coexistence';p.mkdir()
  paths=[old/'library'/PATHS['binary'],sdk/'library'/PATHS['binary']]
  # WBL imports use source paths, not unquoted host absolute paths. Stage
  # byte-identical versions under explicit relative names with provenance.
  for name,path in zip(['old','new'],paths):
   (p/name).mkdir();(p/name/'binary.wbl').write_bytes(path.read_bytes())
  (p/'memory').mkdir()
  memory=sdk/'library/std/1.0/memory/memory.wbl'
  assert memory.read_bytes()==(old/'library/std/1.0/memory/memory.wbl').read_bytes()
  (p/'memory/memory.wbl').write_bytes(memory.read_bytes())
  source=''.join(f'import {name}/binary.wbl {sha(path)} as system as {alias}\n' for path,name,alias in zip(paths,['old','new'],['oldb','newb']))
  source+='set to Start for\n    a = 72623859790382856\n    b = 0\n    c = 0\n    set call oldb.Copy for a, b\n    set call newb.Copy for a, c\n    if b ! a\n        fail 21\n    end if\n    if c ! a\n        fail 22\n    end if\n    success 0\ndone\n'
  (p/'main.wbl').write_text(source)
  mf=dict(schema='wbl-project-v1',name='explicit-coexistence',version='0.0.0',root='main.wbl',module='app',target='x86_64-linux-hosted',entry='app.Start',entryKind='set',sources=['.'],libraryRoots=[str(sdk/'library'),str(old/'library')],profile='debug',output='app',cache={'enabled':False})
  (p/'wbl.json').write_text(json.dumps(mf,indent=2)+'\n')
  command=[str(sdk/'bin/wblc'),'build','--project',str(p/'wbl.json'),'--no-cache']
  r=subprocess.run(command,cwd=p,env=ENV,capture_output=True,timeout=60)
  row=dict(name='explicit-coexistence',command=command,source_sha256=sha(p/'main.wbl'),source_paths=list(map(str,paths)),exit=r.returncode,stdout=r.stdout.decode(),stderr=r.stderr.decode(),scope='Explicit path resolution probe only; no hash equivalence or automatic version substitution.')
  rows.append(row)
  if r.returncode==0:
   run=subprocess.run([str(p/'app')],cwd=p,env=ENV,capture_output=True,timeout=10)
   row['run']=dict(exit=run.returncode,executable_sha256=sha(p/'app'));assert run.returncode==0,row
   row['finding']='Both exact versions coexist through distinct explicit path imports and caller aliases.'
  else:
   assert not any(code in row['stderr'] for code in ['panic:','E-LEX','E-PARSE']),row
   row['finding']='Existing resolver rejected explicit coexistence; diagnostic preserved. Separate SDK selection remains the compatibility authority.'
  for root in [old,sdk]:assert inventory(root)==before[str(root)]
  result='PASS'
 finally:
  (out/'results.json').write_text(json.dumps(dict(schema='wbl-mem01r-exact-compatibility-v1',result=locals().get('result','FAIL'),cases=rows,old_sdk=str(old),new_sdk=str(sdk),source_policy='Explicit old/new path authority; no resolver or hash equivalence introduced.'),indent=2)+'\n')
 print('PASS installed old/new binary/vector compatibility, source trace, arity and target rejections')
if __name__=='__main__':main()
