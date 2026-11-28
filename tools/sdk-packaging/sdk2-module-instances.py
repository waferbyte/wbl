#!/usr/bin/env python3
"""Execute the maintained native module-instance oracle using installed asm output.

The C assertions and call wrapper are recovered byte-for-byte from the installed
authenticated compiler source export. No compiler implementation is imported or
built by this driver; all generated runtime code comes from this SDK's wblc.
"""
import argparse,hashlib,json,os,re,subprocess,sys,tarfile
from pathlib import Path

def main():
 p=argparse.ArgumentParser();p.add_argument('--sdk',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 sdk=a.sdk.resolve();out=a.output.resolve();assert not out.exists();out.mkdir(parents=True)
 with tarfile.open(sdk/'sources/compiler-tooling.tar') as t:
  raw=t.extractfile('compiler-v3/target/x86_64/linuxhosted/module_instance_test.go').read()
 text=raw.decode();source=re.search(r'src := writeSource\(t, `([^`]+)`\)',text).group(1)
 wrapper=re.search(r'wrapper := `([^`]+)`',text).group(1)
 c_template=re.search(r'const moduleInstanceHarnessC = `([^`]+)`',text).group(1)
 env={'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':str(out),'PYTHONDONTWRITEBYTECODE':'1'};rows=[]
 def run(label,argv,expected=0,timeout=90):
  r=subprocess.run([str(x) for x in argv],capture_output=True,env=env,timeout=timeout)
  (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr)
  rows.append(dict(name=label,command=[str(x) for x in argv],exit=r.returncode,stdout=r.stdout.decode(errors='replace'),stderr=r.stderr.decode(errors='replace')))
  (out/'RESULTS.json').write_text(json.dumps(dict(result='IN_PROGRESS',sourceOracleSHA256=hashlib.sha256(raw).hexdigest(),rows=rows),indent=2)+'\n')
  assert r.returncode==expected,(label,r.returncode,r.stdout,r.stderr)
  return r
 for target in ['x86_64-linux-hosted','x86_64-freestanding']:
  folder=out/target;folder.mkdir();src=folder/'main.wbl';src.write_text(source);asm=folder/'module.asm'
  run(target+'-asm',[sdk/'bin/wblc','asm','--module','app','--target',target,'--entry','app.Entry','--entry-kind','set','--out',asm,src])
  hir=run(target+'-hir',[sdk/'bin/wblc','hir','--module','app',src])
  model=json.loads(hir.stdout);functions={}
  for module in model['modules']:
   for values in module.values():
    if isinstance(values,list):
     for value in values:
      if isinstance(value,dict) and value.get('kind')=='Function':functions[value['name']]=value['id']
  body=asm.read_text();names={}
  for name in ['Worker','ReadInitial','SetInitial','TouchLinked','RestoreLinked']:
   label='fn_'+re.sub(r'[^A-Za-z0-9]','_',functions[name]);assert re.search(r'^'+re.escape(label)+r':',body,re.M),(name,label)
   names[name]=label;body+='\nglobal '+label+'\n'
  body+='\nglobal __wbl_module_context_destroy\nglobal __wbl_paer_enter\n'
  body=body.replace('global _start','global __wbl_generated_start').replace('\n_start:\n','\n__wbl_generated_start:\n')
  asm.write_text(body+wrapper)
  c=c_template
  for marker,name in [('WORKER','Worker'),('READ','ReadInitial'),('SET','SetInitial'),('TOUCH','TouchLinked'),('RESTORE','RestoreLinked')]:c=c.replace('@'+marker+'@',names[name])
  (folder/'owner.c').write_text(c);obj=folder/'module.o';exe=folder/'owner'
  run(target+'-assemble',['nasm','-f','elf64','-o',obj,asm])
  run(target+'-link',['cc','-O2','-pthread',folder/'owner.c',obj,'-o',exe])
  cases=['costs'] if target=='x86_64-linux-hosted' else ['two','three','sequential','instance-reuse','foreign-alias','display','active-destroy','expired-context','linked-module','repeated-cleanup']
  for case in cases:
   r=run(target+'-'+case,[exe,case],timeout=15)
   assert b'PASS' in r.stdout
   if case=='two':assert b'results=11,22 ' in r.stdout
   if case=='three':assert b'results=11,22,33 ' in r.stdout
 (out/'RESULTS.json').write_text(json.dumps(dict(result='PASS',nativeExecution=True,compiler=str(sdk/'bin/wblc'),compilerSHA256=hashlib.sha256((sdk/'bin/wblc').read_bytes()).hexdigest(),sourceOracleSHA256=hashlib.sha256(raw).hexdigest(),independentCodeObjectPerTarget=True,sourceAndWrapperAssertionsUnchanged=True,rows=rows),indent=2)+'\n')
 print('PASS installed module instances:11maintained native cases;independent11,22and11,22,33;PAER,Display,lifetime and cleanup')
if __name__=='__main__':main()
