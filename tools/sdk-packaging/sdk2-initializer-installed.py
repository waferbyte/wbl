#!/usr/bin/env python3
"""Fresh installed SDK initializer/profile/documentation/import/embedding campaign."""
import argparse,hashlib,json,os,shutil,subprocess,time,codecs,re
from pathlib import Path

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--sdk',type=Path,required=True);ap.add_argument('--output',type=Path,required=True);a=ap.parse_args();sdk=a.sdk.resolve();out=a.output.resolve();out.mkdir(exist_ok=False);home=out/'home';home.mkdir();env=dict(PATH=str(sdk/'bin')+':/usr/bin:/bin',HOME=str(home),LANG='C.UTF-8',GOMAXPROCS='2',PYTHONDONTWRITEBYTECODE='1');rows=[]
 def run(label,args,cwd=out,expected=0):
  start=time.monotonic();p=subprocess.run([str(x)for x in args],cwd=cwd,env=env,capture_output=True,text=True,timeout=120);rows.append(dict(label=label,command=[str(x)for x in args],cwd=str(cwd),exit=p.returncode,expected=expected,seconds=time.monotonic()-start,stdout=p.stdout,stderr=p.stderr));(out/'RESULTS.json').write_text(json.dumps(dict(status='ACTIVE',sdk=str(sdk),environment=env,commands=rows),indent=2)+'\n');assert p.returncode==expected,rows[-1];return p
 C=sdk/'bin/wblc';I=sdk/'bin/wbl-imports';run('verify',['python3','-B',sdk/'tools/verify-sdk.py',sdk])
 for tool in ['wblc','wblls','wbldbg','wbl-imports']:run(tool+'-version',[sdk/'bin'/tool,'--version'])
 for target in ['x86_64-linux-hosted','x86_64-uefi','x86_64-freestanding']:
  for template in ['basic','modules']:
   d=out/(target+'-'+template+' Ω space');run('init',[C,'init','--name','Installed example','--target',target,'--template',template,d]);run('imports',[I,'check','--project','wbl.json'],d)
   for profile in ['debug','checked','release']:
    run('build-'+profile,[C,'build','--project','wbl.json','--profile',profile,'--no-cache'],d)
    if target=='x86_64-linux-hosted':run('run',[d/'build/app'],d)
   if target=='x86_64-freestanding':
    caller=out/'caller.c';caller.write_text('''#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <setjmp.h>
#include <string.h>
extern uint64_t wbl_execution_context_size,wbl_execution_context_alignment;
extern void wbl_freestanding_entry_with_context(void*,void*);
static jmp_buf jump;static uint64_t kind=99,status=99;
static void complete(uint64_t k,uint64_t v){kind=k;status=v;longjmp(jump,1);}
static void fault(uint64_t f){status=f;longjmp(jump,2);}
int main(void){size_t n=wbl_execution_context_size,a=wbl_execution_context_alignment;void*p=0;if(a<sizeof(void*))a=sizeof(void*);if(posix_memalign(&p,a,n))return 4;memset(p,0,n);uintptr_t env[2]={(uintptr_t)complete,(uintptr_t)fault};int j=setjmp(jump);if(!j){wbl_freestanding_entry_with_context(env,p);return 5;}printf("context_size=%zu alignment=%zu kind=%llu status=%llu\\n",n,a,(unsigned long long)kind,(unsigned long long)status);free(p);return j!=1||kind||status;}
''');native=out/('embedding-'+template);run('embedding-link',['/usr/bin/cc','-O0','-no-pie',caller,d/'build/app.o','-o',native]);run('embedding-execute',[native])
 for source in(sdk/'examples/documentation').glob('*.wbl'):
  d=out/('documentation-'+source.stem);run('doc-init',[C,'init',d]);shutil.copyfile(source,d/'src/main.wbl')
  for profile in ['debug','checked','release']:run('doc-build-'+profile,[C,'build','--project','wbl.json','--profile',profile,'--no-cache'],d);run('doc-execute',[d/'build/app'],d)
  if source.stem=='library':
   trace=out/'library-open.trace';run('installed-library-discovery',['/usr/bin/strace','-f','-s','4096','-e','trace=openat','-o',trace,C,'build','--project','wbl.json','--no-cache'],d);text=trace.read_text();observed=[codecs.escape_decode(x.encode())[0].decode('utf8',errors='replace')for x in re.findall(r'"((?:[^"\\]|\\.)*)"',text)];assert str(sdk/'library/std/2.0/binary/binary.wbl')in observed,'installed source not observed'
 d=out/'hash-workflow';run('modules-init',[C,'init','--template','modules',d]);run('hash-check',[I,'check','--project','wbl.json'],d);run('hash-build',[C,'build','--project','wbl.json'],d);run('hash-execute',[d/'build/app'],d)
 leaf=d/'src/lib/value.wbl';leaf.write_bytes(leaf.read_bytes()+b'\n. deliberate project-owned edit\n');run('stale-check',[I,'check','--project','wbl.json'],d,1);run('hash-plan',[I,'plan','--project','wbl.json','--out','reviewed.json','--json'],d);plan=json.loads((d/'reviewed.json').read_text());assert len(plan['changes'])==2;run('hash-apply',[I,'apply','--project','wbl.json','--plan','reviewed.json','--expect-plan',plan['id'],'--json'],d);run('hash-reauthenticate',[I,'check','--project','wbl.json'],d);run('hash-rebuild',[C,'build','--project','wbl.json','--no-cache'],d);run('hash-execute',[d/'build/app'],d);run('recover-no-transaction',[I,'recover','--project','wbl.json','--json'],d)
 (out/'RESULTS.json').write_text(json.dumps(dict(status='PASS',sdk=str(sdk),manifestSHA256=hashlib.sha256((sdk/'SDK_MANIFEST.json').read_bytes()).hexdigest(),environment=env,templateTargetPairs=6,profiles=3,documentationPrograms=4,commands=rows),indent=2)+'\n');print('PASS installed workflows:',len(rows),'commands')
if __name__=='__main__':main()
