#!/usr/bin/env python3
"""Installed-only WBL scalar semantics and native owner transition witnesses."""
from pathlib import Path
from types import SimpleNamespace
import argparse,hashlib,importlib.util,json,os,struct,subprocess,sys
sys.dont_write_bytecode=True

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--sdk',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();sdk=a.sdk.resolve();out=a.output.resolve();assert not out.exists() and sdk not in out.parents;out.mkdir(parents=True)
 here=Path(__file__).resolve().parent;compiler=sdk/'bin/wblc';library=sdk/'library';manifest=json.loads((sdk/'SDK_MANIFEST.json').read_text());assert manifest['sdkVersion']=='1.1.0' and sha(compiler)==manifest['components']['wblc']['sha256']
 spec=importlib.util.spec_from_file_location('installed_owned_qualifier',sdk/'examples/owned-memory/qualify.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);q=m.Campaign(SimpleNamespace(compiler=str(compiler),library=str(library),output=str(out/'public')))
 code=q.imports()+(here/'scalar-semantics.wbl').read_text();expected=struct.pack('<9Q',128,65,7,3,9001,77,78,123456789,123456789)+bytes(8192)+bytes([128])+bytes(808)+bytes(8192)+bytes([65])+bytes(808);rows=[]
 for profile in ['debug','checked','release']:
  exe=q.build('scalar-semantics',code,profile);actual,row=q.run(exe,case='inline/linked copies, recursive/nested PAER, explicit/input-return aliases, AT/addressAT/IN and source literals',profile=profile);row['oracle']=q.compare(actual,expected,'independent complete bytes and word tuple');assert row['oracle']['match'];q.save()
  lock=json.loads((exe.parent/'wbl.lock').read_text())
  for item in lock['libraries']:
   path=(exe.parent/item['path']).resolve();assert library in path.parents and sha(path)==item['sha256'] and item['source']=='libraryRoot'
  rows.append(dict(profile=profile,executable_sha256=sha(exe),oracle=row['oracle'],installed_source_tracing='all selected libraries verified'))
 seed=out/'seed.wbl';seed.write_text('set to Start for\n    success 0\ndone\n');base=out/'installed-runtime.asm';cmd=[str(compiler),'asm','--module','app','--target','x86_64-linux-hosted','--entry','app.Start','--entry-kind','set','--out',str(base),str(seed)];r=subprocess.run(cmd,capture_output=True,timeout=90);(out/'asm-command.json').write_text(json.dumps(dict(command=cmd,exit=r.returncode,stderr=r.stderr.decode()),indent=2)+'\n');assert r.returncode==0,r.stderr
 assembly=base.read_text();assert '__wbl_set_inline:' in assembly;witnesses=json.loads((here/'scalar-native-owners.json').read_text());native=[]
 for case in witnesses['cases']:
  folder=out/'native-owners'/case['name'];folder.mkdir(parents=True);text=assembly.replace('global _start','global __wbl_generated_start').replace('\n_start:\n','\n__wbl_generated_start:\n')+'\n'+witnesses['owner_template']%(case['data'],'',case['checks'])+case['observer']
  if case['enable_observer']:
   assert 'wbl_display_observer: dq 0' in text;text=text.replace('wbl_display_observer: dq 0','wbl_display_observer: dq scalar01c_observer',1)
  asm=folder/'owner.asm';obj=folder/'owner.o';exe=folder/'owner';asm.write_text(text)
  for command in [['nasm','-f','elf64','-o',str(obj),str(asm)],['ld','-o',str(exe),str(obj)]]:
   result=subprocess.run(command,capture_output=True,timeout=90);assert result.returncode==0,(command,result.stderr)
  result=subprocess.run([str(exe)],capture_output=True,timeout=30);native.append(dict(name=case['name'],exit=result.returncode,assembly_sha256=sha(asm),executable_sha256=sha(exe),stdout=result.stdout.hex(),stderr=result.stderr.decode()));(out/'native-owner-results.json').write_text(json.dumps(native,indent=2)+'\n');assert result.returncode==0 and not result.stdout and not result.stderr,native[-1]
 report=dict(result='PASS',sdk=str(sdk),compiler_sha256=sha(compiler),manifest_sha256=sha(sdk/'SDK_MANIFEST.json'),public_programs=rows,native_owner_witnesses=native,owner_assertion_source=witnesses['source'],owner_assertion_source_sha256=witnesses['source_sha256'],method='Public programs use installed native encoder in all three profiles. Separate native-owner transition witnesses assemble unchanged helpers emitted by installed compiler asm command, covering fields/registers/Display identity, generation, callbacks, reentrancy, wrap, zero payload and external fallback.')
 (out/'summary.json').write_text(json.dumps(report,indent=2)+'\n');print('PASS installed scalar:',len(rows),'WBL programs and',len(native),'native owner witnesses')
if __name__=='__main__':main()
