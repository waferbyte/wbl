#!/usr/bin/env python3
"""Dispatch installed-only consumers; no source checkout or compiler fallback."""
import argparse,hashlib,json,os,subprocess,sys
from pathlib import Path

def main():
 p=argparse.ArgumentParser();p.add_argument('--sdk',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--mode',choices=['correctness','limits','contracts','bench','individual','shape','tooling'],required=True);p.add_argument('--old-sdk',type=Path);p.add_argument('--project',type=Path);p.add_argument('--repeat',type=int,default=5);a=p.parse_args();sdk=a.sdk.resolve();here=sdk/'examples/checked-spans';compiler=sdk/'bin/wblc';library=sdk/'library';manifest=json.loads((sdk/'SDK_MANIFEST.json').read_text())
 assert manifest['sdkVersion']=='1.1.0' and hashlib.sha256(compiler.read_bytes()).hexdigest()==manifest['components']['wblc']['sha256']
 for r in json.loads((library/'LIBRARY_INDEX.json').read_text())['libraries']:assert hashlib.sha256((library/r['path']).read_bytes()).hexdigest()==r['sha256']
 scripts={'correctness':'correctness.py','limits':'release_limits.py','contracts':'contracts.py','bench':'bench.py','individual':'bench.py','shape':'shape.py','tooling':'tooling.py'}
 cmd=[sys.executable,str(here/scripts[a.mode]),'--compiler',str(compiler),'--library',str(library),'--output',str(a.output.resolve())]
 if a.mode in ['bench','shape','individual']:cmd+=['--repeat',str(a.repeat)]
 if a.mode in ['bench','shape']:cmd+=['--bulk']
 if a.mode=='contracts':assert a.old_sdk;cmd+=['--old-library',str(a.old_sdk.resolve()/'library')]
 if a.mode=='tooling':assert a.project;cmd+=['--sdk',str(sdk),'--project',str(a.project.resolve())]
 env=dict(os.environ,PATH='/usr/bin:/bin',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1');r=subprocess.run(cmd,env=env);raise SystemExit(r.returncode)
if __name__=='__main__':main()
