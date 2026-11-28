#!/usr/bin/env python3
"""Reproduce four SDK native components offline from shipped corresponding source."""
from pathlib import Path,PurePosixPath
import argparse,hashlib,json,os,shutil,subprocess,tarfile,time

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--sdk',type=Path,required=True);ap.add_argument('--output',type=Path,required=True);a=ap.parse_args();m=json.loads((a.sdk/'SDK_MANIFEST.json').read_text());assert not a.output.exists(),'output exists';go=shutil.which('go');assert go,'Go1.27.4 required for source reconstruction';v=subprocess.run([go,'version'],capture_output=True,text=True,check=True).stdout.strip();assert 'go1.27.4 linux/amd64'in v,'qualified Go1.27.4 linux/amd64 required';a.output.mkdir(mode=0o700);rows=[]
 for name in ['language','tools']:
  archive=a.sdk/'sources'/(name+'-corresponding-source.tar.gz');assert sha(archive)==m['sourcePackages'][archive.name],'source archive integrity';dest=a.output/name;dest.mkdir()
  with tarfile.open(archive)as t:
   members=t.getmembers();assert len(members)<5000
   for entry in members:
    p=PurePosixPath(entry.name);assert not p.is_absolute()and '..'not in p.parts and(entry.isfile()or entry.isdir()),'unsafe corresponding source member'
   t.extractall(dest)
 work=a.output/'go.work';work.write_text('go 1.27.0\nuse (\n'+json.dumps(str((a.output/'language/compiler-v3').resolve()))+'\n'+json.dumps(str((a.output/'tools').resolve()))+'\n)\n')
 env=dict(os.environ,GOWORK='off',GOTOOLCHAIN='local',GOENV='off',GOCACHE=str((a.output/'empty-cache').resolve()),GOMODCACHE=str((a.output/'empty-modules').resolve()),GOPROXY='off',GOSUMDB='off',GOMAXPROCS='2',CGO_ENABLED='1')
 for name,component,cwd,pkg in [('wblc','wblc',a.output/'language/compiler-v3','./cmd/wblc'),('wblls','wblls',a.output/'tools','./wblls/cmd/wblls'),('wbl-imports','importMaintenance',a.output/'tools','./cmd/wbl-imports'),('wbldbg','wbldbg',a.output/'tools','./wbldbg/cmd/wbldbg')]:
  env['GOWORK']='off'if name=='wblc'else str(work.resolve());env['CGO_ENABLED']='0'if name=='wbldbg'else'1';out=a.output/('built-'+name);cmd=[go,'build','-p','1','-trimpath','-buildvcs=false','-ldflags=-buildid=','-o',str(out.resolve()),pkg];start=time.monotonic();r=subprocess.run(cmd,cwd=cwd,env=env,capture_output=True,text=True);q=dict(component=name,command=cmd,exit=r.returncode,seconds=time.monotonic()-start,stdout=r.stdout,stderr=r.stderr);rows.append(q)
  if r.returncode==0:q.update(sha256=sha(out),expectedSHA256=m['components'][component]['sha256'],identical=sha(out)==m['components'][component]['sha256'])
  (a.output/'REPRODUCIBILITY.json').write_text(json.dumps(dict(status='IN PROGRESS',rows=rows,go=v),indent=2)+'\n');assert r.returncode==0and q['identical'],q
 report=dict(status='PASS',rows=rows,go=v,sourceArchiveHashes=m['sourcePackages'],emptyInitialBuildAndModuleCaches=True,networkAccess=False,globalInstallation=False);(a.output/'REPRODUCIBILITY.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
