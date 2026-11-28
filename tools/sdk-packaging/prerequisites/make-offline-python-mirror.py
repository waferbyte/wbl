#!/usr/bin/env python3
"""Prepare a sparse Ubuntu22.04 amd64 APT mirror from authenticated local inputs.

Default operation uses local inputs. --acquire-indexes explicitly permits authenticated-index
index acquisition; no package installation occurs. First run the documented apt download-only
operation on a connected compatible Ubuntu system. The offline target uses APT
and its independently trusted Ubuntu keyring, without needing Python to bootstrap.
"""
from pathlib import Path,PurePosixPath
import argparse,hashlib,json,shutil,subprocess,urllib.request

def sha(b):return hashlib.sha256(b).hexdigest()
def require(ok,msg):
 if not ok:raise ValueError(msg)
def records(text):
 for block in text.split('\n\n'):
  d={}
  for line in block.splitlines():
   if line and not line[0].isspace()and': 'in line:k,v=line.split(': ',1);d[k]=v
  if d:yield d
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--apt-lists',type=Path,default=Path('/var/lib/apt/lists'));ap.add_argument('--cache',type=Path,required=True);ap.add_argument('--keyring',type=Path,default=Path('/usr/share/keyrings/ubuntu-archive-keyring.gpg'));ap.add_argument('--output',type=Path,required=True);ap.add_argument('--acquire-indexes',action='store_true',help='Explicit acquisition of exact Ubuntu compressed indexes bound by verified signatures');ap.add_argument('--compressed-indexes',type=Path,help='Offline directory containing suite-Packages.xz files');a=ap.parse_args();require(not a.output.exists(),'output exists; no replacement');require(a.keyring.is_file(),'trusted Ubuntu keyring missing');validated=[];packages={}
 for suite,server in [('jammy','archive.ubuntu.com_ubuntu'),('jammy-updates','archive.ubuntu.com_ubuntu'),('jammy-security','security.ubuntu.com_ubuntu')]:
  stem=server+'_dists_'+suite;release=a.apt_lists/(stem+'_InRelease');require(release.is_file(),'authenticated apt InRelease missing for '+suite);v=subprocess.run(['gpgv','--status-fd','1','--keyring',str(a.keyring),str(release)],capture_output=True,text=True);require(v.returncode==0,'Ubuntu InRelease signature failed for '+suite)
  signed=release.read_text();body=signed.split('\n\n',1)[1].split('\n-----BEGIN PGP SIGNATURE-----',1)[0];sums={};active=False
  for line in body.splitlines():
   if line=='SHA256:':active=True;continue
   if active:
    if not line.startswith(' '):break
    h,size,name=line.split();sums[name]=(h,int(size))
  selected=list(a.apt_lists.glob(stem+'_main_binary-amd64_Packages*'));require(len(selected)==1,'exact main amd64 Packages index required for '+suite)
  r=subprocess.run(['/usr/lib/apt/apt-helper','cat-file',str(selected[0])],capture_output=True);require(r.returncode==0,'cannot decode Ubuntu package index');b=r.stdout;key='main/binary-amd64/Packages';require(key in sums and(sha(b),len(b))==sums[key],'package index does not match signed InRelease for '+suite)
  xzkey=key+'.xz';require(xzkey in sums,'signed compressed index entry missing');expected,size=sums[xzkey]
  if a.acquire_indexes:
   host='security.ubuntu.com'if suite=='jammy-security'else'archive.ubuntu.com';url='http://'+host+'/ubuntu/dists/'+suite+'/main/binary-amd64/by-hash/SHA256/'+expected
   with urllib.request.urlopen(url,timeout=45)as response:compressed=response.read(size+1)
  else:
   require(a.compressed_indexes is not None,'provide authenticated compressed index inputs or explicitly select --acquire-indexes on a connected machine');compressed=(a.compressed_indexes/(suite+'-Packages.xz')).read_bytes()
  require((sha(compressed),len(compressed))==(expected,size),'compressed index does not match signed InRelease for '+suite)
  validated.append(dict(suite=suite,release=release.read_bytes(),index=b,compressed=compressed,signatureStatus=v.stdout))
  for d in records(b.decode()):
   if all(k in d for k in ['Package','Version','Architecture','Filename','SHA256','Size']):packages[(d['Package'],d['Version'],d['Architecture'])]=d
 chosen=[]
 for p in sorted(a.cache.glob('*.deb')):
  r=subprocess.run(['dpkg-deb','--show','--showformat=${Package}\t${Version}\t${Architecture}',str(p)],capture_output=True,text=True);require(r.returncode==0,'invalid dependency archive');key=tuple(r.stdout.strip().split('\t'));require(key in packages,'cached package not in authenticated main indexes: '+p.name);d=packages[key];b=p.read_bytes();require(sha(b)==d['SHA256']and len(b)==int(d['Size']),'dependency archive failed signed-index authentication: '+p.name);rel=PurePosixPath(d['Filename']);require(not rel.is_absolute()and'..'not in rel.parts and rel.parts[0]=='pool','unsafe package filename');chosen.append((p,d))
 require(chosen,'no authenticated .deb package inputs');a.output.mkdir(mode=0o755)
 for q in validated:
  base=a.output/'dists'/q['suite'];(base/'main/binary-amd64').mkdir(parents=True);(base/'InRelease').write_bytes(q['release']);(base/'main/binary-amd64/Packages').write_bytes(q['index']);(base/'main/binary-amd64/Packages.xz').write_bytes(q['compressed'])
 for p,d in chosen:
  out=a.output/d['Filename'];out.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,out)
 files=[dict(path=str(p.relative_to(a.output)),bytes=p.stat().st_size,sha256=sha(p.read_bytes()))for p in sorted(a.output.rglob('*'))if p.is_file()]
 report=dict(schema='wbl-offline-ubuntu-python-mirror-v1',status='PREPARED — target APT must verify original Ubuntu signatures again',supportedTarget='Ubuntu22.04 amd64, normal administrator package provisioning',networkAccess=a.acquire_indexes,globalInstallation=False,packages=[{k:d[k]for k in ['Package','Version','Architecture','Filename','SHA256','Size']}for _,d in chosen],signatureStatus=[dict(suite=q['suite'],status=q['signatureStatus'])for q in validated],files=files,regularFileBytes=sum(q['bytes']for q in files),authentication='Original Ubuntu signed InRelease -> exact Packages SHA256 -> exact .deb SHA256. Target uses its independently trusted Ubuntu keyring. This unsigned transport inventory is not a new publisher authority.',licensing='Package copying/redistribution remains subject to per-package copyright/source/license conditions. No Waferbyte commercial redistribution approval or public dependency pack is implied.')
 (a.output/'MIRROR_MANIFEST.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(dict(status='PREPARED',packages=len(chosen),bytes=report['regularFileBytes'])))
if __name__=='__main__':main()
