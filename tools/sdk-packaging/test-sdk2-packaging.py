#!/usr/bin/env python3
"""Complete positive and negative controls for the SDK2 installed verifier."""
import argparse,hashlib,json,os,shutil,subprocess,sys
from pathlib import Path

def main():
 p=argparse.ArgumentParser();p.add_argument('--sdk',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 sdk=a.sdk.resolve();out=a.output.resolve();assert not out.exists();out.mkdir(parents=True);rows=[]
 def save(): (out/'RESULTS.json').write_text(json.dumps(dict(checks=rows),indent=2)+'\n')
 def write_manifests(root,m):
  data=json.dumps(m,sort_keys=True,indent=2)+'\n'
  for name in ['SDK_MANIFEST.json','manifests/SDK_MANIFEST.json']:(root/name).write_text(data)
 def changed_manifest(root,name):
  m=json.loads((root/'SDK_MANIFEST.json').read_text());q=root/name
  for row in m['bundledFiles']:
   if row['path']==name:row.update(size=q.stat().st_size,sha256=hashlib.sha256(q.read_bytes()).hexdigest())
  write_manifests(root,m)
 names=['positive','modified-compiler','modified-debugger','modified-wblls','modified-library',
        'wrong-SDK','wrong-export-metadata','modified-export-bytes','missing-file','wrong-lock',
        'self-consistent-wrong-compiler','wrong-SBOM','wrong-provenance','wrong-mode','extra-file',
        'missing-license','external-symlink','modified-imports','modified-extension','corrupt-manifest','wrong-architecture']
 for name in names:
  root=sdk if name=='positive' else out/name
  if name!='positive':shutil.copytree(sdk,root)
  m=json.loads((root/'SDK_MANIFEST.json').read_text())
  if name=='modified-imports':q=root/'bin/wbl-imports';q.write_bytes(q.read_bytes()+b'x')
  elif name=='modified-extension':q=root/'vscodium/waferbyte-language-0.9.0.vsix';q.write_bytes(q.read_bytes()+b'x')
  elif name=='corrupt-manifest':(root/'SDK_MANIFEST.json').write_text('{bad')
  elif name=='wrong-architecture':m['architecture']='linux-arm64';write_manifests(root,m)
  elif name in ['modified-compiler','modified-debugger','modified-wblls','self-consistent-wrong-compiler']:
   key={'modified-compiler':'wblc','modified-debugger':'wbldbg','modified-wblls':'wblls','self-consistent-wrong-compiler':'wblc'}[name]
   q=root/'bin'/key;data=bytearray(q.read_bytes());data[-1]^=1;q.write_bytes(data)
   if name=='self-consistent-wrong-compiler':m['components']['wblc']['sha256']=hashlib.sha256(data).hexdigest();write_manifests(root,m)
  elif name=='modified-library':q=root/'library'/json.loads((root/'library/LIBRARY_INDEX.json').read_text())['libraries'][0]['path'];q.write_bytes(q.read_bytes()+b'\n')
  elif name=='wrong-SDK':m['sdkVersion']='1.1.1';write_manifests(root,m)
  elif name=='wrong-export-metadata':m['toolingSource']['compilerCommit']='0'*40;write_manifests(root,m)
  elif name=='modified-export-bytes':q=root/'sources/language-corresponding-source.tar.gz';q.write_bytes(q.read_bytes()+b'x')
  elif name=='missing-file':(root/'README.md').unlink()
  elif name=='wrong-lock':q=root/'SDK_COMPONENTS.lock';q.write_text(q.read_text().replace('sdk_version = "2.0.0"','sdk_version = "1.1.1"'));changed_manifest(root,'SDK_COMPONENTS.lock')
  elif name=='wrong-SBOM':q=root/'manifests/SDK_SBOM.spdx.json';v=json.loads(q.read_text());next(r for r in v['packages'] if r['SPDXID']=='SPDXRef-wbldbg')['versionInfo']='0.3.6';q.write_text(json.dumps(v)+'\n');changed_manifest(root,'manifests/SDK_SBOM.spdx.json')
  elif name=='wrong-provenance':q=root/'manifests/SDK_BUILD_PROVENANCE.json';v=json.loads(q.read_text());v['compilerCommit']='0'*40;q.write_text(json.dumps(v)+'\n');changed_manifest(root,'manifests/SDK_BUILD_PROVENANCE.json')
  elif name=='wrong-mode':(root/'README.md').chmod(0o755)
  elif name=='extra-file':(root/'UNLISTED').write_text('unlisted')
  elif name=='missing-license':(root/'licenses/MPL-2.0.txt').unlink()
  elif name=='external-symlink':(root/'bin/wblls').unlink();(root/'bin/wblls').symlink_to(sdk/'bin/wblls')
  cmd=[sys.executable,'-B',str(sdk/'tools/verify-sdk.py'),str(root)]
  r=subprocess.run(cmd,capture_output=True,text=True,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},timeout=30)
  (out/(name+'.stdout')).write_text(r.stdout);(out/(name+'.stderr')).write_text(r.stderr)
  rows.append(dict(name=name,command=cmd,exit=r.returncode,expected='PASS' if name=='positive' else 'REJECT'));save()
  assert (r.returncode==0)==(name=='positive'),(name,r.stdout,r.stderr)
 (out/'RESULTS.json').write_text(json.dumps(dict(result='PASS',checks=rows,total=len(rows)),indent=2)+'\n')
 print('PASS packaging controls:',len(rows))
if __name__=='__main__':main()
