#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Notice/document-only final SDK successor using the qualified SDK2 mechanisms.

No component compilation, dependency download, signing or system installation.
The authenticated historical SDK is immutable. Outputs are create-only.
"""
from pathlib import Path, PurePosixPath
import argparse,hashlib,importlib.util,json,os,shutil,stat,sys
sys.dont_write_bytecode=True
BASE_SHA='2561ce7e31d695d339300845238c63c7adef54dcbb7abe04df6c70037dc40ca0'
VERIFIER_SHA='15cc8ca205a19b534caa9b1b00b5a1572034f1e8e1ce643bc05c3251b0ce8f49'
NAME='waferbyte-sdk-2.0.0-linux-x86_64'
EXECUTABLES={'bin/wblc','bin/wblls','bin/wbldbg','bin/wbl-imports'}
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def write(p,o):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(o,sort_keys=True,indent=2)+'\n')
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 for n in ['base-archive','overlay','output','publisher-verifier','bootstrap']:ap.add_argument('--'+n,type=Path,required=True)
 ap.add_argument('--assembly-commit',required=True);ap.add_argument('--epoch',type=int,required=True)
 a=ap.parse_args();here=Path(__file__).resolve();pack=here.parents[1]
 assert sha(a.base_archive)==BASE_SHA and a.base_archive.stat().st_size==15433988,'Historical SDK mismatch'
 assert sha(a.publisher_verifier)==VERIFIER_SHA,'Publisher verifier mismatch'
 assert not a.output.exists()and not a.output.is_symlink(),'Output must be vacant'
 assert shutil.disk_usage(a.output.parent).free>=22*1024**3+256*1024**2,'Disk reserve'
 import re
 assert re.fullmatch('[0-9a-f]{40}',a.assembly_commit)
 builder=load('qualified_sdk_build',pack/'sdk2-build.py');coord=load('qualified_sdk_coordinated',pack/'sdk2_coordinated.py')
 a.output.mkdir();work=a.output/'work';builder.extract_regular(a.base_archive,work);sdk=work/NAME
 m=json.loads((sdk/'SDK_MANIFEST.json').read_text());base_manifest=sha(sdk/'SDK_MANIFEST.json')
 protected={str(p.relative_to(sdk)):sha(p)for p in sdk.rglob('*')if p.is_file()and(str(p.relative_to(sdk)).startswith(('bin/','library/','specification/','sources/'))or str(p.relative_to(sdk)) in ['tools/sdk-manager.py','tools/verify-sdk.py','vscodium/waferbyte-language-0.9.0.vsix'])}
 overlay=[]
 for p in sorted(a.overlay.rglob('*')):
  assert not p.is_symlink()and(p.is_dir()or p.is_file())
  if not p.is_file():continue
  rel=p.relative_to(a.overlay).as_posix();assert rel not in protected and rel not in ['SDK_MANIFEST.json','manifests/SDK_MANIFEST.json']
  assert not rel.startswith(('bin/','library/','specification/','sources/','vscodium/'))
  q=sdk/rel;q.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,q);overlay.append(dict(path=rel,sha256=sha(p),bytes=p.stat().st_size))
 shutil.copyfile(a.publisher_verifier,sdk/'tools/sdk-manager-next.py');shutil.copyfile(a.bootstrap,sdk/'tools/publisher-bootstrap.sh')
 sources=json.loads((sdk/'manifests/CORRESPONDING_SOURCE.json').read_text())
 def add_source(label,files,identity):
  d=work/(label+'-source');d.mkdir()
  for rel,p in files.items():
   q=d/rel;q.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,q);q.chmod(0o644)
  f={str(p.relative_to(d)):sha(p)for p in sorted(d.rglob('*'))if p.is_file()}
  write(d/'SOURCE_FILES.json',dict(schema='wbl-corresponding-production-source-v1',commit=identity,files=f,scope='Exact delivered source; no secret keys or dependency binaries'))
  out=sdk/'sources'/(label+'-source.tar.gz');coord.archive_tree(d,out,a.epoch)
  sources[label]=dict(path='sources/'+out.name,sha256=sha(out),identity=identity,files=f)
 add_source('publisher-verification',{'sdk-manager-next.py':a.publisher_verifier,'publisher-bootstrap.sh':a.bootstrap,'MPL-2.0.txt':sdk/'licenses/MPL-2.0.txt'},'07ec36701bf668570427e3959e8f29dd4faf4990')
 add_source('final-packaging',{'sdk-packaging/final-freeze/assemble.py':here,'sdk-packaging/final-freeze/prepare_signing_inputs.py':here.parent/'prepare_signing_inputs.py','sdk-packaging/sdk2-build.py':pack/'sdk2-build.py','sdk-packaging/sdk2_coordinated.py':pack/'sdk2_coordinated.py','MPL-2.0.txt':sdk/'licenses/MPL-2.0.txt'},a.assembly_commit)
 write(sdk/'manifests/CORRESPONDING_SOURCE.json',sources)
 recipe=dict(schema='waferbyte-final-assembly-v1',baseArchiveSHA256=BASE_SHA,baseManifestSHA256=base_manifest,basePackagingCommit='1b7f1b14a71f2608147fa15df57c2712fe01c34a',assemblyCommit=a.assembly_commit,recipeSHA256=sha(here),qualifiedArchiveMechanismSHA256=sha(pack/'sdk2_coordinated.py'),sourceDateEpoch=a.epoch,overlay=overlay,productionComponentsChanged=False,publicLibraryFilesChanged=False,network=False,privateSigning=False,publicRelease=False)
 write(sdk/'manifests/FINAL_ASSEMBLY.json',recipe)
 provenance=json.loads((sdk/'manifests/SDK_BUILD_PROVENANCE.json').read_text());provenance.update(finalAssemblyCommit=a.assembly_commit,finalAssemblyRecordSHA256=sha(sdk/'manifests/FINAL_ASSEMBLY.json'),signingStatus='UNSIGNED; private staging; external owner signature pending');write(sdk/'manifests/SDK_BUILD_PROVENANCE.json',provenance)
 sbom=json.loads((sdk/'manifests/SDK_SBOM.spdx.json').read_text());sbom['documentNamespace']='https://waferbyte.com/spdx/sdk2/final01/'+a.assembly_commit;sbom['creationInfo']=dict(created='2026-11-27T00:00:00Z',creators=['Organization: Shree Nigam Sahasrara Private Limited','Tool: sdk-packaging/final-freeze/assemble.py'],comment='Normalized build metadata; not a signing or public-release date. Copyright ownership is not inferred from organization name.')
 sbom['packages'].append(dict(SPDXID='SPDXRef-publisher-verifier',name='Waferbyte standalone publisher verifier',downloadLocation='NOASSERTION',filesAnalyzed=False,licenseDeclared='MPL-2.0',licenseConcluded='NOASSERTION',checksums=[dict(algorithm='SHA256',checksumValue=VERIFIER_SHA)]));sbom['relationships'].append(dict(spdxElementId='SPDXRef-DOCUMENT',relationshipType='DESCRIBES',relatedSpdxElement='SPDXRef-publisher-verifier'));write(sdk/'manifests/SDK_SBOM.spdx.json',sbom)
 for rel,h in protected.items():assert sha(sdk/rel)==h,'Protected payload changed: '+rel
 m.update(status='FINAL RELEASE CANDIDATE; UNSIGNED PRIVATE STAGING',signingStatus='UNSIGNED; owner signing pending',artifactRevision='final01',finalAssemblyCommit=a.assembly_commit,finalAssemblyRecordSHA256=sha(sdk/'manifests/FINAL_ASSEMBLY.json'),sourcePackages={Path(r['path']).name:r['sha256']for r in sources.values()})
 for p in [sdk,*sdk.rglob('*')]:
  assert not p.is_symlink();p.chmod(0o755 if p.is_dir()or str(p.relative_to(sdk))in EXECUTABLES else 0o644)
 copies={'SDK_MANIFEST.json','manifests/SDK_MANIFEST.json'}
 m['bundledFiles']=[dict(path=p.relative_to(sdk).as_posix(),size=p.stat().st_size,sha256=sha(p),mode=oct(stat.S_IMODE(p.stat().st_mode)))for p in sorted(sdk.rglob('*'))if p.is_file()and p.relative_to(sdk).as_posix()not in copies]
 m['manifestCopies']=sorted(copies);m['installedFileCount']=len(m['bundledFiles'])+2
 for rel in copies:write(sdk/rel,m);(sdk/rel).chmod(0o644)
 for p in [sdk,*sdk.rglob('*')]:os.utime(p,(a.epoch,a.epoch))
 out=a.output/(NAME+'-final01.tar.gz');coord.archive_tree(sdk,out,a.epoch,NAME)
 for name,src in [('sdk-manager.py',sdk/'tools/sdk-manager.py'),('sdk-manager-next.py',sdk/'tools/sdk-manager-next.py')]:shutil.copyfile(src,a.output/name)
 report=dict(status='PASS',archive=out.name,bytes=out.stat().st_size,sha256=sha(out),manifestSHA256=sha(sdk/'SDK_MANIFEST.json'),installedFiles=m['installedFileCount'],installedRegularBytes=sum(p.stat().st_size for p in sdk.rglob('*')if p.is_file()),protectedPayloadFiles=len(protected),componentsUnchanged=True,librariesUnchanged=True,sourceDateEpoch=a.epoch,assemblyCommit=a.assembly_commit,network=False,signed=False)
 write(a.output/'BUILD.json',report);print(json.dumps(report))
if __name__=='__main__':main()
