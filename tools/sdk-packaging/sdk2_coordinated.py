"""Qualified-input mode of the existing SDK2 deterministic assembler."""
import argparse,gzip,hashlib,importlib.util,io,json,os,re,shutil,stat,subprocess,tarfile,zipfile
from pathlib import Path
NAME='waferbyte-sdk-2.0.0-linux-x86_64'
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def write(p,d):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(d,sort_keys=True,indent=2)+'\n')
def git(r,*a):return subprocess.check_output(['git','-C',str(r),*a])
def archive_tree(root,out,epoch,top=None):
 with out.open('xb')as raw:
  with gzip.GzipFile(filename='',fileobj=raw,mode='wb',mtime=0)as z:
   with tarfile.open(fileobj=z,mode='w',format=tarfile.GNU_FORMAT)as t:
    paths=[root,*sorted(root.rglob('*'))]if top else sorted(root.rglob('*'))
    for p in paths:
     assert not p.is_symlink();name=(top+('/'+p.relative_to(root).as_posix()if p!=root else''))if top else p.relative_to(root).as_posix()
     m=t.gettarinfo(str(p),arcname=name);m.mode=0o755 if p.is_dir() else stat.S_IMODE(p.stat().st_mode);m.uid=m.gid=0;m.uname=m.gname='';m.mtime=epoch;m.pax_headers={}
     if p.is_file():
      with p.open('rb')as f:t.addfile(m,f)
     else:t.addfile(m)
def production_sources(repo,commit,roots,dest):
 dest.mkdir();files={}
 for name in git(repo,'ls-tree','-r','--name-only',commit).decode().splitlines():
  p=Path(name)
  public_extension_input=name.startswith('vscodium-extension/')and len(p.parts)==2and(p.suffix=='.md'or p.name in ['.node-version','LICENSE'])
  if not any(name==r or name.startswith(r+'/')for r in roots):continue
  if any(x in p.parts for x in ['tests','examples','test','qualification','benchmark','benchmarks','v3']) and name not in ['vscodium-extension/test/bundle-extension.js','vscodium-extension/test/package-vsix.js']:continue
  if name.endswith('_test.go')or(p.suffix in ['.md','.pdf','.docx','.gz','.zip','.vsix']and not public_extension_input):continue
  if p.name=='AGENTS.md':continue
  # Exact production sources, embedded contracts and locked build inputs only.
  if p.suffix not in ['.go','.json','.wbl','.ts','.js','.py','.sh','.txt','.mod','.sum','.yaml','.yml']and p.name not in ['LICENSE','go.mod','go.sum','.vscodeignore','tsconfig.json']and not public_extension_input:continue
  b=git(repo,'show',commit+':'+name)
  if re.search(rb'/(?:home|Users)/[^/]+/|[a-z0-9]+-virtual-machine',b):continue
  q=dest/name;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(b);q.chmod(0o644);files[name]=hashlib.sha256(b).hexdigest()
 write(dest/'SOURCE_FILES.json',dict(schema='wbl-corresponding-production-source-v1',commit=commit,files=files,scope='Exact production source and embedded inputs; historical tests/audits/private paths excluded'))
 return files

def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--qualified-components',type=Path,required=True);ap.add_argument('--language-repository',type=Path,required=True);ap.add_argument('--tools-repository',type=Path,required=True);ap.add_argument('--packaging-tree',required=True);ap.add_argument('--output',type=Path,required=True);a=ap.parse_args()
 here=Path(__file__).resolve().parent;lock=json.loads((here.parent/'toolchain/SDK2_EXPERIMENTAL.lock.json').read_text());pin=json.loads((here.parent/'toolchain/COMPILER_TOOLING_SOURCE.json').read_text());out=a.output.resolve();assert not out.exists();out.mkdir();work=out/'work';work.mkdir();sdk=work/NAME;sdk.mkdir();epoch=int(git(a.language_repository,'show','-s','--format=%ct',lock['compilerCommit']))
 assert git(a.language_repository,'rev-parse',lock['compilerCommit']+'^{tree}').decode().strip()==lock['compilerTree'];assert git(a.tools_repository,'rev-parse',lock['toolsComponentCommit']+'^{tree}').decode().strip()==lock['toolsComponentTree'];assert git(a.tools_repository,'cat-file','-t',a.packaging_tree).decode().strip()=='tree'
 for d in ['bin','library','specification','docs','examples','vscodium','licenses','manifests','sources','tools']:(sdk/d).mkdir()
 paths={'wblc':'bin/wblc','wblls':'bin/wblls','wbldbg':'bin/wbldbg','importMaintenance':'bin/wbl-imports','vscodiumExtension':'vscodium/waferbyte-language-0.9.0.vsix'}
 inputs={'wblc':'wblc','wblls':'wblls','wbldbg':'wbldbg','importMaintenance':'wbl-imports','vscodiumExtension':'waferbyte-language-0.9.0.vsix'}
 for n,rel in paths.items():
  p=a.qualified_components/inputs[n];assert sha(p)==lock['components'][n]['sha256'],n;shutil.copyfile(p,sdk/rel)
 L=a.language_repository;T=a.tools_repository
 # Verify whole36-file retained library inventory, including corresponding loader source.
 lib=L/'compiler-v3/library';files={str(p.relative_to(lib)):sha(p)for p in lib.rglob('*')if p.is_file()};assert len(files)==36
 assert hashlib.sha256(''.join(h+'  '+n+'\n'for n,h in sorted(files.items())).encode()).hexdigest()==lock['publicLibraryManifestSHA256'];shutil.copytree(lib,sdk/'library',dirs_exist_ok=True)
 write(sdk/'manifests/PUBLIC_LIBRARY_FILES.json',files);(sdk/'manifests/PUBLIC_SOURCE_MANIFEST.sha256').write_text(''.join(h+'  library/'+n+'\n'for n,h in sorted(files.items())))
 for name in ['Waferbyte_Language_Specification_1.0.pdf','Waferbyte_Language_Specification_1.1.md','WBL_1.2_STRING_LITERAL_AMENDMENT.md','WBL_1.2_STRUCTURAL_LINKING_ADDENDUM.md','WBL_1.2_VARIABLE_VIEWS_ADDENDUM.md']:shutil.copyfile(L/'specification'/name,sdk/'specification'/name)
 shutil.copytree(here/'docs',sdk/'docs',dirs_exist_ok=True)
 for name in ['STANDARD_LIBRARY_V2_EXPERIMENTAL.md','NATIVE_EFFECT_CONTRACT.md','NATIVE_PAER_MIGRATION_NOTES.md','LAYOUT_CATALOGS_V1.md','PROJECT_FORMAT_V1.md','BUILD_PROFILES_V1.md','TOOLING_API_V1.md','IMPORT_IDENTITY_V1.md','DIAGNOSTICS_V1.md','DEBUG_INFO_V1.md','DEBUG_INTROSPECTION_ABI_V1.md','SYSTEM_DEBUG_MAPPING_ABI_V1.md','DISPLAY_REGISTRY_V1.md']:
  p=L/'compiler-v3'/name;note='Historical implementation reference, retained with its original version labels. Current SDK authority and corrections: INDEX.md and D1_D11.md. Manifest entry and entryKind are mandatory; source columns count runes and offsets count bytes. No historical optional-entry or byte-column wording overrides those accepted contracts.';(sdk/'docs'/('IMPLEMENTATION_'+name)).write_text('> Compatibility annotation: '+note+'\n\n'+p.read_text())
 for name in ['ABI_V1.md','MODULE_INSTANCE_CONTRACT_V1.md']:
  p=L/'compiler-v3/target/x86_64'/name;(sdk/'docs'/('IMPLEMENTATION_'+name)).write_text('> Compatibility annotation: exact historical implementation contract; its earlier experimental/version scope is superseded for this candidate by INDEX.md, D1_D11.md and SDK_MANIFEST.json. Context requirements remain program-specific and queried.\n\n'+p.read_text())
 for name in ['IMPORT_HASH_MAINTENANCE.md','RADIX_EDITOR_INPUT.md','STRUCTURAL_LINKING.md','VARIABLE_VIEWS.md']:(sdk/'docs'/name).write_text('> Candidate annotation: current versions are wbl-imports1.0.2, extension0.9.0 and SDK2.0.0 local RC. Historical component numbers and then-pending milestone lists below describe the earlier source checkpoint; use INDEX.md and the current manifest for final scope. The supported semantics and explicit transaction/save boundaries remain unchanged.\n\n'+(T/'docs'/name).read_text())
 shutil.copyfile(here/'sdk2-README.md',sdk/'README.md');shutil.copyfile(here/'sdk2-SUPPORT.md',sdk/'docs/SUPPORT.md')
 for name in ['sdk2-verify.py','sdk2-manager.py']:shutil.copyfile(here/name,sdk/'tools'/name.removeprefix('sdk2-').replace('verify.py','verify-sdk.py').replace('manager.py','sdk-manager.py'))
 shutil.copytree(here/'prerequisites',sdk/'tools/prerequisites')
 shutil.copyfile(here/'prerequisites/DEPENDENCIES.json',sdk/'manifests/EXTERNAL_DEPENDENCIES.json')
 for name in ['MPL-2.0.txt','Apache-2.0.txt','CC-BY-4.0.txt','Go-1.27.4-LICENSE.txt','Go-1.27.4-PATENTS.txt']:shutil.copyfile(L/'licenses'/name,sdk/'licenses'/name)
 shutil.copyfile(T/'LICENSING.md',sdk/'LICENSING.md');shutil.copyfile(T/'THIRD_PARTY_NOTICES.md',sdk/'THIRD_PARTY_NOTICES.md')
 with zipfile.ZipFile(sdk/paths['vscodiumExtension'])as z:(sdk/'licenses/EXTENSION_DEPENDENCY_LICENSES.md').write_bytes(z.read('extension/DEPENDENCY_LICENSES.md'))
 # Reuse current locked dependency inventory and retained actual license texts.
 deps=json.loads((T/'vscodium-extension/package-lock.json').read_text());write(sdk/'manifests/BUILD_DEPENDENCIES.json',dict(schema='waferbyte-build-dependencies-v1',lockSHA256=sha(T/'vscodium-extension/package-lock.json'),packages=[dict(path=n,**{k:v.get(k)for k in ['version','resolved','integrity','license','dev','optional']})for n,v in sorted(deps['packages'].items())if n],overrides=json.loads((T/'vscodium-extension/package.json').read_text()).get('overrides')))
 license_root=Path(os.environ['WBL_PACKAGING_DEPENDENCIES']);license_rows=[]
 for rel,spec in sorted(deps['packages'].items()):
  if not rel or spec.get('dev'):continue
  d=license_root/rel;assert json.loads((d/'package.json').read_text())['version']==spec['version'];texts=[p for p in d.iterdir()if p.is_file()and re.match(r'^(licen[sc]e|copying)',p.name,re.I)];assert texts,rel
  for p in texts:
   name='node-'+rel.removeprefix('node_modules/').replace('/','_')+'-'+p.name;shutil.copyfile(p,sdk/'licenses'/name);license_rows.append(dict(package=rel.removeprefix('node_modules/'),version=spec['version'],license=spec.get('license','NOASSERTION'),path='licenses/'+name,sha256=sha(p)))
 write(sdk/'manifests/THIRD_PARTY_LICENSES.json',license_rows)
 # The initializer itself supplies the two authoritative templates for every target.
 env=dict(PATH='/usr/bin:/bin',HOME=str(work),LANG='C.UTF-8',GOMAXPROCS='2');(sdk/'bin/wblc').chmod(0o755)
 for target in ['x86_64-linux-hosted','x86_64-uefi','x86_64-freestanding']:
  for template in ['basic','modules']:
   dest=sdk/'examples'/(target+'-'+template);subprocess.run([str(sdk/'bin/wblc'),'init','--name','SDK example','--target',target,'--template',template,str(dest)],env=env,check=True,stdout=subprocess.PIPE)
 shutil.copytree(here/'examples/documentation',sdk/'examples/documentation')
 index=json.loads((sdk/'library/LIBRARY_INDEX.json').read_text());api=[]
 for row in index['libraries']:
  decl={m.group(2):(i,line)for i,line in enumerate((sdk/'library'/row['path']).read_text().splitlines(),1)if(m:=re.match(r'^(get from|set to) ([A-Za-z_][A-Za-z_0-9]*)\b',line))}
  for n in row['publicCalls']:
   line,sig=decl[n];api.append(dict(module=row['name'],name=n,signature=sig,line=line,path='library/'+row['path'],sourceSHA256=row['sha256']))
 assert len(index['libraries'])==17and len(api)==196;write(sdk/'docs/PUBLIC_API.json',dict(schema='wbl-sdk2-public-api-v1',modules=17,declarations=196,inventory=api));(sdk/'docs/PUBLIC_API.md').write_text('# Authenticated public API\n\n17 indexed modules,196 declarations. Exact signatures below; source bodies/comments, canonical LANGUAGE.md and IMPLEMENTATION_NATIVE_EFFECT_CONTRACT.md / IMPLEMENTATION_STANDARD_LIBRARY_V2_EXPERIMENTAL.md define effects and native adapter boundaries.\n\n'+'\n'.join('- `'+r['signature']+'` — ['+r['module']+'](../'+r['path']+')'for r in api)+'\n')
 source_rows={}
 for label,repo,commit,roots in [('language',L,lock['compilerCommit'],['compiler-v3','licenses','BUILD_TOOLCHAINS.json','scripts/with-supported-toolchain.py','scripts/build-supported-component.py']),('tools',T,a.packaging_tree,['LICENSE','wblls','wbldbg','importmaint','cmd','go.mod','vscodium-extension','BUILD_TOOLCHAINS.json','scripts/with-supported-toolchain.py','scripts/build-supported-component.py','sdk-packaging'])]:
  source=work/(label+'-production-source');f=production_sources(repo,commit,roots,source);archive=sdk/'sources'/(label+'-corresponding-source.tar.gz');archive_tree(source,archive,epoch);source_rows[label]=dict(path='sources/'+archive.name,sha256=sha(archive),identity=commit,files=f)
 write(sdk/'manifests/CORRESPONDING_SOURCE.json',source_rows)
 write(sdk/'manifests/COMPILER_TOOLING_SOURCE.json',pin);write(sdk/'manifests/SDK2_EXPERIMENTAL.lock.json',lock)
 components={n:dict(version=lock['components'][n]['version'],path=rel,sha256=sha(sdk/rel),sourceCommit=lock['compilerCommit']if n=='wblc'else lock['toolsComponentCommit'],host='linux-x86_64'if n!='vscodiumExtension'else'qualified VS Code1.148.0 API1.148.0 Linux x86-64',toolingAPI=1,nativeDescriptorABI=1,dependencies=['wblc']if n in ['wblls','importMaintenance']else(['wblc','wblls','wbldbg','importMaintenance']if n=='vscodiumExtension'else[]))for n,rel in paths.items()};components['language']=dict(version='1.2')
 write(sdk/'manifests/SDK_BUILD_PROVENANCE.json',dict(schema='waferbyte-sdk-build-provenance-v1',compilerCommit=lock['compilerCommit'],compilerTree=lock['compilerTree'],developerToolsCommit=lock['toolsComponentCommit'],developerToolsTree=lock['toolsComponentTree'],packagingSourceTree=a.packaging_tree,sourceDateEpoch=epoch,componentHashes={n:r['sha256']for n,r in components.items()if'sha256'in r},assembly='Authenticated unchanged qualified inputs; two independent empty staging roots; deterministic sorted tar/gzip',componentReproductionAuthority='WBL-PROJECT-INITIALIZER-01',QEMUBundled=False,noPublicDistribution=True,signingStatus='UNSIGNED; local checksums only'))
 packages=[dict(SPDXID='SPDXRef-'+n,name=n,versionInfo=r['version'],downloadLocation='NOASSERTION',filesAnalyzed=False,licenseDeclared='MPL-2.0',licenseConcluded='NOASSERTION',checksums=[dict(algorithm='SHA256',checksumValue=r['sha256'])])for n,r in components.items()if'sha256'in r]
 packages += [dict(SPDXID='SPDXRef-library',name='WBL public libraries',versionInfo='2.0',downloadLocation='NOASSERTION',filesAnalyzed=False,licenseDeclared='Apache-2.0',licenseConcluded='NOASSERTION'),dict(SPDXID='SPDXRef-spec',name='WBL specification/documentation',versionInfo='1.2',downloadLocation='NOASSERTION',filesAnalyzed=False,licenseDeclared='CC-BY-4.0',licenseConcluded='NOASSERTION'),dict(SPDXID='SPDXRef-go',name='Go runtime and standard library',versionInfo='1.27.4',downloadLocation='NOASSERTION',filesAnalyzed=False,licenseDeclared='BSD-3-Clause',licenseConcluded='NOASSERTION')]
 for i,d in enumerate(license_rows):packages.append(dict(SPDXID='SPDXRef-node'+str(i),name=d['package'],versionInfo=d['version'],downloadLocation='NOASSERTION',filesAnalyzed=False,licenseDeclared=d['license'],licenseConcluded='NOASSERTION'))
 write(sdk/'manifests/SDK_SBOM.spdx.json',dict(spdxVersion='SPDX-2.3',dataLicense='CC0-1.0',SPDXID='SPDXRef-DOCUMENT',name=NAME,documentNamespace='https://waferbyte.com/spdx/rc/'+a.packaging_tree,creationInfo=dict(created='2000-01-01T00:00:00Z',creators=['Organization: Siliconlegis Private Limited','Tool: sdk2-build.py']),packages=packages,relationships=[dict(spdxElementId='SPDXRef-DOCUMENT',relationshipType='DESCRIBES',relatedSpdxElement=p['SPDXID'])for p in packages]))
 for n in ['SDK_COMPONENTS.lock','WBL_TOOLCHAIN.lock']:(sdk/n).write_text('schema = "waferbyte.sdk.components.lock.v1"\nsdk_version = "2.0.0"\nstatus = "LOCAL RELEASE CANDIDATE"\ncompiler_commit = '+json.dumps(lock['compilerCommit'])+'\ncompiler_sha256 = '+json.dumps(components['wblc']['sha256'])+'\n')
 m=dict(schema='waferbyte-sdk-manifest-v1',sdkVersion='2.0.0',status=lock['status'],libraryContract='2.0',architecture='linux-x86_64',supportedHost='Ubuntu22.04.5 Linux x86-64; optional VS Code1.148.0 API1.148.0',supportedWBLTargets=['x86_64-linux-hosted','x86_64-uefi','x86_64-freestanding'],components=components,compilerSourceCommit=lock['compilerCommit'],compilerSourceTree=lock['compilerTree'],developerToolsCommit=lock['toolsComponentCommit'],developerToolsTree=lock['toolsComponentTree'],packagingSourceTree=a.packaging_tree,toolingSource={k:pin[k]for k in ['compilerCommit','compilerTree','archiveSHA256','moduleManifestSHA256','lexerSHA256','parserSHA256','toolingAPI']},abis=dict(toolingApi=1,debugIntrospectionAbi=1,systemDebugMappingAbi=1),resources=dict(libraryIndex=dict(path='library/LIBRARY_INDEX.json',sha256=sha(sdk/'library/LIBRARY_INDEX.json'))),sourcePackages={r['path'].split('/')[-1]:r['sha256']for r in source_rows.values()},signingStatus='UNSIGNED',externalRequirements=dict(installation=['Python3.10+','Linux x86-64 local filesystem with renameat2/fsync'],hostedBuild=[],hostedDebug=['GDB12.1'],editor=['Official Microsoft VS Code1.148.0 Linux x64 and documented Ubuntu GUI dependencies; optional'],nativeDebug=['Authenticated QEMU11.1.3 source with upstream33e7c328; documented offline reconstruction and ROM closure; see NATIVE_PREREQUISITES.md','Ubuntu OVMF/GDB; NASM/binutils/GRUB for freestanding loader']))
 sdk.chmod(0o755)
 for p in sdk.rglob('*'):assert not p.is_symlink();p.chmod(0o755 if p.is_dir()or str(p.relative_to(sdk))in ['bin/wblc','bin/wblls','bin/wbldbg','bin/wbl-imports']else 0o644)
 m['bundledFiles']=[dict(path=p.relative_to(sdk).as_posix(),size=p.stat().st_size,sha256=sha(p),mode=oct(stat.S_IMODE(p.stat().st_mode)))for p in sorted(sdk.rglob('*'))if p.is_file()];m['manifestCopies']=['SDK_MANIFEST.json','manifests/SDK_MANIFEST.json'];m['installedFileCount']=len(m['bundledFiles'])+2
 for n in m['manifestCopies']:write(sdk/n,m);(sdk/n).chmod(0o644)
 archive=out/(NAME+'.tar.gz');archive_tree(sdk,archive,epoch,NAME);shutil.copyfile(sdk/'tools/sdk-manager.py',out/'sdk-manager.py');(out/'SHA256SUMS').write_text(sha(archive)+'  '+archive.name+'\n'+sha(out/'sdk-manager.py')+'  sdk-manager.py\n')
 write(out/'BUILD.json',dict(result='PASS',archive=archive.name,archiveBytes=archive.stat().st_size,archiveSHA256=sha(archive),SDKManifestSHA256=sha(sdk/'SDK_MANIFEST.json'),files=m['installedFileCount'],installedFileBytes=sum(p.stat().st_size for p in sdk.rglob('*')if p.is_file()),packagingSourceTree=a.packaging_tree,sourceDateEpoch=epoch,components={n:r['sha256']for n,r in components.items()if'sha256'in r},qualifiedInputsUnchanged=True,network=False,officialRelease=False));print(json.dumps(json.loads((out/'BUILD.json').read_text())))
