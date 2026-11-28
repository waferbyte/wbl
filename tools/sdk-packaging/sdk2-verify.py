#!/usr/bin/env python3
"""Verify an extracted experimental SDK2 without development-path fallback.

External SHA256SUMS/seal verification authenticates this verifier and the two
manifest copies. Self-consistent untrusted metadata is not release authority.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
import zipfile

EXPECTED = {'wblc': ('1.2.0', 'bin/wblc', '122f9436a3467aa6ff815f3813a6eea357f5714ee750e244d7493d779cf474a6'), 'wblls': ('0.6.0', 'bin/wblls', '07c1f4fdfe55c99d6478c85e6f8bfde1b5348dbeacc85171229549bc20cebe6e'), 'wbldbg': ('0.4.0', 'bin/wbldbg', 'c8ed0b9688fe7796b4003956acff6abc6a5227a58056566914c82472859c863e'), 'importMaintenance': ('1.0.2', 'bin/wbl-imports', '8ac4d0a3d4469f671b4cf5ff65ccb0d9596a582fd299078b240c861ffe3111f7'), 'vscodiumExtension': ('0.9.0', 'vscodium/waferbyte-language-0.9.0.vsix', '4bc516b013e80c0dd6896df008e780682937a04e5dfdad8ae565e4500a1d4ba5')}
SOURCE = {'compilerCommit': '69aa436bf402d43c02bad40bd5055a10bd096830', 'compilerTree': 'c748437d318c7e6d1b4ce03abefde55c54f3be69', 'archiveSHA256': '9b395d1d4efb21e96bb625f036dd8deeb31a2346fea829d5c8ba1ae8423f0a0d', 'moduleManifestSHA256': 'b534bf28305cab87f331d734b1ad4b37e33b5b76589c8303d1b3cdbfd470ea16', 'lexerSHA256': '40440c509c8be0667f876e7b035b9f0507197fd3f80e5c058080d3d76d8b67e4', 'parserSHA256': '8bd1f91e7050a2bea2e94020f57d5ff31a4ad754aad0d51f304fcf52527c6051', 'toolingAPI': '1'}
INDEX = 'd3891e2c8f607396ab5f806b33410cd39e44a8753633e883d8dcd6a6e6bc84de'


def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for data in iter(lambda:f.read(1048576),b''):h.update(data)
    return h.hexdigest()


def require(condition, message):
    if not condition:raise ValueError(message)


def verify(root):
    root=root.resolve(strict=True)
    def file(rel):
        p=PurePosixPath(rel)
        require(not p.is_absolute() and '..' not in p.parts and p.as_posix()==rel,'Unsafe SDK path: '+rel)
        q=root.joinpath(*p.parts)
        require(q.is_file() and not q.is_symlink(),'Missing regular SDK file: '+rel)
        require(q.resolve().is_relative_to(root),'SDK file escaped selected root: '+rel)
        return q
    m=json.loads(file('SDK_MANIFEST.json').read_text())
    require(m.get('schema')=='waferbyte-sdk-manifest-v1' and m.get('sdkVersion')=='2.0.0','Incorrect SDK2 identity')
    require(m.get('architecture')=='linux-x86_64','Incorrect SDK host architecture')
    require(m.get('libraryContract')=='2.0','Incorrect SDK library contract')
    require('RELEASE CANDIDATE' in m.get('status',''),'Release Candidate status missing')
    require(m.get('compilerSourceCommit')==SOURCE['compilerCommit'] and m.get('compilerSourceTree')==SOURCE['compilerTree'],'Incorrect compiler source identity')
    for k,v in SOURCE.items():require(str(m.get('toolingSource',{}).get(k))==v,'Incorrect source-export identity: '+k)
    require(m.get('abis')==dict(toolingApi=1,debugIntrospectionAbi=1,systemDebugMappingAbi=1),'Incorrect ABI tuple')
    require(m.get('components',{}).get('language',{}).get('version')=='1.2','Incorrect language version')
    for name,(version,rel,digest) in EXPECTED.items():
        entry=m.get('components',{}).get(name,{})
        require(entry.get('version')==version and entry.get('path')==rel and entry.get('sha256')==digest,'Unsupported component tuple: '+name)
        require(sha(file(rel))==digest,'Modified component: '+name)
        mode=stat.S_IMODE(file(rel).stat().st_mode)
        require(mode==(0o644 if name=='vscodiumExtension' else 0o755),'Incorrect component mode: '+name)
    files=m.get('bundledFiles')
    require(isinstance(files,list) and files,'Complete bundled inventory missing')
    seen=set()
    for row in files:
        rel=row['path'];require(rel not in seen,'Duplicate SDK member: '+rel);seen.add(rel)
        p=file(rel)
        require(p.stat().st_size==row['size'] and sha(p)==row['sha256'],'Bundled file changed: '+rel)
        mode=0o755 if rel in ['bin/wblc','bin/wblls','bin/wbldbg','bin/wbl-imports'] else 0o644
        require(stat.S_IMODE(p.stat().st_mode)==mode and row.get('mode')==oct(mode),'Bundled file mode changed: '+rel)
    copies={'SDK_MANIFEST.json','manifests/SDK_MANIFEST.json'}
    require(m.get('manifestCopies')==sorted(copies),'Invalid manifest-copy list')
    require(file('SDK_MANIFEST.json').read_bytes()==file('manifests/SDK_MANIFEST.json').read_bytes(),'Manifest copies differ')
    actual=set()
    for p in root.rglob('*'):
        require(not p.is_symlink(),'SDK payload symlink: '+str(p.relative_to(root)))
        require(p.is_file() or p.is_dir(),'SDK special filesystem entry')
        if p.is_file():actual.add(p.relative_to(root).as_posix())
        else:require(stat.S_IMODE(p.stat().st_mode)==0o755,'SDK directory mode changed')
    require(actual==seen|copies and len(actual)==m.get('installedFileCount'),'SDK file-set mismatch')
    for name,r in m.get('resources',{}).items():require(sha(file(r['path']))==r['sha256'],'Resource mismatch: '+name)
    require(sha(file('library/LIBRARY_INDEX.json'))==INDEX,'Incorrect public library index')
    index=json.loads(file('library/LIBRARY_INDEX.json').read_text())
    require(index.get('schema')=='wbl-library-index-v1' and index.get('languageVersion')=='1.1','Incorrect library metadata')
    require(len(index['libraries'])==17 and sum(len(r['publicCalls']) for r in index['libraries'])==196,'Public API inventory mismatch')
    for r in index['libraries']:require(sha(file('library/'+r['path']))==r['sha256'],'Modified public module: '+r['name'])
    library_files=json.loads(file('manifests/PUBLIC_LIBRARY_FILES.json').read_text())
    require(len(library_files)==36,'Complete36-file library inventory missing')
    require({p.relative_to(root/'library').as_posix():sha(p)for p in(root/'library').rglob('*')if p.is_file()}==library_files,'Public library inventory differs')
    public_manifest=''.join(h+'  '+n+'\n'for n,h in sorted(library_files.items()))
    require(hashlib.sha256(public_manifest.encode()).hexdigest()=='55b155599481a05bc0724bf095c09c3e63a658c8c08fec6763853e853d666ad0','Public library authority differs')
    pin=json.loads(file('manifests/COMPILER_TOOLING_SOURCE.json').read_text())
    for k,v in SOURCE.items():require(str(pin.get(k))==v,'Installed source pin mismatch: '+k)
    sources=json.loads(file('manifests/CORRESPONDING_SOURCE.json').read_text())
    for label,row in sources.items():
        require(sha(file(row['path']))==row['sha256'],'Corresponding source archive changed')
        source_actual={}
        with tarfile.open(file(row['path']))as tar:
            for member in tar:
                rel=PurePosixPath(member.name)
                require(not rel.is_absolute()and '..'not in rel.parts and rel.as_posix()==member.name,'Unsafe corresponding source path')
                require(member.isdir()or member.isfile(),'Unsupported corresponding source member')
                if member.isfile():
                    require(member.name not in source_actual,'Duplicate corresponding source member')
                    b=tar.extractfile(member).read();source_actual[member.name]=hashlib.sha256(b).hexdigest()
                    require(not re.search(rb'/(?:home|Users)/[^/]+/|[a-z0-9]+-virtual-machine',b),'Private host path in corresponding source')
        source_actual.pop('SOURCE_FILES.json',None);require(source_actual==row['files'],'Corresponding production source manifest differs')
    provenance=json.loads(file('manifests/SDK_BUILD_PROVENANCE.json').read_text())
    require(provenance['compilerCommit']==m['compilerSourceCommit']and provenance['developerToolsCommit']==m['developerToolsCommit']and provenance['packagingSourceTree']==m['packagingSourceTree'],'Provenance source mismatch')
    require(provenance['QEMUBundled']is False and provenance['noPublicDistribution']is True,'Incorrect distribution boundary')
    for name,(_,_,h)in EXPECTED.items():require(provenance['componentHashes'][name]==h,'Provenance component mismatch')
    sbom=json.loads(file('manifests/SDK_SBOM.spdx.json').read_text());require(sbom['spdxVersion']=='SPDX-2.3'and sbom['dataLicense']=='CC0-1.0','Invalid SBOM identity')
    packages={p['SPDXID']:p for p in sbom['packages']}
    for name,(version,_,h)in EXPECTED.items():
        p=packages['SPDXRef-'+name];require(p['versionInfo']==version and p['checksums']==[dict(algorithm='SHA256',checksumValue=h)],'SBOM component mismatch')
    for dep in json.loads(file('manifests/THIRD_PARTY_LICENSES.json').read_text()):require(sha(file(dep['path']))==dep['sha256'],'Third-party license mismatch')
    c=file('SDK_COMPONENTS.lock').read_text();t=file('WBL_TOOLCHAIN.lock').read_text()
    for text in[c,t]:require('sdk_version = "2.0.0"'in text and SOURCE['compilerCommit']in text and EXPECTED['wblc'][2]in text,'Incorrect component lock')
    build_deps=json.loads(file('manifests/BUILD_DEPENDENCIES.json').read_text());require(build_deps['schema']=='waferbyte-build-dependencies-v1','Build dependency inventory missing')
    with tarfile.open(file(sources['tools']['path']))as tar:
        lock_bytes=tar.extractfile('vscodium-extension/package-lock.json').read()
    require(hashlib.sha256(lock_bytes).hexdigest()==build_deps['lockSHA256'],'Build lock identity differs')
    locks=json.loads(lock_bytes)['packages'];require(len(build_deps['packages'])==len(locks)-1,'Build dependency inventory incomplete')
    for row in build_deps['packages']:
        require(all(row[k]==locks[row['path']].get(k)for k in ['version','resolved','integrity']),'Build dependency identity differs')
    with zipfile.ZipFile(file(EXPECTED['vscodiumExtension'][1])) as z:
        package=json.loads(z.read('extension/package.json'))
        require(package['version']=='0.9.0' and package['contributes']['breakpoints']==[{'language':'wbl'}],'Incorrect VSIX contributions')
    outputs={}
    for name in ['wblc','wblls','wbldbg','importMaintenance']:
        command=[str(file(EXPECTED[name][1])),'--version']
        r=subprocess.run(command,capture_output=True,text=True,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},timeout=10)
        require(r.returncode==0 and ('wbl-imports' if name=='importMaintenance' else name)+' '+EXPECTED[name][0] in r.stdout,'Incorrect executable version: '+name)
        outputs[name]=r.stdout
        linked=subprocess.run(['ldd',str(file(EXPECTED[name][1]))],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        require('not a dynamic executable' in linked.stdout,'Unexpected dynamic component: '+name)
    r=subprocess.run([str(file('bin/wblc')),'tooling-info','--json'],capture_output=True,text=True,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},timeout=10)
    require(r.returncode==0,'Compiler tooling-info failed');info=json.loads(r.stdout)
    require(info['languageVersion']=='1.2' and info['compilerVersion']=='1.2.0' and str(info['toolingApiVersion'])=='1','Compiler tooling-info mismatch')
    return dict(result='PASS',sdkVersion='2.0.0',root=str(root),files=len(actual),publicModules=17,publicDeclarations=196,
                manifestSHA256=sha(file('SDK_MANIFEST.json')),versions=outputs,correspondingSourceVerified=True,
                locksProvenanceSBOMAndLicensesVerified=True,QEMUBundled=False)


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('sdk',type=Path);ap.add_argument('--output',type=Path)
    a=ap.parse_args()
    try:report=verify(a.sdk)
    except (ValueError,AssertionError,KeyError,OSError,json.JSONDecodeError) as e:
        report=dict(result='FAIL',error=str(e));print(json.dumps(report));raise SystemExit(1)
    if a.output:
        with a.output.open('x') as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':main()
