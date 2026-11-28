#!/usr/bin/env python3
"""Deterministic experimental SDK2 assembly from immutable Git source exports.

Use independent, initially empty --output and --cache roots. The SDK1 release
builder and released lock remain historical; this profile never uses them.
"""
import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tarfile
import zipfile

NAME = 'waferbyte-sdk-2.0.0-linux-x86_64'


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for data in iter(lambda: f.read(1048576), b''):
            h.update(data)
    return h.hexdigest()


def write(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, sort_keys=True, indent=2) + '\n')


def git(repo, *args, **kw):
    return subprocess.check_output(['git', '--no-optional-locks', '-c', 'gc.auto=0',
                                   '-c', 'maintenance.auto=false', '-C', str(repo), *args], **kw)


def extract_regular(archive, destination):
    """No links, devices, special files, duplicate paths or destination escapes."""
    destination.mkdir(parents=True, exist_ok=False)
    seen = set()
    with tarfile.open(archive) as tar:
        for item in tar:
            rel = PurePosixPath(item.name)
            if (rel.is_absolute() or '..' in rel.parts or item.name in seen or
                    not (item.isdir() or item.isfile())):
                raise ValueError('unsupported source archive member: ' + item.name)
            seen.add(item.name)
            dest = destination.joinpath(*rel.parts)
            if item.isdir():
                dest.mkdir(parents=True, exist_ok=True)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open('xb') as out:
                    shutil.copyfileobj(tar.extractfile(item), out)
                dest.chmod(item.mode & 0o777)


def source_archive(repo, identity, out, paths=None, epoch=None):
    raw=out if epoch is None else out.with_name(out.name+'.git-raw')
    with raw.open('xb') as f:
        subprocess.run(['git', '--no-optional-locks', '-C', str(repo), 'archive',
                        '--format=tar', identity, *( ['--'] + paths if paths else [])],
                       stdout=f, check=True)
    if epoch is not None:
        # Git2.34 has no archive --mtime flag. Tree exports have no commit date
        # and otherwise inherit wall time. Normalize only that metadata; keep
        # every source byte/mode and the authenticated compiler export unchanged.
        with tarfile.open(raw) as inp,tarfile.open(out,'x',format=tarfile.GNU_FORMAT) as dest:
            for item in inp:
                assert item.isdir() or item.isfile(),item.name
                item.mtime=epoch;item.uid=item.gid=0;item.uname=item.gname='';item.pax_headers={}
                dest.addfile(item,inp.extractfile(item) if item.isfile() else None)


def compressed_copy(source, target):
    with source.open('rb') as inp, target.open('xb') as raw:
        with gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=0) as out:
            shutil.copyfileobj(inp, out)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--language-repository', type=Path, required=True)
    ap.add_argument('--tools-repository', type=Path, required=True)
    ap.add_argument('--packaging-tree', required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--cache', type=Path, required=True)
    ap.add_argument('--npm-cache', type=Path, required=True)
    args = ap.parse_args()
    here = Path(__file__).resolve().parent
    lock = json.loads((here.parent / 'toolchain/SDK2_EXPERIMENTAL.lock.json').read_text())
    pin = json.loads((here.parent / 'toolchain/COMPILER_TOOLING_SOURCE.json').read_text())
    source_epoch=int(git(args.language_repository,'show','-s','--format=%ct',lock['compilerCommit'],text=True))
    output, cache = args.output.resolve(), args.cache.resolve()
    assert not output.exists() and not cache.exists(), 'Select independent vacant build/cache roots'
    assert output != cache and output not in cache.parents and cache not in output.parents
    assert git(args.language_repository, 'rev-parse', lock['compilerCommit']+'^{tree}', text=True).strip() == lock['compilerTree']
    assert git(args.tools_repository, 'rev-parse', lock['toolsComponentCommit']+'^{tree}', text=True).strip() == lock['toolsComponentTree']
    assert re.fullmatch('[0-9a-f]{40}', args.packaging_tree)
    assert git(args.tools_repository, 'cat-file', '-t', args.packaging_tree, text=True).strip() == 'tree'
    # The supported build path must be selected explicitly by the verified wrapper.
    policy = json.loads((here.parent/'BUILD_TOOLCHAINS.json').read_text())
    assert sha(here.parent/'BUILD_TOOLCHAINS.json') == lock['buildToolchainsSHA256']
    for name, variable, spec in [('go','WBL_GO',policy['go']), ('node','WBL_NODE',policy['node'])]:
        explicit = os.environ.get(variable, '')
        assert explicit and Path(explicit).is_absolute(), variable+' must be explicit; no PATH fallback'
        assert Path(shutil.which(name) or '').resolve() == Path(explicit).resolve(), 'Unexpected '+name+' selection'
        assert sha(explicit) == spec['executableSHA256'], 'Incorrect '+name+' binary'
    go_root = Path(os.environ['WBL_GO']).resolve().parents[1]
    for relative, expected in policy['go']['criticalTools'].items():
        assert sha(go_root/relative) == expected, 'Incorrect Go critical tool: '+relative
    expected_npm = Path(os.environ['WBL_NODE']).resolve().parent/'npm'
    assert Path(shutil.which('npm') or '').resolve() == expected_npm.resolve(), 'Unexpected npm selection'
    assert sha(expected_npm) == policy['npm']['cliSHA256'], 'Incorrect npm CLI'
    assert os.environ.get('GOTOOLCHAIN') == 'local' and os.environ.get('GOENV') == 'off', 'Use the supported-toolchain wrapper'
    assert subprocess.check_output(['go', 'version'], text=True).strip() == lock['GoVersion']
    assert subprocess.check_output(['node', '--version'], text=True).strip() == lock['NodeVersion']
    assert subprocess.check_output(['npm', '--version'], text=True).strip() == lock['npmVersion']
    output.mkdir(parents=True)
    cache.mkdir(parents=True)
    work = output / 'work'
    work.mkdir()
    sources = work / 'archives'
    sources.mkdir()
    lang_tar, tooling_tar, tools_tar = [sources / n for n in ['language.tar', 'compiler-tooling.tar', 'tools.tar']]
    source_archive(args.language_repository, lock['compilerCommit'], lang_tar)
    source_archive(args.language_repository, lock['compilerCommit'], tooling_tar, ['compiler-v3'])
    source_archive(args.tools_repository, args.packaging_tree, tools_tar,epoch=source_epoch)
    assert sha(tooling_tar) == pin['archiveSHA256'], 'Authenticated frontend export mismatch'
    lang, tools = work/'language', work/'tools'
    extract_regular(lang_tar, lang)
    extract_regular(tools_tar, tools)
    assert sha(tools/'toolchain/SDK2_EXPERIMENTAL.lock.json') == sha(here.parent/'toolchain/SDK2_EXPERIMENTAL.lock.json')
    module = lang/'compiler-v3'
    manifest = ''.join(sha(p)+'  '+p.relative_to(module).as_posix()+'\n'
                       for p in sorted(module.rglob('*')) if p.is_file())
    assert hashlib.sha256(manifest.encode()).hexdigest() == pin['moduleManifestSHA256']
    assert sha(module/'parser/parser.go') == pin['parserSHA256']
    assert sha(module/'lexer/lexer.go') == pin['lexerSHA256']
    assert sha(lang/pin['specificationPath']) == pin['specificationSHA256']
    # Packaging changes must not change any qualified component source byte.
    component_names = git(args.tools_repository, 'ls-tree', '-r', '--name-only', lock['toolsComponentCommit'], text=True).splitlines()
    for name in component_names:
        if name.startswith(('wblls/', 'wbldbg/', 'vscodium-extension/', 'importmaint/', 'cmd/wbl-imports/')) or name in ['go.mod', 'go.sum']:
            expected = git(args.tools_repository, 'show', lock['toolsComponentCommit']+':'+name)
            assert (tools/name).read_bytes() == expected, 'Unqualified component change: '+name
    sdk = work/NAME
    for sub in ['bin','docs/language','docs/developer-tools','examples','vscodium','licenses',
                'manifests','sources','tools','debug/uefi','debug/freestanding']:
        (sdk/sub).mkdir(parents=True)
    env = dict(os.environ, GOCACHE=str(cache), GOMODCACHE=str(cache/'modules'),
               GOTOOLCHAIN='local', GOENV='off', GOMAXPROCS='2', GOFLAGS='-mod=readonly',
               TZ='UTC', GOOS='linux', GOARCH='amd64', GOAMD64='v1', PYTHONDONTWRITEBYTECODE='1')
    build_rows = []

    def build(label, argv, cwd, extra):
        build_env = dict(env, **extra)
        with (output/(label+'.stdout')).open('xb') as out, (output/(label+'.stderr')).open('xb') as err:
            r = subprocess.run(argv, cwd=cwd, env=build_env, stdout=out, stderr=err)
        build_rows.append(dict(component=label, command=argv,
                               environment={k:build_env[k] for k in ['CGO_ENABLED','GOWORK','GOCACHE'] if k in build_env},
                               exit=r.returncode))
        write(output/'BUILD_COMMANDS.json', build_rows)
        assert r.returncode == 0, label

    build('wblc', ['go','build','-p','1','-trimpath','-buildvcs=false','-ldflags=-buildid=',
                  '-o',str(sdk/'bin/wblc'),'./cmd/wblc'], module, dict(GOWORK='off',CGO_ENABLED='1'))
    workspace = work/'go.work'
    workspace.write_text('go 1.27.0\nuse (\n'+json.dumps(str(tools))+'\n'+json.dumps(str(module))+'\n)\n')
    build('wblls', ['go','build','-p','1','-trimpath','-buildvcs=false','-ldflags=-buildid=','-o',str(sdk/'bin/wblls'),
                   './wblls/cmd/wblls'], tools, dict(GOWORK=str(workspace),CGO_ENABLED='1'))
    build('importMaintenance', ['go','build','-p','1','-trimpath','-buildvcs=false','-ldflags=-buildid=',
                    '-o',str(sdk/'bin/wbl-imports'),'./cmd/wbl-imports'], tools, dict(GOWORK=str(workspace),CGO_ENABLED='1'))
    build('wbldbg', ['go','build','-p','1','-trimpath','-buildvcs=false','-ldflags=-buildid=',
                    '-o',str(sdk/'bin/wbldbg'),'./wbldbg/cmd/wbldbg'], tools, dict(GOWORK=str(workspace),CGO_ENABLED='0'))
    extension = tools/'vscodium-extension'
    # Each build has its own npm cache AND physical dependency installation.
    npm_cache = args.npm_cache.resolve()
    assert not npm_cache.exists(), 'Independent npm cache must start empty'
    npm_cache.mkdir(parents=True)
    ext_env = dict(env, npm_config_cache=str(npm_cache))
    for label, command in [('npm-ci',['npm','ci','--no-fund']),
                           ('npm-audit-all',['npm','audit','--json']),
                           ('npm-audit-runtime',['npm','audit','--omit=dev','--json']),
                           ('extension-compile',['npm','run','compile']),
                           ('extension-zip',['npm','run','test:zip']),
                           ('extension-dependency-contract',['npm','run','test:build-dependencies']),
                           ('extension-vsix',['node','test/package-vsix.js'])]:
        with (output/(label+'.stdout')).open('xb') as out, (output/(label+'.stderr')).open('xb') as err:
            r = subprocess.run(command, cwd=extension, env=ext_env, stdout=out, stderr=err)
        assert r.returncode == 0, label
    vsix_name = 'waferbyte-language-0.9.0.vsix'
    shutil.copyfile(extension/'build/vsix'/vsix_name, sdk/'vscodium'/vsix_name)
    component_paths = {'wblc':'bin/wblc','wblls':'bin/wblls','wbldbg':'bin/wbldbg',
                       'vscodiumExtension':'vscodium/'+vsix_name,'importMaintenance':'bin/wbl-imports'}
    for name, rel in component_paths.items():
        assert sha(sdk/rel) == lock['components'][name]['sha256'], name+' differs from qualified component'
    shutil.copytree(module/'library', sdk/'library')
    assert sha(sdk/'library/LIBRARY_INDEX.json') == lock['libraryIndexSHA256']
    index = json.loads((sdk/'library/LIBRARY_INDEX.json').read_text())
    assert len(index['libraries']) == lock['publicModules']
    assert sum(len(row['publicCalls']) for row in index['libraries']) == lock['publicDeclarations']
    public = []
    for row in index['libraries']:
        assert sha(sdk/'library'/row['path']) == row['sha256']
        public.append(row['sha256']+'  library/'+row['path']+'\n')
    (sdk/'manifests/PUBLIC_SOURCE_MANIFEST.sha256').write_text(''.join(sorted(public)))
    shutil.copytree(lang/'specification', sdk/'specification')
    for name in ['STANDARD_LIBRARY_V2_EXPERIMENTAL.md','NATIVE_EFFECT_CONTRACT.md',
                 'NATIVE_PAER_MIGRATION_NOTES.md','DISPLAY_REGISTRY_V1.md','DEBUG_INTROSPECTION_ABI_V1.md',
                 'SYSTEM_DEBUG_MAPPING_ABI_V1.md','TOOLING_API_V1.md','BUILD_PROFILES_V1.md',
                 'PROJECT_FORMAT_V1.md','IMPORT_IDENTITY_V1.md','DIAGNOSTICS_V1.md']:
        shutil.copyfile(module/name, sdk/'docs/language'/name)
    shutil.copytree(lang/'docs/specifications', sdk/'docs/language/specifications')
    for name in ['sdk2-README.md','sdk2-GETTING_STARTED.md','sdk2-MIGRATION.md','sdk2-SUPPORT.md']:
        destination = sdk/'README.md' if name=='sdk2-README.md' else sdk/'docs'/name.removeprefix('sdk2-')
        shutil.copyfile(tools/'sdk-packaging'/name, destination)
    for name in ['SDK2_NATIVE_PAER_COMPATIBILITY.md']:
        shutil.copyfile(tools/'toolchain'/name, sdk/'docs/developer-tools'/name)
    for folder in ['hosted-basic','sdk2-imports','sdk2-api','literal-calls']:
        shutil.copytree(tools/'sdk-packaging/examples'/folder, sdk/'examples'/folder)
    # Current maintained fixtures travel with the SDK; no checkout fallback.
    fixtures = sdk/'examples/qualification/compiler-v3/tests'
    for folder in ['owned_memory','checked_spans','hosted_process_time','hosted_native_resources',
                   'hosted_transport','hosted_regular_file_read']:
        shutil.copytree(module/'tests'/folder, fixtures/folder,
                        ignore=shutil.ignore_patterns('__pycache__','*.pyc','*.pyo','README.md'))
    shutil.copytree(lang/'docs/specifications',sdk/'examples/qualification/docs/specifications')
    for name in ['qualify-hosted.py','qualify-tooling.py']:
        shutil.copyfile(tools/'sdk-packaging'/name, sdk/'tools'/name)
    hosted_driver=sdk/'tools/qualify-hosted.py'
    old="sdk/'examples/hosted-foundation/fixtures'"
    assert hosted_driver.read_text().count(old)==1
    hosted_driver.write_text(hosted_driver.read_text().replace(old,"sdk/'examples/qualification/compiler-v3/tests'"))
    shutil.copyfile(tools/'sdk-packaging/sdk2-verify.py', sdk/'tools/verify-sdk.py')
    shutil.copyfile(tools/'sdk-packaging/sdk2-installed.py', sdk/'tools/qualify-installed.py')
    shutil.copyfile(tools/'sdk-packaging/sdk2-module-instances.py', sdk/'tools/qualify-module-instances.py')
    shutil.copyfile(tools/'sdk-packaging/sdk2-paer-helpers.py', sdk/'tools/qualify-paer-helpers.py')
    shutil.copyfile(tools/'sdk-packaging/sdk2-SOURCE_BUILDS.md', sdk/'docs/SOURCE_BUILDS.md')
    shutil.copyfile(tools/'toolchain/COMPILER_TOOLING_SOURCE.json', sdk/'manifests/COMPILER_TOOLING_SOURCE.json')
    shutil.copyfile(tools/'toolchain/SDK2_EXPERIMENTAL.lock.json', sdk/'manifests/SDK2_EXPERIMENTAL.lock.json')
    for p in (lang/'licenses').iterdir():
        if p.is_file():shutil.copyfile(p, sdk/'licenses'/p.name)
    shutil.copyfile(tools/'LICENSING.md', sdk/'LICENSING.md')
    shutil.copyfile(tools/'THIRD_PARTY_NOTICES.md', sdk/'THIRD_PARTY_NOTICES.md')
    with zipfile.ZipFile(sdk/'vscodium'/vsix_name) as z:
        (sdk/'licenses/EXTENSION_DEPENDENCY_LICENSES.md').write_bytes(z.read('extension/DEPENDENCY_LICENSES.md'))
    # Every declared runtime dependency gets its actual locked license text.
    pkg = json.loads((extension/'package-lock.json').read_text())
    dependency_inventory=[]
    for rel, info in sorted(pkg['packages'].items()):
        if not rel:continue
        assert info['resolved'].startswith('https://registry.npmjs.org/') and info.get('integrity'), rel
        dependency_inventory.append(dict(path=rel,version=info['version'],resolved=info['resolved'],
                                         integrity=info['integrity'],development=bool(info.get('dev')),
                                         optional=bool(info.get('optional')),license=info.get('license','NOASSERTION')))
    write(sdk/'manifests/BUILD_DEPENDENCIES.json',dict(
        schema='waferbyte-build-dependencies-v1',lockSHA256=sha(extension/'package-lock.json'),
        packages=dependency_inventory,overrides=json.loads((extension/'package.json').read_text()).get('overrides',{}),
        auditScope='Complete tree and runtime-only; no ignored advisories. Raw dated results remain external qualification evidence.'))
    for name in ['npm-audit-all','npm-audit-runtime']:
        audit=json.loads((output/(name+'.stdout')).read_text())
        assert audit['metadata']['vulnerabilities']['total']==0, name
    dep_licenses=[]
    for rel, info in sorted(pkg['packages'].items()):
        if not rel or info.get('dev') or not rel.startswith('node_modules/'):continue
        dep = extension/rel
        texts=[p for p in dep.iterdir() if p.is_file() and re.match(r'^(licen[sc]e|copying)',p.name,re.I)]
        assert texts, 'Missing runtime dependency license: '+rel
        for p in texts:
            dest='node-'+rel.removeprefix('node_modules/').replace('/','_')+'-'+p.name
            shutil.copyfile(p,sdk/'licenses'/dest)
            dep_licenses.append(dict(package=rel.removeprefix('node_modules/'),version=info['version'],
                                     license=info.get('license','NOASSERTION'),path='licenses/'+dest,sha256=sha(p)))
    write(sdk/'manifests/THIRD_PARTY_LICENSES.json', dep_licenses)
    shutil.copyfile(tooling_tar, sdk/'sources/compiler-tooling.tar')
    # Ship corresponding implementation source and public contracts, not internal
    # historical audit receipts, personal traces or unrelated repository history.
    lang_public=sources/'language-corresponding-source.tar'
    tools_public=sources/'tools-corresponding-source.tar'
    source_archive(args.language_repository,lock['compilerCommit'],lang_public,
                   ['compiler-v3','specification','licenses','LICENSING.md','docs/specifications',
                    'BUILD_TOOLCHAINS.json','SUPPORTED_BUILD_TOOLCHAINS.md','THIRD_PARTY_NOTICES.md','scripts'])
    source_archive(args.tools_repository,args.packaging_tree,tools_public,
                   ['wblls','wbldbg','importmaint','cmd/wbl-imports','vscodium-extension','sdk-packaging','toolchain','go.mod','LICENSING.md','THIRD_PARTY_NOTICES.md',
                    'BUILD_TOOLCHAINS.json','SUPPORTED_BUILD_TOOLCHAINS.md','scripts',
                    'docs/STRUCTURAL_LINKING.md','docs/VARIABLE_VIEWS.md','docs/BUILD_DEPENDENCY_MAINTENANCE.md','docs/TOOLCHAIN_POLICY.md','docs/IMPORT_HASH_MAINTENANCE.md','docs/RADIX_EDITOR_INPUT.md'],epoch=source_epoch)
    compressed_copy(lang_public, sdk/'sources/waferbyte-language-1.2.0-rc-source.tar.gz')
    compressed_copy(tools_public, sdk/'sources/waferbyte-tools-sdk2-experimental-source.tar.gz')
    shutil.copyfile(tools/'docs/IMPORT_HASH_MAINTENANCE.md',sdk/'docs/IMPORT_HASH_MAINTENANCE.md')
    shutil.copyfile(tools/'docs/RADIX_EDITOR_INPUT.md',sdk/'docs/RADIX_EDITOR_INPUT.md')
    shutil.copyfile(tools/'docs/STRUCTURAL_LINKING.md','docs/VARIABLE_VIEWS.md',sdk/'docs/STRUCTURAL_LINKING.md')
    epoch=int(git(args.language_repository,'show','-s','--format=%ct',lock['compilerCommit'],text=True))
    tooling={key:pin[key] for key in ['compilerCommit','compilerTree','parserSHA256','lexerSHA256',
                                     'archiveSHA256','moduleManifestSHA256','toolingAPI']}
    components={key:dict(version=lock['components'][key]['version'],path=rel,sha256=sha(sdk/rel),
                         sourceCommit=lock['compilerCommit'] if key=='wblc' else lock['toolsComponentCommit'])
                for key,rel in component_paths.items()}
    components['language']=dict(version='1.2',compilerRelease='1.2.0')
    tool_versions={name:subprocess.check_output(cmd,text=True).strip() for name,cmd in
                   [('go',['go','version']),('node',['node','--version']),('npm',['npm','--version']),
                    ('nasm',['nasm','-v']),('ld',['ld','--version'])]}
    provenance=dict(schema='waferbyte-sdk-build-provenance-v1',sdkVersion='2.0.0',status=lock['status'],
                    compilerCommit=lock['compilerCommit'],compilerTree=lock['compilerTree'],
                    developerToolsCommit=lock['toolsComponentCommit'],developerToolsTree=lock['toolsComponentTree'],
                    packagingSourceTree=args.packaging_tree,toolVersions=tool_versions,
                    sourceDateEpoch=epoch,componentHashes={n:r['sha256'] for n,r in components.items() if 'sha256'in r},
                    buildDependencyLockSHA256=sha(extension/'package-lock.json'),
                    buildToolchainsSHA256=lock['buildToolchainsSHA256'],
                    dependencyAudits='Full tree and runtime-only passed during each independent build; dated receipts external.',
                    buildFlags={'compiler':'CGO1;trimpath;buildvcs=false;buildid empty',
                                'WBLLS':'CGO1;trimpath;buildvcs=false;buildid empty',
                                'WBLDBG':'CGO0;trimpath;buildvcs=false;buildid empty',
                                'VSIX':'independent npm ci with physical locked dependencies;maintained normalizer',
                                'archive':'sorted members;uid/gid0;fixed source epoch;gzip mtime0'},
                    noOfficialTag=True,noPublicDistribution=True,QEMUBundled=False)
    write(sdk/'manifests/SDK_BUILD_PROVENANCE.json',provenance)
    sbom=dict(spdxVersion='SPDX-2.3',dataLicense='CC0-1.0',SPDXID='SPDXRef-DOCUMENT',
              name='Waferbyte SDK2.0.0 Release Candidate',
              documentNamespace='https://waferbyte.com/spdx/experimental/sdk2/'+args.packaging_tree,
              creationInfo=dict(created=datetime.datetime.fromtimestamp(epoch,datetime.timezone.utc).isoformat().replace('+00:00','Z'),
                                creators=['Organization: Siliconlegis Private Limited','Tool: sdk-packaging/sdk2-build.py']),
              packages=[],relationships=[])
    packages=[('SDK','Waferbyte SDK','2.0.0','NOASSERTION',None)]
    packages += [(name,name,meta['version'],'MPL-2.0',meta['sha256']) for name,meta in components.items() if 'sha256'in meta]
    packages += [('library','WBL public library contracts','2.0','Apache-2.0',lock['libraryIndexSHA256']),
                 ('spec','WBL specification','1.2','CC-BY-4.0',pin['specificationSHA256']),
                 ('go-runtime','Go runtime and standard library',lock['GoVersion'].split()[2].removeprefix('go'),'BSD-3-Clause',None)]
    for i,dep in enumerate(dep_licenses):packages.append(('node'+str(i),dep['package'],dep['version'],dep['license'],None))
    for key,name,version,license_id,digest in packages:
        row=dict(SPDXID='SPDXRef-'+key,name=name,versionInfo=version,downloadLocation='NOASSERTION',
                 filesAnalyzed=False,licenseConcluded=license_id,licenseDeclared=license_id)
        if digest:row['checksums']=[dict(algorithm='SHA256',checksumValue=digest)]
        sbom['packages'].append(row)
        sbom['relationships'].append(dict(spdxElementId='SPDXRef-DOCUMENT' if key=='SDK' else 'SPDXRef-SDK',
                                          relationshipType='DESCRIBES' if key=='SDK' else 'CONTAINS',relatedSpdxElement='SPDXRef-'+key))
    write(sdk/'manifests/SDK_SBOM.spdx.json',sbom)
    source_hashes={p.name:sha(p) for p in sorted((sdk/'sources').iterdir())}
    lock_text='schema = "waferbyte.sdk.components.lock.v1"\nsdk_version = "2.0.0"\nstatus = "RELEASE CANDIDATE"\n'
    lock_text+='packaging_source_tree = '+json.dumps(args.packaging_tree)+'\n'
    for key,meta in components.items():
        lock_text+='\n['+key+']\n'
        for k,v in sorted(meta.items()):lock_text+=k+' = '+json.dumps(v)+'\n'
    lock_text+='\n[abis]\ntooling_api = "1"\ndebug_introspection = "1"\nsystem_debug_mapping = "1"\n'
    (sdk/'SDK_COMPONENTS.lock').write_text(lock_text)
    (sdk/'WBL_TOOLCHAIN.lock').write_text('schema = "waferbyte.toolchain.lock.v1"\nstatus = "RELEASE CANDIDATE SDK2"\n'
        +'language_version = "1.2"\ncompiler_version = "1.2.0"\nsdk_version = "2.0.0"\n'
        +'git_commit = '+json.dumps(lock['compilerCommit'])+'\ncompiler_binary_sha256 = '+json.dumps(components['wblc']['sha256'])+'\n'
        +'source_archive_sha256 = '+json.dumps(source_hashes['waferbyte-language-1.2.0-rc-source.tar.gz'])+'\n'
        +'tooling_source_pin_sha256 = '+json.dumps(sha(sdk/'manifests/COMPILER_TOOLING_SOURCE.json'))+'\n'
        +'library_index_sha256 = '+json.dumps(lock['libraryIndexSHA256'])+'\ntooling_api_version = "1"\n')
    for sub,name in [('uefi','UEFI'),('freestanding','Freestanding')]:
        (sdk/'debug'/sub/'README.md').write_text(name+' debugging uses external dependencies. See docs/SUPPORT.md. No QEMU/OVMF/GDB binaries are bundled.\n')
    manifest=dict(schema='waferbyte-sdk-manifest-v1',sdkVersion='2.0.0',status=lock['status'],libraryContract='2.0',
                  architecture='linux-x86_64',supportedHost='Qualified Ubuntu22.04.5 Linux x86-64 profile',
                  supportedWBLTargets=['x86_64-linux-hosted','x86_64-freestanding','x86_64-uefi'],
                  components=components,compilerSourceCommit=lock['compilerCommit'],compilerSourceTree=lock['compilerTree'],
                  developerToolsCommit=lock['toolsComponentCommit'],developerToolsTree=lock['toolsComponentTree'],
                  packagingSourceTree=args.packaging_tree,toolingSource=tooling,
                  abis=dict(toolingApi=1,debugIntrospectionAbi=1,systemDebugMappingAbi=1),
                  resources={},sourcePackages=source_hashes,
                  licenses=dict(compiler='MPL-2.0',developerTools='MPL-2.0',runtimeStandardLibraryExamples='Apache-2.0',specificationDocumentation='CC-BY-4.0'),
                  externalRequirements={'hostedDebug':['GDB12.1'], 'nativeDebug':['local QEMU11.1.3 backport;external,not bundled','authenticated OVMF','TCG;qemu64;1CPU;pc-q35-6.2;128MiB'], 'freestandingDebug':['nasm','ld','grub-mkimage','GRUB i386-pc boot files']})
    for key,rel in [('libraryIndex','library/LIBRARY_INDEX.json'),('specification',pin['specificationPath']),
                    ('baselineSpecification','specification/Waferbyte_Language_Specification_1.0.pdf'),
                    ('precedingAmendment','specification/Waferbyte_Language_Specification_1.1.md'),
                    ('publicSources','manifests/PUBLIC_SOURCE_MANIFEST.sha256'),('compilerToolingExport','sources/compiler-tooling.tar')]:
        manifest['resources'][key]=dict(path=rel,sha256=sha(sdk/rel))
    api=[]
    for row in index['libraries']:
        lines=(sdk/'library'/row['path']).read_text().splitlines()
        declarations={}
        for n,line in enumerate(lines,1):
            match=re.match(r'^(get from|set to) ([A-Za-z_][A-Za-z_0-9]*)\b',line)
            if match:declarations[match.group(2)]=(n,line)
        for name in row['publicCalls']:
            line,signature=declarations[name]
            api.append(dict(module=row['name'],version=row['version'],name=name,signature=signature,
                            path='library/'+row['path'],line=line,sourceSHA256=row['sha256']))
    assert len(api)==196
    write(sdk/'docs/PUBLIC_API.json',dict(schema='wbl-sdk2-public-api-v1',modules=17,declarations=196,inventory=api))
    (sdk/'docs/PUBLIC_API.md').write_text('# SDK2 public API reference\n\nExact current signatures from authenticated source. Binary interpretations, error conditions and side effects are defined by the linked module source and library contracts.\n\n'
        +'\n'.join('## '+row['name']+' (contract '+row['version']+')\n\n'
           +'\n'.join('- `'+r['signature']+'` — ['+r['path']+':'+str(r['line'])+'](../'+r['path']+')' for r in api if r['module']==row['name'])+'\n'
           for row in index['libraries']))
    sdk.chmod(0o755)
    for p in sdk.rglob('*'):
        assert not p.is_symlink()
        assert '__pycache__' not in p.parts and p.suffix not in ['.pyc','.pyo']
        if p.is_file():p.chmod(0o755 if p.relative_to(sdk).as_posix() in ['bin/wblc','bin/wblls','bin/wbldbg','bin/wbl-imports'] else 0o644)
        elif p.is_dir():p.chmod(0o755)
    manifest['bundledFiles']=[dict(path=p.relative_to(sdk).as_posix(),size=p.stat().st_size,sha256=sha(p),mode=oct(p.stat().st_mode&0o777))
                               for p in sorted(sdk.rglob('*')) if p.is_file()]
    manifest['manifestCopies']=['SDK_MANIFEST.json','manifests/SDK_MANIFEST.json']
    manifest['installedFileCount']=len(manifest['bundledFiles'])+2
    write(sdk/'SDK_MANIFEST.json',manifest)
    write(sdk/'manifests/SDK_MANIFEST.json',manifest)
    (sdk/'SDK_MANIFEST.json').chmod(0o644)
    (sdk/'manifests/SDK_MANIFEST.json').chmod(0o644)
    for p in [sdk,*sdk.rglob('*')]:os.utime(p,(epoch,epoch))
    archive=output/(NAME+'.tar.gz')
    with archive.open('xb') as raw:
        with gzip.GzipFile(filename='',fileobj=raw,mode='wb',mtime=0) as gz:
            with tarfile.open(fileobj=gz,mode='w',format=tarfile.GNU_FORMAT) as tar:
                for p in [sdk,*sorted(sdk.rglob('*'))]:
                    info=tar.gettarinfo(str(p),arcname=NAME+('/'+p.relative_to(sdk).as_posix() if p!=sdk else ''))
                    info.uid=info.gid=0;info.uname=info.gname='';info.mtime=epoch
                    if p.is_file():
                        with p.open('rb') as data:tar.addfile(info,data)
                    else:tar.addfile(info)
    (output/'SHA256SUMS').write_text(sha(archive)+'  '+archive.name+'\n')
    write(output/'BUILD.json',dict(result='PASS',sourceDateEpoch=epoch,sourceCommits=dict(language=lock['compilerCommit'],components=lock['toolsComponentCommit']),
                                  packagingSourceTree=args.packaging_tree,compilerToolingExportSHA256=sha(tooling_tar),
                                  components={n:sha(sdk/rel) for n,rel in component_paths.items()},
                                  archive=archive.name,archiveBytes=archive.stat().st_size,archiveSHA256=sha(archive),
                                  SDKManifestSHA256=sha(sdk/'SDK_MANIFEST.json'),files=manifest['installedFileCount'],
                                  cleanInitiallyEmptyGoCache=True,cleanInitiallyEmptyNpmCache=True,
                                  separatePhysicalNodeModules=True,QEMUBundled=False,officialRelease=False))
    print(json.dumps(json.loads((output/'BUILD.json').read_text()),indent=2))


if __name__=='__main__':
    import sys
    if '--qualified-components' in sys.argv:
        import sdk2_coordinated
        sdk2_coordinated.main()
    else:main()
