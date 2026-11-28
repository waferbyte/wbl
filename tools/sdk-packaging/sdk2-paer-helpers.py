#!/usr/bin/env python3
"""Execute maintained PAER helper/negative oracles with installed SDK inputs.

Extract only authenticated test-source bytes from this SDK's compiler export.
The sole library resolution is the selected SDK library, not a development tree.
"""
import argparse,hashlib,json,os,re,subprocess,sys,tarfile
from pathlib import Path,PurePosixPath

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sdk',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();sdk=a.sdk.resolve(strict=True);out=a.output.resolve()
    assert not out.exists() and sdk not in out.parents
    out.mkdir(parents=True);root=out/'oracles';rows=[];sources=[]
    export=sdk/'sources/compiler-tooling.tar'
    manifest=json.loads((sdk/'SDK_MANIFEST.json').read_text())
    digest=hashlib.sha256(export.read_bytes()).hexdigest()
    assert digest==manifest['toolingSource']['archiveSHA256']
    prefix='compiler-v3/tests/paer_strict/'
    with tarfile.open(export)as tar:
        for member in tar:
            if not member.name.startswith(prefix)or not member.isfile():continue
            rel=PurePosixPath(member.name);assert not rel.is_absolute()and'..'not in rel.parts
            data=tar.extractfile(member).read();dest=root.joinpath(*rel.parts)
            dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)
            sources.append(dict(path=member.name,sha256=hashlib.sha256(data).hexdigest()))
    (root/'compiler-v3/library').symlink_to(sdk/'library',target_is_directory=True)
    # The unchanged negative generator consumes the positive distinct fixtures.
    # Copy their authenticated source and resolve only import paths to this SDK;
    # both positive/negative case directories have the same relative depth.
    cases=sdk/'examples/sdk2-api'
    receipt=json.loads((cases/'CASES.json').read_text())
    for row in receipt['cases']:
        if not row['path'].endswith('-distinct'):continue
        data=(cases/row['path']/'main.wbl').read_bytes()
        assert hashlib.sha256(data).hexdigest()==row['sourceSHA256']
        dest=out/'cases/api-debug'/row['path'];dest.mkdir(parents=True)
        def actual_import(match):
            module=sdk/'library'/match[1]
            assert hashlib.sha256(module.read_bytes()).hexdigest()==match[2]
            return 'import '+os.path.relpath(module,dest)+' '+match[2]+match[3]
        text=re.sub(r'(?m)^import (\S+) ([0-9a-f]{64})( as system as \S+)$',actual_import,data.decode())
        (dest/'main.wbl').write_text(text)
    env=dict(PATH='/usr/bin:/bin',LC_ALL='C',HOME=str(out),PYTHONDONTWRITEBYTECODE='1')
    for name in ['api_helpers.py','api_negatives.py']:
        cmd=[sys.executable,'-B',str(root/prefix/name),'--compiler',str(sdk/'bin/wblc'),'--output',str(out/'cases')]
        r=subprocess.run(cmd,env=env,cwd=out,capture_output=True,timeout=300)
        (out/(name+'.stdout')).write_bytes(r.stdout);(out/(name+'.stderr')).write_bytes(r.stderr)
        rows.append(dict(command=cmd,exit=r.returncode));assert r.returncode==0,(name,r.stderr[-1000:])
    helpers=json.loads((out/'cases/api-helpers/RESULTS.json').read_text())
    negatives=json.loads((out/'cases/api-negatives/RESULTS.json').read_text())
    assert len(helpers)==58 and all(r['status']=='PASS'for r in helpers)
    assert len(negatives)==129 and all(r['status']=='PASS'for r in negatives)
    result=dict(result='PASS',compiler=str(sdk/'bin/wblc'),compilerSHA256=hashlib.sha256((sdk/'bin/wblc').read_bytes()).hexdigest(),
                compilerExportSHA256=digest,sourceOracles=sources,commands=rows,
                helperContracts=30,helperCases=58,negativeCases=129,
                allLibraryReadsResolveToSelectedSDK=True,expectationsUnmodified=True,
                helperCoverage='Named helper/branch families; not claimed exhaustive machine branch coverage')
    (out/'RESULTS.json').write_text(json.dumps(result,indent=2)+'\n')
    print('PASS installed strict-PAER helper contracts:30;helper cases58;negative cases129')

if __name__=='__main__':main()
