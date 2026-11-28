#!/usr/bin/env python3
"""Read-only installed SDK2 inputs; real native/LSP/DAP and rejection checks."""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
sys.dont_write_bytecode=True


def digest(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--sdk',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--api-profile',choices=['debug','checked','release'],default='debug')
    a=ap.parse_args();sdk=a.sdk.resolve();out=a.output.resolve()
    assert not out.exists() and sdk not in out.parents
    out.mkdir(parents=True);compiler=sdk/'bin/wblc';rows=[];protocols=[]
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':str(out),'PYTHONDONTWRITEBYTECODE':'1'}
    before={p.relative_to(sdk).as_posix():digest(p) for p in sdk.rglob('*') if p.is_file()}

    def save():
        (out/'RESULTS.json').write_text(json.dumps(dict(result='IN_PROGRESS',SDK=str(sdk),
            manifestSHA256=digest(sdk/'SDK_MANIFEST.json'),checks=rows,protocols=protocols),indent=2)+'\n')
    def command(label,argv,cwd=None,expected=0,timeout=90):
        start=time.monotonic();r=subprocess.run([str(x) for x in argv],cwd=cwd or out,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr)
        row=dict(name=label,command=[str(x) for x in argv],cwd=str(cwd or out),exit=r.returncode,
                 expected=expected,seconds=time.monotonic()-start,stdoutSHA256=hashlib.sha256(r.stdout).hexdigest(),stderrSHA256=hashlib.sha256(r.stderr).hexdigest())
        rows.append(row);save()
        assert (r.returncode!=0 if expected=='REJECT' else r.returncode==expected),(label,r.returncode,r.stderr.decode(errors='replace'))
        return r
    def project(folder,source):
        p=out/folder;p.mkdir();(p/'main.wbl').write_text(source)
        m=dict(schema='wbl-project-v1',name=folder,version='0.0.0',root='main.wbl',module='app',
               target='x86_64-linux-hosted',entry='app.Start',entryKind='set',sources=['.'],
               profile='debug',output='build/app',cache=dict(enabled=False),libraryRoots=[str(sdk/'library')])
        (p/'wbl.json').write_text(json.dumps(m,indent=2)+'\n');return p
    command('verify',[sys.executable,'-B',sdk/'tools/verify-sdk.py',sdk])
    for name in ['wblc','wblls','wbldbg']:command(name+'-version',[sdk/'bin'/name,'--version'])
    simple=project('first','set to Start\n    success 42\ndone\n')
    command('first-check',[compiler,'check','--module','app','main.wbl'],simple)
    command('first-build',[compiler,'build','--project','wbl.json','--no-cache'],simple)
    command('first-run',[simple/'build/app'],simple,expected=42)
    command('fresh-shell-build',['/bin/bash','--noprofile','--norc','-c',
                                '"$1" build --project "$2" --no-cache','sdk2-clean-shell',compiler,simple/'wbl.json'])
    command('fresh-shell-run',[simple/'build/app'],expected=42)
    # Exact sealed module-mode originals and a complete packaged project.
    fixture=sdk/'examples/literal-calls'
    originals=json.loads((fixture/'ORIGINAL_AUTHORITY.json').read_text())
    for row in originals['originalFixtures']:
        source=fixture/row['path'];assert digest(source)==row['sha256']
        program=out/row['path'].removesuffix('.wbl')
        command(row['path']+'-build',[compiler,'build','--module','app','--target','x86_64-linux-hosted','--out',program,source])
        command(row['path']+'-run',[program],expected=16)
    template=(fixture/'main.wbl').read_text()
    for spelling,args in [('literal','7, 9'),('expression','7 + 1, 8'),('variables','leftInput, rightInput')]:
        text=template.replace('    get call Add for 7, 9', '    get call Add for '+args)
        if spelling=='variables':text=text.replace('set to Start\n','set to Start\n    leftInput = 7\n    rightInput = 9\n')
        p=project('literal-call-'+spelling,text)
        for profile in ['debug','checked','release']:
            m=json.loads((p/'wbl.json').read_text());m['profile']=profile;(p/'wbl.json').write_text(json.dumps(m)+'\n')
            command('literal-'+spelling+'-'+profile+'-build',[compiler,'build','--project','wbl.json','--no-cache'],p)
            command('literal-'+spelling+'-'+profile+'-run',[p/'build/app'],p,expected=16)
    index=json.loads((sdk/'library/LIBRARY_INDEX.json').read_text())
    mods={row['name']:row for row in index['libraries']}
    def imp(name,alias):
        r=mods[name];return 'import '+r['path']+' '+r['sha256']+' as system as '+alias+'\n'
    semantics=imp('std.binary','binary')+'''value = 0
destination = 0
source 9000b
filled __
get from CountDepth for depthInput to depthResult
    if depthInput = 0
        depthResult = 0
    else
        depthInput = depthInput - 1
        get call CountDepth for depthInput to depthResult
        depthResult = depthResult + 1
    end if
    return depthResult
done
set to Restore for restoreInput
    restoreInput = 99
done
get from Zero to zeroResult
    zeroResult = 0
    return zeroResult
done
set to Start
    value = 7
    set call Restore for value
    if value ! 7
        fail 1
    end if
    get call binary.Copy for value to destination
    if destination ! 7 or value ! 7
        fail 2
    end if
    five = 5
    get call CountDepth for 5 to counted
    if counted ! 5 or five ! 5
        fail 3
    end if
    get call Zero to zero
    if zero ! 0
        fail 4
    end if
    fillByte = 65
    get call binary.Fill for source, 65 to filled
    first = IN(source, 1, 1, b)
    last = IN(filled, 8193, 1, b)
    if sizeOF(filled) ! 9000 or first ! 0 or last ! 65
        fail 5
    end if
    count = 0
    do while count < 3
        count = count + 1
    loop
    if count ! 3
        fail 6
    end if
    success 42
done
'''
    sem=project('semantics',semantics)
    for profile in ['debug','checked','release']:
        m=json.loads((sem/'wbl.json').read_text());m['profile']=profile;(sem/'wbl.json').write_text(json.dumps(m)+'\n')
        command('semantics-'+profile+'-build',[compiler,'build','--project','wbl.json','--no-cache'],sem)
        command('semantics-'+profile+'-run',[sem/'build/app'],sem,expected=42)
    # A real diamond source graph has a single authenticated common dependency.
    common='get from Read to result\n    result = 5\n    return result\ndone\n'
    h=hashlib.sha256(common.encode()).hexdigest()
    left='import common.wbl '+h+' as internal as common\nget from Left to result\n    get call common.Read to result\n    return result\ndone\n'
    right='import common.wbl '+h+' as internal as common\nget from Right to result\n    get call common.Read to result\n    return result\ndone\n'
    graph='import left.wbl '+hashlib.sha256(left.encode()).hexdigest()+' as internal as left\n'
    graph+='import right.wbl '+hashlib.sha256(right.encode()).hexdigest()+' as internal as right\n'
    graph+='set to Start\n    get call left.Left to a\n    get call right.Right to b\n    result = a + b\n    success result\ndone\n'
    diamond=project('diamond',graph)
    for name,data in [('common.wbl',common),('left.wbl',left),('right.wbl',right)]: (diamond/name).write_text(data)
    command('diamond-imports-verify',[compiler,'imports','verify','--project','wbl.json'],diamond)
    command('diamond-build',[compiler,'build','--project','wbl.json','--no-cache'],diamond)
    command('diamond-run',[diamond/'build/app'],diamond,expected=10)
    for label,text,code in [
        ('stale-import',semantics.replace(mods['std.binary']['sha256'],'0'*64),'E-IMPORT-HASH'),
        ('obsolete-set',imp('std.binary','binary')+'set to Start\n    value = 1\n    set call binary.Copy for value, copied\ndone\n',None),
        ('duplicate-name','duplicate 8b\nduplicate 16b\nset to Start\ndone\n',None),
        ('missing-dependency','import missing.wbl '+'0'*64+' as internal as missing\nset to Start\ndone\n',None),
        ('unmarked-continuation','set to Start\n    value = 1 +\n      2\ndone\n',None),
    ]:
        p=project(label,text);r=command(label,[compiler,'build','--project','wbl.json','--no-cache','--diagnostics=json'],p,expected='REJECT')
        if code:assert code.encode() in r.stderr+r.stdout,(label,r.stderr)
    # A raw-source self-cycle cannot supply its own hash. Preserve integrity-first rejection.
    selfp=project('self-import','import main.wbl '+'0'*64+' as internal as self\nset to Start\ndone\n')
    r=command('self-import-integrity',[compiler,'build','--project','wbl.json','--no-cache','--diagnostics=json'],selfp,expected='REJECT')
    assert b'E-IMPORT-HASH' in r.stdout+r.stderr
    # The complete43-declaration acceptance matrix uses preserved independent
    # byte oracles, not the output of these fresh executions as expectations.
    api_root=sdk/'examples/sdk2-api';api_cases=json.loads((api_root/'CASES.json').read_text())
    assert api_cases['declarations']==43 and len(api_cases['cases'])==171
    api_rows=[]
    for case in api_cases['cases']:
        fixture=api_root/case['path'];assert digest(fixture/'main.wbl')==case['sourceSHA256']
        assert digest(fixture/'expected.stdout')==case['expectedStdoutSHA256']
        label=case['path'];p=project(label,(fixture/'main.wbl').read_text())
        mf=json.loads((p/'wbl.json').read_text());mf['profile']=a.api_profile;(p/'wbl.json').write_text(json.dumps(mf)+'\n')
        command(label+'-build',[compiler,'build','--project','wbl.json','--no-cache'],p)
        r=command(label+'-run',[p/'build/app'],p,expected=case['expectedExit'])
        assert r.stdout==(fixture/'expected.stdout').read_bytes() and not r.stderr,label
        api_rows.append(dict(id=case['id'],context=case['context'],profile=a.api_profile,
                             sourceSHA256=case['sourceSHA256'],stdoutSHA256=hashlib.sha256(r.stdout).hexdigest(),exit=r.returncode))
        (out/'API_RESULTS.json').write_text(json.dumps(dict(result='IN_PROGRESS',cases=api_rows),indent=2)+'\n')
    (out/'API_RESULTS.json').write_text(json.dumps(dict(result='PASS',declarations=43,cases=api_rows),indent=2)+'\n')
    # Actual installed LSP and DAP use the established framed-protocol client only.
    spec=importlib.util.spec_from_file_location('installed_protocol_client',sdk/'tools/qualify-tooling.py')
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);Client=mod.Client
    editor=out/'tooling';shutil.copytree(sdk/'examples/sdk2-imports',editor)
    m=json.loads((editor/'wbl.json').read_text());m['libraryRoots']=[str(sdk/'library')];m['debugMetadata']=True
    (editor/'wbl.json').write_text(json.dumps(m,indent=2)+'\n')
    command('tooling-build',[compiler,'build','--project','wbl.json','--no-cache'],editor)
    command('tooling-run',[editor/'build/app'],editor,expected=22)
    source=editor/'src/main.wbl';text=source.read_text();uri=source.as_uri()
    c=Client([sdk/'bin/wblls','--stdio','--compiler',compiler])
    try:
        c.lsp('initialize',dict(processId=None,rootUri=editor.as_uri(),capabilities={}));c.lsp('initialized',{},True)
        c.lsp('textDocument/didOpen',dict(textDocument=dict(uri=uri,languageId='wbl',version=1,text=text)),True)
        d=c.wait(lambda x:x.get('method')=='textDocument/publishDiagnostics' and x['params'].get('uri')==uri)
        assert not d['params']['diagnostics'],d
        row=next(i for i,line in enumerate(text.splitlines()) if 'binary.Copy' in line)
        pos=dict(line=row,character=text.splitlines()[row].index('Copy')+1)
        params=dict(textDocument=dict(uri=uri),position=pos)
        definitions=c.lsp('textDocument/definition',params);assert (sdk/'library').as_uri() in json.dumps(definitions),definitions
        signature=c.lsp('textDocument/signatureHelp',params);assert 'get call Copy' in json.dumps(signature) and 'destination' in json.dumps(signature),signature
        hover=c.lsp('textDocument/hover',params);assert 'Copy' in json.dumps(hover),hover
        refs=c.lsp('textDocument/references',dict(**params,context=dict(includeDeclaration=True)));assert refs
        symbols=c.lsp('textDocument/documentSymbol',dict(textDocument=dict(uri=uri)));assert 'Start' in json.dumps(symbols)
        completions=c.lsp('textDocument/completion',params);assert completions
        bad=text.replace(mods['std.binary']['sha256'],'0'*64)
        c.lsp('textDocument/didChange',dict(textDocument=dict(uri=uri,version=2),contentChanges=[dict(text=bad)]),True)
        d=c.wait(lambda x:x.get('method')=='textDocument/publishDiagnostics' and x['params'].get('version')==2)
        assert 'E-IMPORT-HASH' in json.dumps(d),d
        c.lsp('shutdown',{});c.lsp('exit',{},True)
        protocols.append(dict(kind='LSP',result='PASS',definitions=definitions,signature=signature,log=c.log));save()
    finally:c.close()
    c=Client([sdk/'bin/wbldbg','--stdio','--gdb','/usr/bin/gdb'])
    try:
        c.dap('initialize',dict(adapterID='wbldbg',linesStartAt1=True,columnsStartAt1=True));c.wait(lambda x:x.get('event')=='initialized')
        c.dap('launch',dict(program=str(editor/'build/app'),cwd=str(editor),projectRoot=str(editor),sourceMap=str(editor/'build/app.wblmap'),stopOnEntry=False))
        line=next(i+1 for i,t in enumerate(text.splitlines()) if 'get call Double' in t)
        bp=c.dap('setBreakpoints',dict(source=dict(path=str(source)),breakpoints=[dict(line=line)]));assert bp['breakpoints'][0]['verified'],bp
        c.dap('configurationDone',{});c.wait(lambda x:x.get('event')=='stopped')
        tid=c.dap('threads',{})['threads'][0]['id']
        stack=c.dap('stackTrace',dict(threadId=tid));assert stack['stackFrames'][0]['source']['path']==str(source),stack
        c.dap('stepIn',dict(threadId=tid));c.wait(lambda x:x.get('event')=='stopped')
        stack=c.dap('stackTrace',dict(threadId=tid));frame=stack['stackFrames'][0];assert 'Double' in frame['name'],stack
        scopes=c.dap('scopes',dict(frameId=frame['id']));assert scopes['scopes']
        argument=c.dap('evaluate',dict(expression='argument',frameId=frame['id'],context='watch'))
        memory=c.dap('readMemory',dict(memoryReference=argument['memoryReference'],count=8))
        assert int.from_bytes(base64.b64decode(memory['data']),'little')==11,memory
        display=[]
        for scope in scopes['scopes']:
            values=c.dap('variables',dict(variablesReference=scope['variablesReference']))
            for v in values['variables']:
                if v.get('variablesReference') and v['name']=='argument':
                    fields=c.dap('variables',dict(variablesReference=v['variablesReference']))
                    names={x['name'] for x in fields['variables']}
                    assert {'Start Address','Size','Left Link','Right Link','Display Link'}<=names,fields
                    display.append(fields)
        assert display,'Five-field input observation absent'
        c.dap('stepOut',dict(threadId=tid));c.wait(lambda x:x.get('event')=='stopped')
        c.dap('continue',dict(threadId=tid));ex=c.wait(lambda x:x.get('event')=='exited');assert ex['body']['exitCode']==22,ex
        c.wait(lambda x:x.get('event')=='terminated');c.dap('disconnect',{})
        protocols.append(dict(kind='DAP',result='PASS',display=display,exit=ex,log=c.log));save()
    finally:c.close()
    assert before=={p.relative_to(sdk).as_posix():digest(p) for p in sdk.rglob('*') if p.is_file()},'Installation changed'
    report=dict(result='PASS',SDK=str(sdk),manifestSHA256=digest(sdk/'SDK_MANIFEST.json'),checks=rows,
                protocols=protocols,installedFilesUnchanged=True,
                cycleScope='Self-source cycle rejected on mandatory hash first;structural cycle algorithm retains prior exact-source unit qualification',
                sourceLevelQualificationReused='Unchanged qualified D1/D2/D11 implementation;this driver is additional installed execution evidence')
    (out/'RESULTS.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',commandChecks=len(rows),LSP='PASS',DAP='PASS',installedFilesUnchanged=True)))


if __name__=='__main__':main()
