#!/usr/bin/env python3
"""Isolated WBLLS/DAP compatibility, not SDK release qualification."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import queue
import subprocess
import threading
import time


class Client:
    def __init__(self, command):
        self.process = subprocess.Popen([str(x) for x in command],stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        self.incoming = queue.Queue()
        self.saved = []
        self.log = []
        self.sequence = 0
        def read():
            try:
                while True:
                    headers = {}
                    while True:
                        line = self.process.stdout.readline()
                        if not line:
                            raise EOFError()
                        if line in [b'\r\n',b'\n']:
                            break
                        key,value = line.decode().split(':',1)
                        headers[key.lower()] = value.strip()
                    self.incoming.put(json.loads(self.process.stdout.read(int(headers['content-length']))))
            except (EOFError,ValueError,KeyError) as error:
                self.incoming.put(error)
        threading.Thread(target=read,daemon=True).start()

    def send(self, message):
        self.log.append({'send':message})
        data = json.dumps(message).encode()
        self.process.stdin.write(f'Content-Length: {len(data)}\r\n\r\n'.encode()+data)
        self.process.stdin.flush()

    def wait(self, predicate):
        for i, row in enumerate(self.saved):
            if predicate(row):
                return self.saved.pop(i)
        end = time.monotonic()+30
        while True:
            row = self.incoming.get(timeout=max(.01,end-time.monotonic()))
            if isinstance(row, Exception):
                raise row
            self.log.append({'receive':row})
            if predicate(row):
                return row
            self.saved.append(row)
            if time.monotonic() >= end:
                raise TimeoutError()

    def lsp(self, method, params, notification=False):
        self.sequence += 1
        row = {'jsonrpc':'2.0','method':method,'params':params}
        if not notification:
            row['id'] = self.sequence
        self.send(row)
        if not notification:
            result = self.wait(lambda x:x.get('id')==self.sequence)
            assert 'error' not in result, result
            return result.get('result')

    def dap(self, command, arguments):
        self.sequence += 1
        self.send({'seq':self.sequence,'type':'request','command':command,'arguments':arguments})
        result = self.wait(lambda x:x.get('type')=='response' and x.get('request_seq')==self.sequence)
        assert result.get('success'), result
        return result.get('body',{})

    def close(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            self.process.wait(timeout=5)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--sdk', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    sdk, project = args.sdk.resolve(), args.output.resolve()
    assert not project.exists()
    project.mkdir(parents=True)
    compiler, wblls, wbldbg = [sdk/'bin'/name for name in ['wblc', 'wblls', 'wbldbg']]
    index = json.loads((sdk/'library/LIBRARY_INDEX.json').read_text())['libraries']
    modules = {m['name']: m for m in index}
    api = json.loads((sdk/'docs/language/specifications/HOSTED_LINUX_API_1.0.0.json').read_text())['apis']
    # HOST00's frozen catalog remains unchanged. HOST05 is a versioned subordinate
    # declaration; include it explicitly and verify its actual installed source.
    host = modules['platform.linux.host']
    assert 'RegularFileReadAt' in host['publicCalls']
    api.append({'module':'platform.linux.host', 'name':'RegularFileReadAt',
                'inputs':['resource','fileOffset','buffer','bufferOffset','byteCount'],
                'results':['transferred','status']})
    import os
    aliases = {'platform.linux.host': 'host', 'std.time.deadline': 'deadline', 'platform.linux': 'linux'}
    imports = ''
    for module, alias in aliases.items():
        meta = modules[module]
        relative = meta['path']
        imports += f"import {relative} {meta['sha256']} as system as {alias}\n"
    text = imports + '''get from HelperNative for to valid
    valid = 0
    get call host.MonotonicTime for to now, status
    if status ! 0
        fail 1
    end if
    valid = 1
done
get from RoundTrip for to valid
    valid = 0
    zero = 0
    one = 1
    path 16b
    base = addressAT(path)
    value = 3343204147183249766
    aDDRESS(base) = value
    destination = base + 8
    value = 7235938
    aDDRESS(destination) = value
    pathBytes = 11
    get call host.FileOpen for path, pathBytes, zero, zero to fd, status
    if status ! 0
        fail 1
    end if
    get call host.BufferCreate for one to buffer, status
    if status ! 0
        fail 1
    end if
    get call host.RegularFileReadAt for fd, zero, buffer, zero, one to transferred, status
    if status ! 0
        fail 1
    end if
    if transferred ! 1
        fail 1
    end if
    get call host.ResourceClose for buffer to status
    get call host.ResourceClose for fd to status
    get call host.WakeCreate for to wake, status
    get call host.WaitSetCreate for one to ws, status
    get call host.WaitSetAdd for ws, wake, one, one to status
    get call HelperNative for to clockValid
    if clockValid ! 1
        fail 1
    end if
    get call host.WakeSignal for wake to status
    get call host.WaitSetWait for ws, one, zero, one to ready, status
    if status ! 0
        fail 1
    end if
    if ready ! 1
        fail 1
    end if
    get call host.ResourceClose for ws to status
    get call host.ResourceClose for wake to status
    valid = 1
done
set to Start for
    get call RoundTrip for to valid
    if valid ! 1
        fail 79
    end if
    success 0
done
get from Catalog for to ignored
    zero = 0
'''
    for item in api:
        alias = aliases[item['module']]
        text += '    get call '+alias+'.'+item['name']+' for '+', '.join(['zero']*len(item['inputs']))+' to '+', '.join('r'+str(i) for i in range(len(item['results'])))+'\n'
    text += 'done\n'
    (project/'fixture.bin').write_bytes(b'X')
    source = project/'main.wbl'
    source.write_text(text)
    manifest = {'schema': 'wbl-project-v1', 'name': 'installed-tooling', 'version': '0.0.0',
                'root': 'main.wbl', 'module': 'app', 'target': 'x86_64-linux-hosted',
                'entry': 'app.Start', 'entryKind': 'set', 'sources': ['.'],
                'libraryRoots': [str(sdk/'library')], 'profile': 'debug', 'output': 'app', 'cache': {'enabled': False}}
    (project/'wbl.json').write_text(json.dumps(manifest, indent=2)+'\n')
    command = [str(compiler), 'build', '--project', str(project/'wbl.json'), '--no-cache']
    build = subprocess.run(command, cwd=project, capture_output=True, timeout=60, env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
    assert build.returncode == 0, build.stderr
    native = subprocess.run([str(project/'app')], cwd=project, capture_output=True, timeout=10)
    assert native.returncode == 0 and not native.stdout and not native.stderr
    logs = []

    def open_lsp(body=text):
        c = Client([wblls, '--stdio', '--compiler', compiler])
        c.lsp('initialize', {'processId': None, 'rootUri': project.as_uri(), 'capabilities': {}})
        c.lsp('initialized', {}, True)
        c.lsp('textDocument/didOpen', {'textDocument': {'uri': source.as_uri(), 'languageId': 'wbl', 'version': 1, 'text': body}}, True)
        d = c.wait(lambda x:x.get('method') == 'textDocument/publishDiagnostics' and x['params'].get('uri') == source.as_uri())
        return c, d['params']['diagnostics']

    def close_lsp(c):
        c.lsp('shutdown', {})
        c.lsp('exit', {}, True)
        logs.extend(c.log)
        c.close()

    client, diagnostics = open_lsp()
    try:
        assert diagnostics == [], diagnostics
        for row in range(3):
            pos = {'line': row, 'character': 10}
            definition = client.lsp('textDocument/definition', {'textDocument': {'uri': source.as_uri()}, 'position': pos})
            assert (sdk/'library').as_uri() in json.dumps(definition), ('module', row, definition)
        for item in api:
            marker = 'get call '+aliases[item['module']]+'.'+item['name']
            row = text[:text.index(marker)].count('\n')
            pos = {'line': row, 'character': text.splitlines()[row].index(item['name'])+2}
            definition = client.lsp('textDocument/definition', {'textDocument': {'uri': source.as_uri()}, 'position': pos})
            assert (sdk/'library').as_uri() in json.dumps(definition), (item['name'], definition)
            if item['name'] == 'RegularFileReadAt':
                hover = client.lsp('textDocument/hover', {'textDocument': {'uri': source.as_uri()}, 'position': pos})
                assert 'RegularFileReadAt' in json.dumps(hover), hover
            signature = client.lsp('textDocument/signatureHelp', {'textDocument': {'uri': source.as_uri()}, 'position': pos})
            label = json.dumps(signature)
            assert item['name'] in label and all(name in label for name in item['inputs']+item['results']), (item, signature)
        cases = [text.replace('for ws, one, zero, one to ready, status', 'for ws, one, zero, one to ready', 1),
                 text.replace('WakeSignal for wake to status', 'WakeSignal for wake, one to status', 1),
                 text.replace(modules['platform.linux.host']['sha256'], '0'*64),
                 text.replace('fd, zero, buffer, zero, one to transferred, status', 'fd, zero, buffer, zero to transferred, status', 1),
                 text.replace('fd, zero, buffer, zero, one to transferred, status', 'fd, zero, buffer, zero, one to transferred', 1)]
        for version, body in enumerate(cases, 2):
            client.lsp('textDocument/didChange', {'textDocument': {'uri': source.as_uri(), 'version': version}, 'contentChanges': [{'text': body}]}, True)
            d = client.wait(lambda x:x.get('method') == 'textDocument/publishDiagnostics' and x['params'].get('version') == version)
            assert d['params']['diagnostics'], (version, d)
    finally:
        close_lsp(client)
    saved_roots = manifest.pop('libraryRoots')
    (project/'wbl.json').write_text(json.dumps(manifest)+'\n')
    client, diagnostics = open_lsp()
    try:
        assert diagnostics == [], diagnostics
        for item in api:
            marker = 'get call '+aliases[item['module']]+'.'+item['name']
            row = text[:text.index(marker)].count('\n')
            pos = {'line': row, 'character': text.splitlines()[row].index(item['name'])+2}
            definition = client.lsp('textDocument/definition', {'textDocument': {'uri': source.as_uri()}, 'position': pos})
            assert (sdk/'library').as_uri() in json.dumps(definition), ('embedded source navigation', item['name'], definition)
    finally:
        close_lsp(client)
    manifest['libraryRoots'] = saved_roots
    for target in ['x86_64-freestanding', 'x86_64-uefi']:
        manifest['target'] = target
        (project/'wbl.json').write_text(json.dumps(manifest)+'\n')
        client, diagnostics = open_lsp()
        try:
            assert 'E-TARGET-CAPABILITY' in json.dumps(diagnostics), diagnostics
        finally:
            close_lsp(client)
    manifest['target'] = 'x86_64-linux-hosted'
    (project/'wbl.json').write_text(json.dumps(manifest, indent=2)+'\n')

    def line(marker):
        return text[:text.index(marker)].count('\n')+1

    client = Client([wbldbg, '--stdio', '--gdb', '/usr/bin/gdb'])
    try:
        client.dap('initialize', {'adapterID':'wbldbg', 'linesStartAt1': True, 'columnsStartAt1': True})
        client.wait(lambda x:x.get('event') == 'initialized')
        client.dap('launch', {'program':str(project/'app'), 'cwd':str(project), 'projectRoot':str(project),
                             'sourceMap':str(project/'app.wblmap'), 'stopOnEntry':False})
        b = client.dap('setBreakpoints', {'source':{'path':str(source)}, 'breakpoints':[
            {'line':line('get call host.RegularFileReadAt')}, {'line':line('get call HelperNative')}, {'line':line('get call host.WaitSetWait')}]})
        assert all(x['verified'] for x in b['breakpoints']), b
        client.dap('configurationDone', {})
        client.wait(lambda x:x.get('event') == 'stopped')
        thread = client.dap('threads', {})['threads'][0]['id']
        client.dap('next', {'threadId':thread})
        client.wait(lambda x:x.get('event') == 'stopped')
        native_stack = client.dap('stackTrace', {'threadId':thread})
        frame = native_stack['stackFrames'][0]
        assert frame['name'] == 'get.RoundTrip' and frame['source']['path'] == str(source), native_stack
        native_values = {}
        for name, expected in [('transferred', 1), ('status', 0)]:
            value = client.dap('evaluate', {'expression':name, 'frameId':frame['id'], 'context':'watch'})
            memory = client.dap('readMemory', {'memoryReference':value['memoryReference'], 'count':8})
            raw = base64.b64decode(memory['data'])
            assert len(raw) == 8 and int.from_bytes(raw, 'little') == expected, (name, memory)
            native_values[name] = int.from_bytes(raw, 'little')
        client.dap('continue', {'threadId':thread})
        client.wait(lambda x:x.get('event') == 'stopped')
        stack = client.dap('stackTrace', {'threadId':thread})
        assert stack['stackFrames'][0]['name'] == 'get.RoundTrip', stack
        client.dap('stepIn', {'threadId':thread})
        client.wait(lambda x:x.get('event') == 'stopped')
        stack = client.dap('stackTrace', {'threadId':thread})
        assert stack['stackFrames'][0]['name'] == 'get.HelperNative', stack
        assert len(stack['stackFrames']) >= 3, stack
        client.dap('stepOut', {'threadId':thread})
        client.wait(lambda x:x.get('event') == 'stopped')
        client.dap('continue', {'threadId':thread})
        client.wait(lambda x:x.get('event') == 'stopped')
        stack = client.dap('stackTrace', {'threadId':thread})
        assert stack['stackFrames'][0]['source']['path'] == str(source), stack
        client.dap('next', {'threadId':thread})
        client.wait(lambda x:x.get('event') == 'stopped')
        client.dap('continue', {'threadId':thread})
        exited = client.wait(lambda x:x.get('event') == 'exited')
        assert exited['body']['exitCode'] == 0, exited
        client.wait(lambda x:x.get('event') == 'terminated')
        client.dap('disconnect', {})
        dap = client.log
    finally:
        client.close()
    report = {'schema':'wbl-host05r-installed-tools-v1', 'result':'PASS', 'SDK':str(sdk),
              'declarations':len(api), 'host_declarations':sum(x['module']=='platform.linux.host' for x in api),
              'LSP':logs, 'DAP':dap, 'native_operation_values':native_values, 'native_operation_stack':native_stack, 'build_command':command, 'binary_sha256':hashlib.sha256((project/'app').read_bytes()).hexdigest()}
    (project/'results.json').write_text(json.dumps(report, indent=2)+'\n')
    print('PASS installed LSP:33 signatures/definitions, arity/hash/target negatives; DAP:breakpoints, step-in/out/over, stack and exit')


if __name__ == '__main__':
    main()
