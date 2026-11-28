#!/usr/bin/env python3
"""Packaged compiler/library/LSP/DAP memory source qualification."""
import argparse,hashlib,importlib.util,json,subprocess
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('mem_tool_client',HERE/'tooling_client.py');mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
Client=mod.Client

def main():
 ap=argparse.ArgumentParser()
 for name in ['sdk','project','output']:ap.add_argument('--'+name,type=Path,required=True)
 a=ap.parse_args();a.sdk=a.sdk.resolve();a.compiler=a.sdk/'bin/wblc';a.library=a.sdk/'library'
 original=a.project.resolve()/'main.wbl';original_text=original.read_text();project=a.output.resolve().parent/(a.output.stem+'-project');project.mkdir(exist_ok=False)
 text=original_text.replace('    set call binary.Copy for source, destination','    set call binary.Copy for source, destination\n    eight = 8\n    one = 1\n    items __\n    set call vector.Initialize for items, eight\n    set call vector.Append for items, source\n    set call vector.Get for items, one, item\n    set call vector.Set for items, one, item')
 assert text!=original_text
 binary=a.library/'std/1.0/binary/binary.wbl';vector=a.library/'std/1.0/collection/vector.wbl'
 text='import std/1.0/collection/vector.wbl '+hashlib.sha256(vector.read_bytes()).hexdigest()+' as system as vector\n'+text
 source=project/'main.wbl';source.write_text(text)
 mf=json.loads((original.parent/'wbl.json').read_text());mf.update(root='main.wbl',sources=['.',str(a.library)],libraryRoots=[str(a.library)],output='app',cache={'enabled':False},dependencies=[dict(alias=n,name='std.binary' if n=='binary' else 'std.collection.vector',version='1.0',sha256=hashlib.sha256(p.read_bytes()).hexdigest(),path=str(p)) for n,p in [('binary',binary),('vector',vector)]])
 (project/'wbl.json').write_text(json.dumps(mf,indent=2)+'\n');command=[str(a.compiler),'build','--project',str(project/'wbl.json'),'--no-cache'];built=subprocess.run(command,capture_output=True,timeout=60);assert built.returncode==0,built.stderr
 line=next(i for i,t in enumerate(text.splitlines()) if 'set call binary.Copy' in t)
 pos={'line':line,'character':text.splitlines()[line].index('Copy')+1};report={'scope':'Installed successor compiler/library/WBLLS/WBLDBG; derived binary/vector tooling fixture', 'identities':{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in [a.compiler,a.sdk/'bin/wblls',a.sdk/'bin/wbldbg',binary,vector]}}
 client=Client([a.sdk/'bin/wblls','--stdio','--compiler',a.compiler])
 try:
  client.lsp('initialize',{'processId':None,'rootUri':project.as_uri(),'capabilities':{}});client.lsp('initialized',{},True)
  client.lsp('textDocument/didOpen',{'textDocument':{'uri':source.as_uri(),'languageId':'wbl','version':1,'text':text}},True)
  diagnostics=client.wait(lambda x:x.get('method')=='textDocument/publishDiagnostics' and x['params'].get('uri')==source.as_uri());assert not diagnostics['params']['diagnostics'],diagnostics
  definition=client.lsp('textDocument/definition',{'textDocument':{'uri':source.as_uri()},'position':pos});assert binary.as_uri() in json.dumps(definition),definition
  signature=client.lsp('textDocument/signatureHelp',{'textDocument':{'uri':source.as_uri()},'position':pos});assert all(x in json.dumps(signature) for x in ['Copy','source','destination']),signature
  hover=client.lsp('textDocument/hover',{'textDocument':{'uri':source.as_uri()},'position':pos});assert 'Copy' in json.dumps(hover),hover
  vline=next(i for i,t in enumerate(text.splitlines()) if 'set call vector.Append' in t);vpos={'line':vline,'character':text.splitlines()[vline].index('Append')+1}
  vdef=client.lsp('textDocument/definition',{'textDocument':{'uri':source.as_uri()},'position':vpos});assert vector.as_uri() in json.dumps(vdef),vdef
  vsig=client.lsp('textDocument/signatureHelp',{'textDocument':{'uri':source.as_uri()},'position':vpos});assert all(n in json.dumps(vsig) for n in ['Append','vector','element']),vsig
  report['vector_LSP']={'definition':vdef,'signature':vsig,'result':'PASS'}
  h=hashlib.sha256(binary.read_bytes()).hexdigest()
  for version,(name,bad) in enumerate([('hash',text.replace(h,'0'*64)),('arity',text.replace('for source, destination','for source')),('result',text.replace('set call binary.Copy for source, destination','get call binary.Copy for source, destination to result')),('vector_hash',text.replace(hashlib.sha256(vector.read_bytes()).hexdigest(),'0'*64)),('vector_arity',text.replace('vector.Append for items, source','vector.Append for items'))],2):
   client.lsp('textDocument/didChange',{'textDocument':{'uri':source.as_uri(),'version':version},'contentChanges':[{'text':bad}]},True)
   diag=client.wait(lambda x:x.get('method')=='textDocument/publishDiagnostics' and x['params'].get('version')==version);assert diag['params']['diagnostics'],(name,diag);report[name]=diag
  client.lsp('shutdown',{});client.lsp('exit',{},True);report['LSP']={'definition':definition,'signature':signature,'hover':hover,'result':'PASS','log':client.log}
 finally:client.close()
 client=Client([a.sdk/'bin/wbldbg','--stdio','--gdb','/usr/bin/gdb'])
 try:
  client.dap('initialize',{'adapterID':'wbldbg','linesStartAt1':True,'columnsStartAt1':True});client.wait(lambda x:x.get('event')=='initialized')
  client.dap('launch',{'program':str(project/'app'),'cwd':str(project),'projectRoot':str(project),'sourceMap':str(project/'app.wblmap'),'stopOnEntry':False})
  # Break on the actual checked range-copy statement in the repaired library.
  libline=next(i+1 for i,t in enumerate(binary.read_text().splitlines()) if 'set call memory.__CopyRange' in t)
  bp=client.dap('setBreakpoints',{'source':{'path':str(binary)},'breakpoints':[{'line':libline}]});assert bp['breakpoints'][0]['verified'],bp
  client.dap('configurationDone',{});client.wait(lambda x:x.get('event')=='stopped')
  tid=client.dap('threads',{})['threads'][0]['id'];stack=client.dap('stackTrace',{'threadId':tid});assert stack['stackFrames'][0]['source']['path']==str(binary),stack
  client.dap('next',{'threadId':tid});client.wait(lambda x:x.get('event')=='stopped');stepped=client.dap('stackTrace',{'threadId':tid})
  client.dap('setBreakpoints',{'source':{'path':str(binary)},'breakpoints':[]})
  vl=vector.read_text().splitlines();start=next(i for i,t in enumerate(vl) if t.startswith('set to Append '));vline=next(i+1 for i in range(start,len(vl)) if 'set call __CopyElementInto' in vl[i])
  vbp=client.dap('setBreakpoints',{'source':{'path':str(vector)},'breakpoints':[{'line':vline}]});assert vbp['breakpoints'][0]['verified'],vbp
  client.dap('continue',{'threadId':tid});client.wait(lambda x:x.get('event')=='stopped');vstack=client.dap('stackTrace',{'threadId':tid});assert vstack['stackFrames'][0]['source']['path']==str(vector),vstack
  client.dap('next',{'threadId':tid});client.wait(lambda x:x.get('event')=='stopped');client.dap('setBreakpoints',{'source':{'path':str(vector)},'breakpoints':[]});report['vector_DAP']={'breakpoint':vbp,'stack':vstack,'result':'PASS'}
  client.dap('continue',{'threadId':tid});exited=client.wait(lambda x:x.get('event')=='exited');assert exited['body']['exitCode']==0,exited
  client.wait(lambda x:x.get('event')=='terminated');report['DAP']={'breakpoint':bp,'stack':stack,'after_step':stepped,'exit':exited,'result':'PASS','log':client.log}
 finally:client.close()
 assert source.read_text()==text and original.read_text()==original_text
 report['fixture']={'original_sha256':hashlib.sha256(original_text.encode()).hexdigest(),'derived_sha256':hashlib.sha256(text.encode()).hexdigest(),'compiler_command':command,'executable_sha256':hashlib.sha256((project/'app').read_bytes()).hexdigest()}
 a.output.write_text(json.dumps(report,indent=2)+'\n');print('PASS packaged WBLLS/WBLDBG: binary/vector navigation, signatures, diagnostics, breakpoints, stacks, steps and exit')
if __name__=='__main__':main()
