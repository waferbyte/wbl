#!/usr/bin/env python3
"""Directed offline prerequisite discovery/refusal tests against a real installed SDK."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,os,shutil,struct,subprocess,tempfile,unittest
from unittest import mock
spec=importlib.util.spec_from_file_location('manager',Path(__file__).with_name('sdk2-manager.py'));M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)
p=argparse.ArgumentParser();p.add_argument('--sdk',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();a.output.mkdir(exist_ok=False);rows=[]
class Prerequisites(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory(dir=a.output);self.root=Path(self.tmp.name);self.addCleanup(self.tmp.cleanup)
 def check(self,profiles=None,**kw):return M.doctor(a.sdk,profiles or['minimal'],**kw)
 def row(self,r,name):return next(q for q in r['checks']if q['id']==name)
 def test_minimal_real_install_offline(self):
  r=self.check();self.assertEqual(r['status'],'READY');self.assertTrue(r['readOnly']);self.assertFalse(r['networkAccess']);self.assertFalse(r['automaticInstallation'])
 def test_read_only_no_sdk_or_home_mutation(self):
  def inventory(p):return {str(f.relative_to(p)):(f.stat().st_size,f.stat().st_mtime_ns,hashlib.sha256(f.read_bytes()).hexdigest())for f in p.rglob('*')if f.is_file()}
  before=inventory(a.sdk);self.check();self.assertEqual(before,inventory(a.sdk));self.assertEqual(list(self.root.iterdir()),[])
 def test_missing_optional_does_not_block_minimal(self):
  with mock.patch.object(M.shutil,'which',return_value=None):
   self.assertEqual(self.check()['status'],'READY');r=self.check(['editor']);self.assertEqual(self.row(r,'code')['status'],'UNAVAILABLE')
 def test_unsupported_architecture(self):
  with mock.patch.object(M.platform,'machine',return_value='aarch64'):self.assertEqual(self.row(self.check(),'architecture')['status'],'UNAVAILABLE')
 def test_unsupported_host(self):
  original=M.Path.read_text
  def text(path,*args,**kw):return 'ID=debian\nVERSION_ID="12"\n'if str(path)=='/etc/os-release'else original(path,*args,**kw)
  with mock.patch.object(M.Path,'read_text',text):self.assertEqual(self.row(self.check(),'host')['status'],'UNAVAILABLE')
 def test_incompatible_python(self):
  with mock.patch.object(M.sys,'version_info',(3,9,0)):self.assertEqual(self.row(self.check(),'python')['status'],'UNAVAILABLE')
 def test_wrong_executable_selected(self):
  p=self.root/'gdb';shutil.copy2('/bin/true',p);r=self.check(['hosted-debug'],overrides={'gdb':str(p)});self.assertEqual(self.row(r,'gdb')['status'],'UNAVAILABLE');self.assertTrue(self.row(r,'gdb')['action'])
 def test_script_spoofing_version_rejected(self):
  p=self.root/'gdb';p.write_text('#!/bin/sh\necho "GNU gdb12.1"\n');p.chmod(0o755);r=self.check(['hosted-debug'],overrides={'gdb':str(p)});self.assertEqual(self.row(r,'gdb')['status'],'UNAVAILABLE')
 def test_wrong_native_architecture_not_executed(self):
  p=self.root/'gdb';b=bytearray(Path('/bin/true').read_bytes());struct.pack_into('<H',b,18,183);p.write_bytes(b);p.chmod(0o755);r=self.check(['hosted-debug'],overrides={'gdb':str(p)});self.assertIn('architecture',self.row(r,'gdb')['detail']);self.assertEqual(self.row(r,'gdb')['status'],'UNAVAILABLE')
 def test_missing_elf_interpreter(self):
  p=self.root/'gdb';b=Path('/bin/true').read_bytes();self.assertIn(b'/lib64/ld-linux-x86-64.so.2',b);p.write_bytes(b.replace(b'/lib64/ld-linux-x86-64.so.2',b'/absent/ld-linux-x86-64.so',1));p.chmod(0o755);r=self.check(['hosted-debug'],overrides={'gdb':str(p)});self.assertEqual(self.row(r,'gdb')['status'],'UNAVAILABLE');self.assertIn('interpreter',self.row(r,'gdb')['detail'])
 def test_incompatible_version_and_missing_shared_library(self):
  tool='/bin/true'
  for code,out,err in [(0,'GNU gdb99.0',''),(127,'','error while loading shared libraries: libpython3.10.so: not found')]:
   with mock.patch.object(M.subprocess,'run',return_value=subprocess.CompletedProcess([],code,out,err)):
    r=self.check(['hosted-debug'],overrides={'gdb':tool});self.assertEqual(self.row(r,'gdb')['status'],'UNAVAILABLE');self.assertTrue(self.row(r,'gdb')['action'])
 def test_version_probe_timeout(self):
  with mock.patch.object(M.subprocess,'run',side_effect=subprocess.TimeoutExpired([],5)):
   r=self.check(['hosted-debug'],overrides={'gdb':'/bin/true'});self.assertIn('exceeded',self.row(r,'gdb')['detail'])
 def test_unqualified_qemu_rejected_before_execution(self):
  with mock.patch.object(M.subprocess,'run',side_effect=AssertionError('must not execute unknown QEMU')):
   with mock.patch.object(M.shutil,'which',return_value=None):r=self.check(['uefi-debug'],overrides={'qemu-system-x86_64':'/bin/true'})
  self.assertEqual(self.row(r,'qemu-system-x86_64')['status'],'UNAVAILABLE')
 def test_wrong_firmware_and_missing_grub(self):
  f=self.root/'firmware';f.write_bytes(b'corrupt');r=self.check(['uefi-debug'],firmware_code=str(f),firmware_vars=str(f));self.assertEqual(self.row(r,'ovmf-code')['status'],'UNAVAILABLE');self.assertEqual(self.row(r,'ovmf-vars')['status'],'UNAVAILABLE')
 def test_readonly_destination(self):
  self.root.chmod(0o500)
  try:self.assertEqual(self.row(self.check(dest=self.root/'new'),'destination')['status'],'UNAVAILABLE')
  finally:self.root.chmod(0o700)
 def test_insufficient_storage(self):
  q=type('statvfs',(),dict(f_bavail=0,f_frsize=4096))()
  with mock.patch.object(M.os,'statvfs',return_value=q):self.assertEqual(self.row(self.check(dest=self.root/'new'),'destination')['status'],'UNAVAILABLE')
 def test_unknown_override_refused(self):self.assertRaises(ValueError,lambda:self.check(overrides={'unknown':'/bin/true'}))
 def test_cli_human_json_help_and_invalid_profile(self):
  command=[M.sys.executable,'-B',str(Path(__file__).with_name('sdk2-manager.py'))]
  for args,code in [(['doctor','--help'],0),(['doctor','--sdk-root',str(a.sdk)],0),(['doctor','--sdk-root',str(a.sdk),'--json'],0),(['doctor','--sdk-root',str(a.sdk),'--profile','unsupported'],2)]:
   r=subprocess.run(command+args,capture_output=True,text=True);self.assertEqual(r.returncode,code,r.stderr)
   if'--json'in args:self.assertEqual(json.loads(r.stdout)['status'],'READY')
class Results(unittest.TextTestResult):
 def addSuccess(self,t):super().addSuccess(t);rows.append(dict(test=str(t),status='PASS'))
 def addFailure(self,t,e):super().addFailure(t,e);rows.append(dict(test=str(t),status='FAIL'))
 def addError(self,t,e):super().addError(t,e);rows.append(dict(test=str(t),status='ERROR'))
r=unittest.TextTestRunner(verbosity=2,resultclass=Results).run(unittest.defaultTestLoader.loadTestsFromTestCase(Prerequisites));(a.output/'RESULTS.json').write_text(json.dumps(dict(status='PASS'if r.wasSuccessful()else'FAIL',testsRun=r.testsRun,failures=len(r.failures),errors=len(r.errors),skips=len(r.skipped),tests=rows),indent=2)+'\n');raise SystemExit(0 if r.wasSuccessful()else 1)
