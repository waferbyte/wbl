#!/usr/bin/env python3
"""Maintained safety/atomic-publication tests for actual SDK candidate archives."""
import argparse,hashlib,importlib.util,io,json,os,subprocess,sys,tarfile,tempfile,unittest
from pathlib import Path
from unittest import mock
spec=importlib.util.spec_from_file_location('sdk_manager',Path(__file__).with_name('sdk2-manager.py'));M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)
if '--interrupt' in sys.argv:
 _,_,archive,dest,point=sys.argv
 M.install(Path(archive),dest,M.sha(archive),hook=lambda p:os._exit(71)if p==point else None);raise SystemExit(72)
ap=argparse.ArgumentParser();ap.add_argument('--archive',type=Path,required=True);ap.add_argument('--manifest-sha256',required=True);ap.add_argument('--output',type=Path,required=True);a=ap.parse_args();a.output.mkdir(exist_ok=False);rows=[]
class Safety(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory(prefix='sdk-manager-',dir=a.output);self.root=Path(self.tmp.name);self.dest=self.root/'Installed Ω space';self.addCleanup(self.tmp.cleanup)
 def install(self,**kw):return M.install(a.archive,str(self.dest),M.sha(a.archive),**kw)
 def test_install_verify_remove(self):
  self.install();M.inventory(self.dest,a.manifest_sha256);M.uninstall(str(self.dest),a.manifest_sha256);self.assertFalse(self.dest.exists())
 def test_existing_empty_and_nonempty(self):
  self.dest.mkdir();self.assertRaises(ValueError,self.install);(self.dest/'user').write_text('keep');self.assertRaises(ValueError,self.install);self.assertEqual((self.dest/'user').read_text(),'keep')
 def test_permissions_and_storage(self):
  self.assertRaises(ValueError,lambda:self.install(free=lambda _:0));self.assertFalse(self.dest.exists());self.root.chmod(0o500)
  try:self.assertRaises(PermissionError,self.install)
  finally:self.root.chmod(0o700)
 def test_architecture(self):
  with mock.patch.object(M.platform,'machine',return_value='aarch64'):self.assertRaises(ValueError,self.install)
 def test_corrupt_archive(self):
  corrupt=self.root/'corrupt.tar.gz';corrupt.write_bytes(a.archive.read_bytes()+b'changed');self.assertRaises(ValueError,lambda:M.install(corrupt,str(self.dest),M.sha(a.archive)));self.assertFalse(self.dest.exists())
 def test_symlink_traversal(self):
  target=self.root/'real';target.mkdir();self.dest.symlink_to(target,target_is_directory=True);self.assertRaises(ValueError,self.install);self.assertRaises(ValueError,lambda:M.install(a.archive,str(self.root/'missing/../escaped'),M.sha(a.archive)))
 def test_uninstall_preserves_unrelated_and_modified(self):
  self.install();p=self.dest/'user-project.wbl';p.write_text('unrelated');self.assertRaises(ValueError,lambda:M.uninstall(str(self.dest),a.manifest_sha256));self.assertEqual(p.read_text(),'unrelated');p.unlink()
  p=self.dest/'bin/wblc';old=p.read_bytes();p.write_bytes(old+b'changed');self.assertRaises(ValueError,lambda:M.uninstall(str(self.dest),a.manifest_sha256));self.assertTrue(self.dest.exists());p.write_bytes(old)
  self.assertRaises(ValueError,lambda:M.uninstall(str(self.dest),'0'*64));M.uninstall(str(self.dest),a.manifest_sha256)
 def test_handled_failures_cleanup_only_owned_stage(self):
  untouched=self.root/'user';untouched.write_text('keep')
  for point in ['staging','verified','published']:
   def fail(p):
    if p==point:raise OSError('injected IO failure')
   self.assertRaises(OSError,lambda:self.install(hook=fail));self.assertFalse(list(self.root.glob('.wbl-sdk-install-*')));self.assertEqual(untouched.read_text(),'keep')
   if point=='published':M.inventory(self.dest,a.manifest_sha256);M.uninstall(str(self.dest),a.manifest_sha256)
   else:self.assertFalse(self.dest.exists())
 def test_abrupt_install_interruptions(self):
  for point in ['staging','verified','published']:
   p=subprocess.run([sys.executable,'-B',__file__,'--interrupt',str(a.archive),str(self.dest),point],capture_output=True);self.assertEqual(p.returncode,71,p.stderr)
   staged=list(self.root.glob('.wbl-sdk-install-*'));self.assertEqual(len(staged),1);self.assertEqual(json.loads((staged[0]/'INSTALLATION_STAGING.json').read_text())['archiveSHA256'],M.sha(a.archive))
   if point=='published':M.inventory(self.dest,a.manifest_sha256);M.uninstall(str(self.dest),a.manifest_sha256)
   else:self.assertFalse(self.dest.exists())
   # Only this isolated owned test staging is disposable after recording state.
   import shutil;shutil.rmtree(staged[0])
 def test_bad_archive_members(self):
  for bad in ['../escape','/absolute',M.NAME+'/../escape',M.NAME+'/link',M.NAME+'/device',M.NAME+'/a//b','duplicate']:
   p=self.root/'bad.tar.gz'
   with tarfile.open(p,'w:gz')as t:
    r=tarfile.TarInfo(M.NAME);r.type=tarfile.DIRTYPE;r.mode=0o755;t.addfile(r)
    r=tarfile.TarInfo(bad if bad!='duplicate'else M.NAME+'/dup');r.mode=0o644
    if bad.endswith('/link'):r.type=tarfile.SYMTYPE;r.linkname='/outside'
    if bad.endswith('/device'):r.type=tarfile.CHRTYPE
    t.addfile(r,io.BytesIO())
    if bad=='duplicate':t.addfile(r,io.BytesIO())
   self.assertRaises(ValueError,lambda:M.install(p,str(self.dest),M.sha(p)));self.assertFalse(self.dest.exists());p.unlink()
 def test_interrupted_removal_preserves_quarantine(self):
  self.install()
  def fail(point):
   if point=='quarantined':raise OSError('injected interruption before SDK file removal')
  self.assertRaises(ValueError,lambda:M.uninstall(str(self.dest),a.manifest_sha256,hook=fail));self.assertFalse(self.dest.exists());q=list(self.root.glob('.wbl-sdk-removal-*'));self.assertEqual(len(q),1);M.inventory(q[0],a.manifest_sha256);M.uninstall(str(q[0]),a.manifest_sha256);self.assertFalse(q[0].exists())
 def test_side_by_side_existing_older_install(self):
  older=self.root/'1.1.0';older.mkdir();(older/'SDK_MANIFEST.json').write_text('{"sdkVersion":"1.1.0"}');before=M.sha(older/'SDK_MANIFEST.json');self.install();self.assertEqual(M.sha(older/'SDK_MANIFEST.json'),before);M.uninstall(str(self.dest),a.manifest_sha256);self.assertTrue(older.exists())
class Results(unittest.TextTestResult):
 def addSuccess(self,test):super().addSuccess(test);rows.append(dict(test=str(test),status='PASS'))
 def addFailure(self,test,err):super().addFailure(test,err);rows.append(dict(test=str(test),status='FAIL'))
 def addError(self,test,err):super().addError(test,err);rows.append(dict(test=str(test),status='ERROR'))
r=unittest.TextTestRunner(verbosity=2,resultclass=Results).run(unittest.defaultTestLoader.loadTestsFromTestCase(Safety));(a.output/'RESULTS.json').write_text(json.dumps(dict(status='PASS'if r.wasSuccessful()else'FAIL',tests=rows,testsRun=r.testsRun,failures=len(r.failures),errors=len(r.errors),skips=len(r.skipped)),indent=2)+'\n');raise SystemExit(0 if r.wasSuccessful()else 1)
