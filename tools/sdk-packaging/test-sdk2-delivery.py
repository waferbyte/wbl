#!/usr/bin/env python3
"""Maintained delivery-boundary negative controls; no downloads or installations."""
import argparse,hashlib,importlib.util,io,json,subprocess,sys,tarfile,tempfile,unittest
from pathlib import Path
ap=argparse.ArgumentParser();ap.add_argument('--output',type=Path,required=True);a=ap.parse_args();a.output.mkdir();HERE=Path(__file__).parent
spec=importlib.util.spec_from_file_location('qemu_recipe',HERE/'prerequisites/build-qemu.py');Q=importlib.util.module_from_spec(spec);spec.loader.exec_module(Q)
class Delivery(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(dir=a.output);self.root=Path(self.tmp.name);self.addCleanup(self.tmp.cleanup)
 def archive(self,name,link=None):
  p=self.root/'source.tar'
  with tarfile.open(p,'w')as t:
   x=tarfile.TarInfo('qemu-11.1.3/roms/edk2/EmulatorPkg/Unix/Host/X11IncludeHack');x.type=tarfile.SYMTYPE;x.linkname='/opt/X11/include';t.addfile(x)
   x=tarfile.TarInfo(name)
   if link is not None:x.type=tarfile.SYMTYPE;x.linkname=link;t.addfile(x)
   else:x.size=4;t.addfile(x,io.BytesIO(b'data'))
  return p
 def test_qemu_corrupt_source_refuses_before_staging(self):
  source=self.root/'bad';source.write_bytes(b'corrupt');out=self.root/'new';r=subprocess.run([sys.executable,'-B',str(HERE/'prerequisites/build-qemu.py'),'--source',str(source),'--patch',str(source),'--output',str(out)],capture_output=True);self.assertNotEqual(r.returncode,0);self.assertIn(b'checksum mismatch',r.stderr);self.assertFalse(out.exists())
 def test_qemu_source_parent_escape(self):
  dest=self.root/'dest';dest.mkdir();self.assertRaises(ValueError,Q.extract,self.archive('qemu-11.1.3/../escaped'),dest);self.assertEqual(list(dest.iterdir()),[])
 def test_qemu_source_absolute_escape(self):
  dest=self.root/'dest';dest.mkdir();self.assertRaises(ValueError,Q.extract,self.archive('/escaped'),dest);self.assertEqual(list(dest.iterdir()),[])
 def test_qemu_source_link_escape(self):
  dest=self.root/'dest';dest.mkdir();self.assertRaises(ValueError,Q.extract,self.archive('qemu-11.1.3/link','../../escaped'),dest);self.assertEqual(list(dest.iterdir()),[])
 def test_offline_mirror_rejects_untrusted_inputs_before_publication(self):
  cache=self.root/'cache';cache.mkdir();out=self.root/'mirror';r=subprocess.run([sys.executable,'-B',str(HERE/'prerequisites/make-offline-python-mirror.py'),'--cache',str(cache),'--apt-lists',str(cache),'--keyring',str(cache/'missing-key'),'--output',str(out)],capture_output=True);self.assertNotEqual(r.returncode,0);self.assertIn(b'trusted Ubuntu keyring missing',r.stderr);self.assertFalse(out.exists())
 def test_native_rebuild_existing_output_preserved(self):
  sdk=self.root/'sdk';sdk.mkdir();(sdk/'SDK_MANIFEST.json').write_text('{}');out=self.root/'user';out.mkdir();(out/'keep').write_text('keep');r=subprocess.run([sys.executable,'-B',str(HERE/'prerequisites/rebuild-native.py'),'--sdk',str(sdk),'--output',str(out)],capture_output=True);self.assertNotEqual(r.returncode,0);self.assertIn(b'output exists',r.stderr);self.assertEqual((out/'keep').read_text(),'keep')
result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Delivery));report=dict(status='PASS'if result.wasSuccessful()else'FAIL',testsRun=result.testsRun,failures=len(result.failures),errors=len(result.errors),skips=len(result.skipped));(a.output/'RESULTS.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report));raise SystemExit(not result.wasSuccessful())
