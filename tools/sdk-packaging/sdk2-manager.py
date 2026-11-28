#!/usr/bin/env python3
"""Offline create-only SDK installation and verified side-by-side removal.

An expected checksum must come from an independently trusted owner record.
Unsigned checksums establish integrity, not publisher authentication.
"""
import argparse,ctypes,errno,hashlib,json,os,platform,shutil,stat,subprocess,sys,tarfile,tempfile
from pathlib import Path,PurePosixPath

NAME='waferbyte-sdk-2.0.0-linux-x86_64'
MAX_BYTES=256*1024**2
EXPECTED={'bin/wblc':'122f9436a3467aa6ff815f3813a6eea357f5714ee750e244d7493d779cf474a6','bin/wblls':'07c1f4fdfe55c99d6478c85e6f8bfde1b5348dbeacc85171229549bc20cebe6e','bin/wbldbg':'c8ed0b9688fe7796b4003956acff6abc6a5227a58056566914c82472859c863e','bin/wbl-imports':'8ac4d0a3d4469f671b4cf5ff65ccb0d9596a582fd299078b240c861ffe3111f7','vscodium/waferbyte-language-0.9.0.vsix':'4bc516b013e80c0dd6896df008e780682937a04e5dfdad8ae565e4500a1d4ba5'}
def sha(p):
 h=hashlib.sha256()
 with Path(p).open('rb')as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def require(ok,msg):
 if not ok:raise ValueError(msg)
def destination(value):
 require('..'not in Path(value).parts,'parent traversal refused')
 p=Path(os.path.abspath(value));require(p.parent.is_dir(),'parent must exist')
 for q in [p,*p.parents]:require(not q.is_symlink(),'symlink destination/ancestor refused')
 require(p!=Path('/'),'filesystem root refused');return p

def checked_members(archive):
 seen=set();size=0;members=[]
 for m in archive:
  p=PurePosixPath(m.name)
  require(not p.is_absolute()and '..'not in p.parts and p.parts and p.parts[0]==NAME,'archive path escape')
  require(p.as_posix()==m.name.rstrip('/')and p.as_posix()not in seen,'noncanonical/duplicate archive path')
  require(m.isdir()or m.isfile(),'archive link/device/special entry refused')
  require(not getattr(m,'sparse',None)and m.size>=0,'sparse/negative archive entry refused')
  require(m.mode in [0o644,0o755]and not m.pax_headers,'unexpected archive metadata')
  seen.add(p.as_posix());size+=m.size;require(size<=MAX_BYTES and len(seen)<=10000,'archive exceeds bounded install profile');members.append(m)
 require(NAME in seen,'archive root missing');return members,size

def inventory(root,expected_manifest=None):
 require(root.is_dir()and not root.is_symlink(),'SDK directory required')
 p=root/'SDK_MANIFEST.json';require(p.is_file()and not p.is_symlink(),'manifest missing')
 if expected_manifest is not None:require(sha(p)==expected_manifest,'manifest checksum mismatch')
 m=json.loads(p.read_text());require(m.get('schema')=='waferbyte-sdk-manifest-v1'and m.get('sdkVersion')=='2.0.0','incorrect SDK identity')
 rows={r['path']:r for r in m['bundledFiles']};require(len(rows)==len(m['bundledFiles']),'duplicate manifest paths')
 copies={'SDK_MANIFEST.json','manifests/SDK_MANIFEST.json'};actual=set()
 for p in root.rglob('*'):
  require(not p.is_symlink(),'symlink in installation')
  require(p.is_file()or p.is_dir(),'special entry in installation')
  if p.is_file():actual.add(p.relative_to(root).as_posix())
 require(actual==set(rows)|copies,'installation has missing or unrelated files; preserve and reconcile before removal')
 require((root/'SDK_MANIFEST.json').read_bytes()==(root/'manifests/SDK_MANIFEST.json').read_bytes(),'manifest copies differ')
 for rel,r in rows.items():
  q=PurePosixPath(rel);require(not q.is_absolute()and '..'not in q.parts and q.as_posix()==rel,'unsafe manifest path')
  p=root/rel;require(p.stat().st_size==r['size']and sha(p)==r['sha256']and oct(stat.S_IMODE(p.stat().st_mode))==r['mode'],'modified installation file: '+rel)
 for rel,h in EXPECTED.items():require(sha(root/rel)==h,'incorrect qualified component: '+rel)
 return m

def rename_new(old,new):
 libc=ctypes.CDLL(None,use_errno=True);f=libc.renameat2;f.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
 if f(-100,os.fsencode(old),-100,os.fsencode(new),1)!=0:raise OSError(ctypes.get_errno(),'no-replace publication refused',str(new))
def sync_dir(p):
 fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def install(archive,dest,digest,hook=lambda _:None,free=lambda p:os.statvfs(p).f_bavail*os.statvfs(p).f_frsize):
 require(platform.system()=='Linux'and platform.machine()in ['x86_64','amd64'],'supported installation host is Linux x86-64')
 require(len(digest)==64 and sha(archive)==digest,'archive checksum mismatch')
 dest=destination(dest);require(not dest.exists(),'destination already exists; install versions side by side')
 with tarfile.open(archive)as tar:
  members,size=checked_members(tar);require(free(dest.parent)>=size+4*1024**2,'insufficient available storage')
  stage=Path(tempfile.mkdtemp(prefix='.wbl-sdk-install-',dir=dest.parent));marker=stage/'INSTALLATION_STAGING.json';marker.write_text(json.dumps(dict(schema='wbl-sdk-install-stage-v1',archiveSHA256=digest,destination=dest.name))+'\n')
  try:
   hook('staging')
   for m in members:
    p=stage.joinpath(*PurePosixPath(m.name).parts)
    if m.isdir():p.mkdir(parents=True,exist_ok=True);p.chmod(0o755)
    else:
     p.parent.mkdir(parents=True,exist_ok=True)
     with p.open('xb')as f:shutil.copyfileobj(tar.extractfile(m),f);f.flush();os.fsync(f.fileno())
     p.chmod(m.mode)
    hook('extracted:'+m.name)
   root=stage/NAME;inventory(root)
   subprocess.run([sys.executable,'-B',str(root/'tools/verify-sdk.py'),str(root)],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
   for p in sorted((p for p in root.rglob('*')if p.is_dir()),reverse=True):sync_dir(p)
   sync_dir(root);sync_dir(stage);hook('verified')
   require(destination(str(dest))==dest,'destination changed');rename_new(root,dest);sync_dir(dest.parent);hook('published')
   return dict(status='INSTALLED',directory=str(dest),manifestSHA256=sha(dest/'SDK_MANIFEST.json'),archiveSHA256=digest)
  finally:
   # Only this process's exclusively created private staging is removed. Published
   # SDK and any pre-existing destination are never rollback deletion targets.
   if stage.exists():shutil.rmtree(stage)

def uninstall(dest,expected_manifest,hook=lambda _:None):
 require(len(expected_manifest)==64,'expected manifest digest required')
 dest=destination(dest);m=inventory(dest,expected_manifest);hook('verified')
 quarantine=dest.parent/('.wbl-sdk-removal-'+os.urandom(12).hex());rename_new(dest,quarantine);sync_dir(dest.parent)
 try:
  inventory(quarantine,expected_manifest);hook('quarantined')
  rows=list(m['bundledFiles'])+[dict(path='manifests/SDK_MANIFEST.json',sha256=expected_manifest),dict(path='SDK_MANIFEST.json',sha256=expected_manifest)]
  for r in rows:
   p=quarantine/r['path'];require(p.is_file()and not p.is_symlink()and sha(p)==r['sha256'],'concurrent change; removal quarantined for inspection');p.unlink()
  for p in sorted((p for p in quarantine.rglob('*')if p.is_dir()),reverse=True):p.rmdir()
  quarantine.rmdir();sync_dir(dest.parent)
 except BaseException:
  # Never delete unknown/concurrently changed state. The explicit quarantine is
  # retained; automatic in-place restoration could overwrite another writer.
  raise ValueError('removal interrupted; retained quarantine '+str(quarantine))
 return dict(status='UNINSTALLED',directory=str(dest),manifestSHA256=expected_manifest)

# Capability probes are explicit, offline and read-only. A version match is not
# cryptographic publisher authentication; acquire dependencies as documented.
PROFILES={
 'minimal':[], 'editor':['code'], 'hosted-debug':['gdb'],
 'uefi-build':[], 'uefi-debug':['gdb','qemu-system-x86_64','ovmf'],
 'freestanding-object':[], 'native-embed':['gcc','ld','c-headers'],
 'freestanding-debug':['gdb','qemu-system-x86_64','nasm','ld','grub-mkimage','grub-data'],
 'source-native':['go','gcc','ld','c-headers'], 'source-extension':['node','npm']}
VERSIONS={'gdb':r'\b12\.1\b','gcc':r'\b11\.4\.0\b','ld':r'\b2\.38\b','nasm':r'\b2\.15\.05\b','grub-mkimage':r'\b2\.06\b','go':r'\bgo1\.27\.4\b','node':r'^v26\.13\.1\s*$','npm':r'^11\.20\.0\s*$'}
ACTIONS={'code':'Use the qualified official VS Code1.148.0 Linux x64 package from Microsoft, authenticate its digest, and select its bin/code path. No editor is required for ordinary hosted development.','minimal':'On supported Ubuntu22.04, obtain python3 through authenticated Ubuntu packages. Use an owned local filesystem with procfs, O_TMPFILE, renameat2 and directory fsync; keep projects outside SDK roots.','editor':'Obtain the qualified VS Code1.148.0 official Linux x64 package and verify its Microsoft update-API digest. Historical VSCodium builds are compatibility observations, not the current security-supported editor profile. See docs/PREREQUISITES.md; select waferbyte.sdkRoot.','gdb':'Install the Ubuntu22.04 gdb12.1 package through authenticated apt repositories; or select the qualified executable explicitly.','gcc':'Install Ubuntu22.04 gcc and libc6-dev through authenticated apt repositories.','ld':'Install Ubuntu22.04 binutils through authenticated apt repositories.','nasm':'Install Ubuntu22.04 nasm through authenticated apt repositories.','grub-mkimage':'Install Ubuntu22.04 grub-common and grub-pc-bin through authenticated apt repositories; no bootloader installation command is required.','qemu-system-x86_64':'Use the authenticated source-reconstruction route in docs/NATIVE_PREREQUISITES.md. Unpatched distro QEMU is not the qualified backport. Set waferbyte.qemuPath explicitly.','ovmf':'Install Ubuntu22.04 ovmf from authenticated apt repositories and select the qualified non-secure CODE/VARS pair explicitly.','grub-data':'Install Ubuntu22.04 grub-pc-bin. The native debug loader requires /usr/lib/grub/i386-pc data.','c-headers':'Install Ubuntu22.04 libc6-dev for native C embedding; generated context size/alignment must be queried.','go':'Obtain official Go1.27.4 linux-amd64 and verify the independently trusted official SHA256. No Go installation is required for ordinary WBL builds.','node':'Obtain official Node26.13.1 LTS and authenticate SHASUMS256.txt with its release-key signature. No separate Node is required to use the packaged editor extension.','npm':'Use npm11.20.0 supplied with the qualified Node26.13.1 archive and the exact package lock.'}
QUALIFIED_QEMU={'b018c802f5979afb0713d174fe83823214732dbb0008c768207f5c75e1c558f8','f0a772caa3a1d62fb8e5e2a5a65dbda39753e95ae03c1899c45cef01b641dee7'}
SOURCE_TOOL_SHA={'go': 'de0ae3e082ce7599eae4fb69fa2ef1e43b8f31ffd3fce62cdf81930aa9005050', 'node': 'd931c649850ffa7155b8ceffb400dc916ef325866e509cc52ae36e33e8fbb9a9', 'npm-cli': '8e5f6f3429f8cdbe693cdc29904e9d5a7b127a494bd15c804bd54c7403bfcbe7', 'npm-package': '61a7554a8e9eef42eca2ad2bee87ba3f34b3200368e2a681bdf186fb214cd780'}
QEMU_DATA_SHA={'bios.bin': '3dfd946d0c03ab0e022f84f10c3eb5f1dd507761f73e7d8067511ba35a10f776', 'bios-256k.bin': 'ae6f6aa973aaccc143f57aa960fb035fd9de4daee4ad0cd713322f8c259e7650', 'vgabios-stdvga.bin': 'e8fc9e55790dbe3cb31f019a3deb57206ba6c54f5e581adb2ab2677a9d391472', 'kvmvapic.bin': 'cdf057a71b07e3b52b19cbe210bdefa59250d01a9810b960f7fe1f98eed95a27', 'linuxboot_dma.bin': '9c49e255340c78fc12e54ed043462bca02fb7fca29b7cfab62ff88a5344b6950', 'multiboot_dma.bin': '46def003b1c413cc4a5880d858ca54456ad6978d5fdb6e1b7d086b2905a66df0', 'efi-e1000.rom': 'f37222fcdf0481bfbaf7a16d9aaf740aeb41d3d24c187801eb6e9a628cec0fc8'}
OVMF_SHA={'code':'3b687eaa323bc4f133df19f479d0b2f3c2f10efab4693c89c05139258e391079','vars':'6ed987af3a3c155be71665f510eae3e007eda9b8b94afd59d45e91c4a11565cc'}
EDITOR_SHA='ddb31f390f7a0bddfec09a731ab7e7fce974fe47bd85460c93a37325afb34a67'
def elf_host(path):
 import struct
 with Path(path).open('rb')as f:b=f.read(64)
 if b[:4]!=b'\x7fELF':return None
 if len(b)<64 or b[4]!=2 or b[5]!=1 or struct.unpack_from('<H',b,18)[0]!=62:return 'wrong-architecture'
 return 'x86_64'
def dynamic_dependencies(path):
 import struct
 with Path(path).open('rb')as f:
  h=f.read(64);offset=struct.unpack_from('<Q',h,32)[0];size,count=struct.unpack_from('<HH',h,54)
  for i in range(count):
   f.seek(offset+i*size);entry=f.read(size)
   if struct.unpack_from('<I',entry)[0]==3:
    start=struct.unpack_from('<Q',entry,8)[0];length=struct.unpack_from('<Q',entry,32)[0];f.seek(start);loader=f.read(length).rstrip(b'\0').decode()
    if not Path(loader).is_file():return False,'Missing ELF interpreter: '+loader
    result=subprocess.run([loader,'--list',str(Path(path).resolve())],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
    return result.returncode==0 and'not found'not in result.stdout,'Dynamic library closure resolved'if result.returncode==0 else result.stderr.strip()[:512]
 return True,'Static executable; no shared-library interpreter'

def doctor(root,profiles,overrides=None,firmware_code=None,firmware_vars=None,dest=None):
 import re
 overrides=overrides or {};checks=[]
 def add(key,ok,detail,action='',**extra):checks.append(dict(id=key,status='READY'if ok else'UNAVAILABLE',detail=detail,action=''if ok else action,**extra))
 add('python',sys.version_info>=(3,10),'Selected Python '+platform.python_version(),ACTIONS['minimal'])
 add('architecture',platform.system()=='Linux'and platform.machine()in ['x86_64','amd64'],'Observed '+platform.system()+' '+platform.machine(),'Use the qualified Ubuntu22.04.5 x86-64 host; other hosts are not qualified.')
 try:
  release={k:v.strip('"')for line in Path('/etc/os-release').read_text().splitlines()if'='in line for k,v in [line.split('=',1)]}
 except OSError:release={}
 add('host',release.get('ID')=='ubuntu'and release.get('VERSION_ID')=='22.04',release.get('PRETTY_NAME','Unknown distribution'),'Use Ubuntu22.04.5 with authenticated Jammy security updates; this is not all-Linux support.')
 add('procfs',Path('/proc/self/status').is_file()and Path('/proc/self/fd').is_dir(),'Linux procfs availability',ACTIONS['minimal'])
 try:
  m=inventory(root);add('sdk',True,'Exact installed component/inventory integrity verified; unsigned manifest is not publisher authentication',files=m['installedFileCount'])
 except (OSError,ValueError,KeyError,json.JSONDecodeError)as e:add('sdk',False,str(e),'Verify the package against the separately trusted candidate record and select one coherent installation.')
 if dest is not None:
  p=Path(dest);parent=p if p.exists()else p.parent
  try:free=os.statvfs(parent).f_bavail*os.statvfs(parent).f_frsize;ok=parent.is_dir()and os.access(parent,os.W_OK|os.X_OK)and free>=32*1024**2
  except OSError:ok=False;free=0
  add('destination',ok,'Destination parent permissions/32MiB available staging check; no files created','Choose an owned writable local parent with at least32MiB free for this candidate staging. Do not elevate privileges for user-local SDK installation.',availableBytes=free)
 requested=list(dict.fromkeys(profiles));needed=list(dict.fromkeys(n for p in requested for n in PROFILES[p]));supported_names=set(VERSIONS)|{'codium','code','qemu-system-x86_64'}
 require(set(overrides)<=supported_names,'unknown tool override; use a documented executable name')
 for name in needed:
  if name in ['ovmf','grub-data','c-headers']:continue
  value=overrides.get(name);path=value or shutil.which(name)
  action=ACTIONS.get(name,ACTIONS.get('editor',''))
  if not path or not Path(path).is_file()or not os.access(path,os.X_OK):add(name,False,'Executable missing or not executable',action,path=path);continue
  try:
   kind=elf_host(path)
   if kind=='wrong-architecture' or (kind is None and name in VERSIONS and name!='npm'):add(name,False,'Expected native little-endian ELF64 x86-64 executable; wrong architecture or wrapper',action,path=path);continue
   if name in ['go','node']:
    ok=sha(path)==SOURCE_TOOL_SHA[name];add(name,ok,'Exact qualified official '+('Go1.27.4'if name=='go'else'Node26.13.1')+' binary; inspected without executing tool startup',action,path=str(path));continue
   if name=='npm':
    script=Path(path).resolve();package=script.parent.parent/'package.json';ok=package.is_file()and sha(script)==SOURCE_TOOL_SHA['npm-cli']and sha(package)==SOURCE_TOOL_SHA['npm-package'];add(name,ok,'Qualified npm11.20.0 CLI/metadata; inspected without creating npm logs or cache',action,path=str(path));continue
   if name in ['codium','code']:
    # Read editor metadata instead of launching a graphical process/version CLI.
    p=Path(path).resolve();roots=[p.parent,p.parent.parent];found=False
    for home in roots:
     metadata=home/'resources/app/product.json';binary=home/name
     if metadata.is_file()and binary.is_file():
      d=json.loads(metadata.read_text());h=sha(binary);ok=name=='code'and d.get('version')=='1.148.0'and h==EDITOR_SHA
      add(name,ok,'Observed editor '+str(d.get('version'))+'; archive payload integrity pinned',action,path=str(p),sha256=h)
      if ok:
       ready,detail=dynamic_dependencies(binary);add('editor-libraries',ready,detail,'Install the documented Ubuntu editor runtime library packages; no separate Go/Node installation is required.')
      found=True;break
    if not found:add(name,False,'Qualified official archive layout not found; select its bin/code path',action,path=str(p))
    continue
   if name=='qemu-system-x86_64':
    if sha(path)not in QUALIFIED_QEMU:add(name,False,'QEMU bytes are not a qualified backport/reconstruction identity',action,path=path,sha256=sha(path));continue
    home=Path(path).resolve().parent.parent/'share/qemu';valid=all((home/n).is_file()and sha(home/n)==h for n,h in QEMU_DATA_SHA.items());add('qemu-data',valid,'Authenticated colocated BIOS/option-ROM inventory',action,path=str(home))
   args=[str(path),'version'if name=='go'else'--version'];env={k:v for k,v in os.environ.items()if k not in ['LD_PRELOAD','FAKEROOTKEY']};env.update(LC_ALL='C',GOTOOLCHAIN='local',GOENV='off')
   result=subprocess.run(args,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5,env=env)
   version=result.stdout.strip();ok=result.returncode==0and(re.search(VERSIONS[name],version)is not None if name in VERSIONS else'QEMU emulator'in version)
   add(name,ok,version[:512]if result.returncode==0 else'Version probe failed; inspect the declared shared-library/runtime package closure',action,path=str(path),exit=result.returncode)
  except subprocess.TimeoutExpired:add(name,False,'Version probe exceeded5seconds',action,path=str(path))
  except (OSError,ValueError,KeyError)as e:add(name,False,'Cannot inspect/run tool: '+str(e)+'. A missing ELF interpreter/shared library can prevent an existing executable from starting.',action,path=str(path))
 if'ovmf'in needed:
  for key,value,default in [('code',firmware_code,'/usr/share/OVMF/OVMF_CODE.fd'),('vars',firmware_vars,'/usr/share/OVMF/OVMF_VARS.fd')]:
   p=Path(value or default)
   try:ok=p.is_file()and sha(p)==OVMF_SHA[key]
   except OSError:ok=False
   add('ovmf-'+key,ok,'Qualified non-secure OVMF '+key+' identity',ACTIONS['ovmf'],path=str(p))
 if'grub-data'in needed:add('grub-data',all((Path('/usr/lib/grub/i386-pc')/n).is_file()for n in ['boot.img','biosdisk.mod','multiboot2.mod','fat.mod']), 'GRUB BIOS loader data inventory',ACTIONS['grub-data'])
 if'c-headers'in needed:add('c-headers',Path('/usr/include/stdio.h').is_file()and Path('/usr/include/stdlib.h').is_file(),'Native C standard headers',ACTIONS['c-headers'])
 ok=all(q['status']=='READY'for q in checks)
 return dict(schema='wbl-prerequisite-report-v1',status='READY'if ok else'UNAVAILABLE',profiles=requested,readOnly=True,networkAccess=False,automaticInstallation=False,checks=checks,authenticationBoundary='Compatibility/integrity observations only. Authenticate upstream packages, signatures and official checksums through docs/PREREQUISITES.md. No vulnerability-free or publisher-signature claim.',filesystemBoundary='Read-only checks do not prove write/atomic-operation behavior or a universal disk/RAM minimum; use the supported local filesystem contract.')

def main():
 ap=argparse.ArgumentParser(description=__doc__);sub=ap.add_subparsers(dest='command',required=True)
 p=sub.add_parser('install');p.add_argument('--archive',type=Path,required=True);p.add_argument('--sha256',required=True);p.add_argument('--destination',required=True)
 p=sub.add_parser('verify');p.add_argument('directory',type=Path);p.add_argument('--expect-manifest',required=True)
 p=sub.add_parser('uninstall');p.add_argument('directory');p.add_argument('--expect-manifest',required=True)
 p=sub.add_parser('doctor',help='Read-only offline checks for selected prerequisite profiles');p.add_argument('--sdk-root',type=Path,required=True);p.add_argument('--profile',action='append',choices=sorted(PROFILES),default=[]);p.add_argument('--tool',action='append',default=[],metavar='NAME=PATH');p.add_argument('--firmware-code');p.add_argument('--firmware-vars');p.add_argument('--destination',type=Path);p.add_argument('--json',action='store_true')
 a=ap.parse_args()
 try:
  if a.command=='doctor':
   overrides={}
   for value in a.tool:
    name,separator,path=value.partition('=');require(separator and path and name not in overrides,'tool override must be a unique NAME=PATH');overrides[name]=path
   r=doctor(a.sdk_root,a.profile or['minimal'],overrides,a.firmware_code,a.firmware_vars,a.destination)
   if a.json:print(json.dumps(r))
   else:
    print('WBL prerequisites: '+r['status']+' ('+', '.join(r['profiles'])+')')
    for q in r['checks']:
     print(q['status']+' '+q['id']+': '+q['detail'])
     if q['action']:print('  '+q['action'])
    print(r['authenticationBoundary'])
   return 0 if r['status']=='READY'else 2
  if a.command=='install':r=install(a.archive,a.destination,a.sha256)
  elif a.command=='uninstall':r=uninstall(a.directory,a.expect_manifest)
  else:m=inventory(destination(str(a.directory)),a.expect_manifest);r=dict(status='VERIFIED',directory=str(a.directory),files=m['installedFileCount'])
  print(json.dumps(r));return 0
 except (OSError,ValueError,KeyError,tarfile.TarError,subprocess.SubprocessError)as e:print(json.dumps(dict(status='REFUSED',error=str(e))),file=sys.stderr);return 2
if __name__=='__main__':raise SystemExit(main())
