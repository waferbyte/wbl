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

# Publisher authentication uses GnuPG, never WBL import hashing as a trust root.
RELEASE_SCHEMA='waferbyte.sdk.release.v1'
POLICY_SCHEMA='waferbyte.publisher.policy.v1'

def canonical_json(value):
 return (json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)+'\n').encode('ascii')

def strict_json(path,maximum=1024*1024):
 def pairs(items):
  result={}
  for key,value in items:
   require(key not in result,'duplicate JSON key: '+key);result[key]=value
  return result
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  require(stat.S_ISREG(os.fstat(fd).st_mode),'metadata must be a regular file');b=os.read(fd,maximum+1)
 finally:os.close(fd)
 require(len(b)<=maximum,'metadata exceeds bounded profile')
 value=json.loads(b.decode('ascii'),object_pairs_hook=pairs,parse_float=lambda _:(_ for _ in()).throw(ValueError('floating point metadata forbidden')),parse_constant=lambda _:(_ for _ in()).throw(ValueError('non-finite JSON number')))
 require(canonical_json(value)==b,'metadata must use exact canonical ASCII JSON serialization')
 return value

def fields(value,names):require(type(value)is dict and set(value)==set(names.split()),'unknown or missing metadata fields')
def integer(value,minimum=0,maximum=2**53-1):require(type(value)is int and minimum<=value<=maximum,'invalid bounded integer')
def hex_value(value,length):
 import re
 require(type(value)is str and re.fullmatch('[0-9a-f]{'+str(length)+'}',value)is not None,'invalid hexadecimal identity')
def release_time(value):
 import datetime,re
 require(type(value)is str and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',value)is not None,'invalid UTC timestamp')
 return int(datetime.datetime.strptime(value,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=datetime.timezone.utc).timestamp())
def release_name(value):
 import re
 require(type(value)is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}',value)is not None and '..'not in value,'unsafe artifact or release name')
 stem=value.split('.')[0].upper();require(stem not in ['CON','PRN','AUX','NUL',*['COM'+str(i)for i in range(1,10)],*['LPT'+str(i)for i in range(1,10)]],'reserved cross-platform name')

def validate_release(m,p,expected,test_only,now):
 fields(m,'schema environment product releaseId sdkVersion channel sequence issuedUTC expiresUTC host targets components source contracts inventories files')
 fields(p,'schema environment product minimumSequence allowedChannels keys')
 require(m['schema']==RELEASE_SCHEMA and p['schema']==POLICY_SCHEMA,'unsupported release/policy schema')
 mode='test'if test_only else'production'
 require(m['environment']==p['environment']==mode,'test/production trust domains must not cross')
 require(m['product']==p['product']=='waferbyte-sdk','wrong signed product identity')
 release_name(m['releaseId']);require(m['releaseId']==expected,'unexpected release identity')
 require(type(m['sdkVersion'])is str and m['sdkVersion']=='2.0.0','unsupported SDK release identity')
 integer(m['sequence'],1);integer(p['minimumSequence'],1);require(m['sequence']>=p['minimumSequence'],'replayed release below trusted sequence floor')
 require(type(p['allowedChannels'])is list and p['allowedChannels']and all(type(c)is str for c in p['allowedChannels'])and len(set(p['allowedChannels']))==len(p['allowedChannels']),'ambiguous channel policy')
 require(m['channel']in p['allowedChannels']and m['channel']in ['qualification','candidate','stable'],'unapproved release channel')
 require((m['channel']=='qualification')==test_only,'qualification channel is test-only')
 issued,expires=release_time(m['issuedUTC']),release_time(m['expiresUTC']);require(issued<=now<expires and expires>issued,'release validity window expired or not yet valid; check clock and trusted updates')
 fields(m['host'],'os architecture distribution release');require(m['host']==dict(os='linux',architecture='x86_64',distribution='ubuntu',release='22.04.5'),'unsupported signed host identity')
 require(m['targets']==sorted(['x86_64-linux-hosted','x86_64-uefi','x86_64-freestanding']),'unexpected target inventory')
 fields(m['contracts'],'language toolingAPI nativeDescriptorABI');integer(m['contracts']['toolingAPI'],1,1);integer(m['contracts']['nativeDescriptorABI'],1,1);require(m['contracts']==dict(language='1.2',toolingAPI=1,nativeDescriptorABI=1),'incompatible language/API/ABI contract')
 require(type(m['components'])is list and len(m['components'])==5,'complete five-component inventory required')
 expected_versions={'wblc':'1.2.0','wblls':'0.6.0','wbldbg':'0.4.0','wbl-imports':'1.0.2','extension':'0.9.0'}
 names=[]
 for r in m['components']:
  fields(r,'name version sha256');require(type(r['name'])is str and r['name']in expected_versions and r['version']==expected_versions[r['name']],'incorrect component identity');hex_value(r['sha256'],64);names.append(r['name'])
 require(names==sorted(expected_versions),'duplicate or ambiguous component inventory')
 expected_hashes={n:EXPECTED['vscodium/waferbyte-language-0.9.0.vsix'if n=='extension'else'bin/'+n]for n in expected_versions}
 require(all(r['sha256']==expected_hashes[r['name']]for r in m['components']),'component version has an incorrect qualified content identity')

 fields(m['source'],'languageCommit componentToolsCommit packagingCommit packagingTree verificationToolsCommit')
 for h in m['source'].values():hex_value(h,40)
 fields(m['inventories'],'sdkManifestSHA256 publicLibraryManifestSHA256 dependencyInventorySHA256 licenseInventorySHA256')
 for h in m['inventories'].values():hex_value(h,64)
 require(type(m['files'])is list and 3<=len(m['files'])<=32,'bounded release artifact inventory required');names=[];roles=[]
 for r in m['files']:
  fields(r,'name role bytes sha256');release_name(r['name']);hex_value(r['sha256'],64);integer(r['bytes'],1,256*1024**2);require(r['role']in ['sdk-archive','sdk-manager','verification-manager','website-handover','dependency-inventory','license-inventory','documentation'],'unknown artifact role');names.append(r['name']);roles.append(r['role'])
 require(names==sorted(names)and len({n.casefold()for n in names})==len(names)and len(set(roles))==len(roles),'duplicate, unsorted or case-ambiguous artifact inventory')
 require({'sdk-archive','sdk-manager','verification-manager'}<=set(roles),'required signed artifacts missing')
 require(type(p['keys'])is list and 1<=len(p['keys'])<=8,'publisher policy is unconfigured; owner trust establishment required')
 seen=[]
 for k in p['keys']:
  fields(k,'primary signers status');require(type(k['primary'])is str,'invalid primary fingerprint');hex_value(k['primary'].lower(),40);require(k['primary']==k['primary'].upper(),'fingerprints must be full uppercase');require(k['status']in ['active','revoked'],'unknown key status');require(type(k['signers'])is list and k['signers']and all(type(f)is str for f in k['signers'])and len(set(k['signers']))==len(k['signers']),'ambiguous signing subkeys')
  for f in k['signers']:hex_value(f.lower(),40);require(f==f.upper()and f!=k['primary'],'exact separate signing-subkey fingerprint required')
  seen.append(k['primary'])
 require(len(set(seen))==len(seen),'duplicate publisher primary keys')

def verify_release(manifest,signature,public_key,policy,expected,artifacts,test_only=False,gpg=None,clock=None,expected_primary=None):
 import time
 require(type(expected_primary)is str,'independently trusted full primary fingerprint required');hex_value(expected_primary.lower(),40);require(expected_primary==expected_primary.upper(),'full primary fingerprint must be uppercase')
 now=int(time.time()if clock is None else clock);m=strict_json(manifest);p=strict_json(policy);validate_release(m,p,expected,test_only,now)
 require(Path(signature).is_file()and 0<Path(signature).stat().st_size<=65536,'detached signature missing or oversized')
 require(Path(public_key).is_file()and 0<Path(public_key).stat().st_size<=256*1024,'public key missing or oversized')
 executable=gpg or shutil.which('gpg');require(executable,'independently trusted GnuPG gpg is required; install Ubuntu gpg, not only gpgv')
 def bounded(path,limit):
  with Path(path).open('rb')as stream:b=stream.read(limit+1)
  require(0<len(b)<=limit,'signature/key input exceeds bounded profile');return b
 signature_bytes=bounded(signature,65536);key_bytes=bounded(public_key,256*1024)
 # Isolated public-only verification state; no user keyring, keyservers or agents.
 with tempfile.TemporaryDirectory(prefix='wbl-release-public-')as temp:
  signed=Path(temp)/'manifest.json';signed.write_bytes(canonical_json(m));sig=Path(temp)/'manifest.sig';sig.write_bytes(signature_bytes);key=Path(temp)/'public.pgp';key.write_bytes(key_bytes)
  env=dict(PATH=os.environ.get('PATH','/usr/bin:/bin'),HOME=temp,GNUPGHOME=temp,LC_ALL='C')
  base=[str(executable),'--no-options','--homedir',temp,'--batch','--no-tty','--no-autostart','--no-auto-key-retrieve','--auto-key-locate','clear']
  def run(args):
   q=subprocess.run(base+args,capture_output=True,text=True,timeout=15,env=env);require(q.returncode==0,'GnuPG verification/key inspection refused: '+q.stderr[-1200:]);return q.stdout
  listing=run(['--with-colons','--with-fingerprint','--with-subkey-fingerprint','--show-keys',str(key)]);require(not any(s.startswith(('sec:','ssb:'))for s in listing.splitlines()),'private signing material is forbidden in verification inputs')
  run(['--import-options','import-minimal','--import',str(key)])
  listing=run(['--with-colons','--with-fingerprint','--with-subkey-fingerprint','--list-keys']);records={};primary=[];current=None
  for line in listing.splitlines():
   f=line.split(':')
   if f[0]in ['pub','sub']:current=f
   elif f[0]=='fpr'and current is not None:
    records[f[9]]=current
    if current[0]=='pub':primary.append(f[9])
    current=None
  require(len(primary)==1 and primary[0]==expected_primary,'exactly one independently pinned publisher primary key required')
  allowed=[k for k in p['keys']if k['primary']==primary[0]and k['status']=='active'];require(len(allowed)==1,'substituted, revoked or untrusted publisher primary key')
  status=run(['--status-fd','1','--verify',str(sig),str(signed)]);lines=[line.split()[1:]for line in status.splitlines()if line.startswith('[GNUPG:] ')]
  forbidden={'BADSIG','ERRSIG','NO_PUBKEY','EXPKEYSIG','EXPSIG','REVKEYSIG','KEYREVOKED','KEYEXPIRED','SIGEXPIRED','FAILURE','ERROR','NODATA','UNEXPECTED'};require(not any(r[0]in forbidden for r in lines),'expired, revoked, invalid or ambiguous signature')
  valid=[r for r in lines if r[0]=='VALIDSIG'];require(len(valid)==1,'exactly one valid detached signature required');v=valid[0];require(len(v)==11 and v[7]=='22'and v[8]=='8'and v[9]=='00'and v[5]=='4','unsupported signature parameters; require binary OpenPGP v4 Ed25519/SHA256')
  require(v[10]==primary[0]and v[1]in allowed[0]['signers'],'wrong signing subkey or primary identity')
  for fingerprint in [primary[0],v[1]]:
   require(fingerprint in records,'signer/key record missing');r=records[fingerprint];require(r[1]not in ['r','e','d','i']and r[3]=='22'and len(r)>16and r[16]=='ed25519','unusable or unsupported publisher key')
   require(not r[6]or int(r[6])>now,'publisher key expired')
  require('s'in records[v[1]][11].lower(),'selected subkey lacks signing capability')
  require(int(v[3])<=now and(int(v[4])==0 or int(v[4])>now),'signature timestamp invalid/expired')
  signer=v[1];anchor=primary[0]
 # No archive extraction or downloaded-code execution occurs here.
 root=Path(artifacts).absolute();require(root.is_dir()and all(not q.is_symlink()for q in [root,*root.parents]),'artifact directory/ancestors must not be symlinks')
 fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);checked=[]
 try:
  for r in m['files']:
   f=os.open(r['name'],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
   try:
    before=os.fstat(f);require(stat.S_ISREG(before.st_mode)and before.st_size==r['bytes'],'artifact missing, non-regular or incorrect size: '+r['name']);h=hashlib.sha256();copied=0
    while True:
     b=os.read(f,1024*1024)
     if not b:break
     copied+=len(b);require(copied<=r['bytes'],'artifact grew during verification');h.update(b)
    after=os.fstat(f);require((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),'artifact changed during verification');require(h.hexdigest()==r['sha256'],'artifact SHA256 mismatch: '+r['name']);checked.append(r['name'])
   finally:os.close(f)
 finally:os.close(fd)
 return dict(status='AUTHENTICATED_TEST_FIXTURE'if test_only else'AUTHENTICATED_RELEASE',releaseId=m['releaseId'],sequence=m['sequence'],primaryFingerprint=anchor,signingFingerprint=signer,verifiedFiles=checked,manifestSHA256=hashlib.sha256(canonical_json(m)).hexdigest(),networkAccess=False,installationPerformed=False,freshnessBoundary='Only the supplied trusted policy/key snapshot, expected release, sequence floor and local clock are checked; offline verification cannot discover newer releases or later revocations.')

def main():
 ap=argparse.ArgumentParser(description=__doc__);sub=ap.add_subparsers(dest='command',required=True)
 p=sub.add_parser('install');p.add_argument('--archive',type=Path,required=True);p.add_argument('--sha256',required=True);p.add_argument('--destination',required=True)
 p=sub.add_parser('verify');p.add_argument('directory',type=Path);p.add_argument('--expect-manifest',required=True)
 p=sub.add_parser('uninstall');p.add_argument('directory');p.add_argument('--expect-manifest',required=True)
 p=sub.add_parser('doctor',help='Read-only offline checks for selected prerequisite profiles');p.add_argument('--sdk-root',type=Path,required=True);p.add_argument('--profile',action='append',choices=sorted(PROFILES),default=[]);p.add_argument('--tool',action='append',default=[],metavar='NAME=PATH');p.add_argument('--firmware-code');p.add_argument('--firmware-vars');p.add_argument('--destination',type=Path);p.add_argument('--json',action='store_true')
 p=sub.add_parser('verify-release',help='Authenticate a detached OpenPGP release before installation; bootstrap this manager with trusted GnuPG first');p.add_argument('--manifest',type=Path,required=True);p.add_argument('--signature',type=Path,required=True);p.add_argument('--public-key',type=Path,required=True);p.add_argument('--policy',type=Path,required=True);p.add_argument('--expected-release',required=True);p.add_argument('--artifacts',type=Path,required=True);p.add_argument('--gpg');p.add_argument('--expected-primary',required=True);p.add_argument('--test-only',action='store_true')
 a=ap.parse_args()
 try:
  if a.command=='verify-release':
   print(json.dumps(verify_release(a.manifest,a.signature,a.public_key,a.policy,a.expected_release,a.artifacts,a.test_only,a.gpg,expected_primary=a.expected_primary)));return 0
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
