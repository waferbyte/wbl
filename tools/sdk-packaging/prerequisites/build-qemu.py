#!/usr/bin/env python3
"""Offline reconstruction of the qualified upstream QEMU TCG backport.

Authenticate the official source signature and patch provenance before invocation.
This creates an owned output directory only; it never installs globally or downloads.
The output is for local use. Redistribution approval/source/license review is separate.
"""
from pathlib import Path,PurePosixPath
import argparse,hashlib,json,os,shutil,subprocess,tarfile,time
BASE='5a8289c7940dc77d3873c81a6c29ba3afe1446fc9d36e77fa1658cdbecb84b22'
PATCHES={'17e2ebbdc516944ce2c63abd4c5d436b29e07e2189400fb0a942ae16fc408c56','a93e712c3a8c7a6214d64bf9c72d12c60431044909d4ac97b12de47af6204f4c'}
BEFORE='a659c9afd23e665296ce565773c90d969157e3b891cdbf48325b977df176351a'
AFTER='82d12b573ffc68ac280d8f8da0009fafcc40de871a6e82649544d73b719e46e4'
def sha(p):
 h=hashlib.sha256()
 with Path(p).open('rb')as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def require(ok,message):
 if not ok:raise ValueError(message)
def extract(archive,dest):
 with tarfile.open(archive)as t:
  all_members=t.getmembers();omitted=[m for m in all_members if m.name=='qemu-11.1.3/roms/edk2/EmulatorPkg/Unix/Host/X11IncludeHack'];require(len(omitted)==1 and omitted[0].issym()and omitted[0].linkname=='/opt/X11/include','expected unused macOS EDK2 fixture link changed');members=[m for m in all_members if m not in omitted];seen=set();links=set();total=0
  for m in members:
   p=PurePosixPath(m.name);require(not p.is_absolute()and '..'not in p.parts and p.parts[0]=='qemu-11.1.3','source archive boundary refused');require(m.name not in seen,'duplicate source member');seen.add(m.name);require(m.isfile()or m.isdir()or m.issym(),'special source entry refused');total+=m.size
   if m.issym():
    require(not PurePosixPath(m.linkname).is_absolute(),'absolute source link refused');resolved=[]
    for part in [*p.parent.parts,*PurePosixPath(m.linkname).parts]:
     if part=='..':require(bool(resolved),'source link escape');resolved.pop()
     elif part!='.':resolved.append(part)
    require(resolved and resolved[0]=='qemu-11.1.3','source link escape');links.add(m.name)
  require(total<3*1024**3 and len(members)<100000,'source exceeds reconstruction bounds')
  for m in members:require(not any(str(parent)in links for parent in PurePosixPath(m.name).parents),'source entry below symlink refused')
  # All member/link paths checked before writing to a newly owned empty directory.
  for m in members:
   p=dest.joinpath(*PurePosixPath(m.name).parts)
   if m.isdir():p.mkdir(parents=True,exist_ok=True);p.chmod(0o755)
   elif m.issym():p.parent.mkdir(parents=True,exist_ok=True);p.symlink_to(m.linkname)
   else:
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb')as f:shutil.copyfileobj(t.extractfile(m),f)
    p.chmod(0o755 if m.mode&0o111 else 0o644)
 return dest/'qemu-11.1.3'
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--source',type=Path,required=True);ap.add_argument('--patch',type=Path,required=True);ap.add_argument('--output',type=Path,required=True);a=ap.parse_args()
 require(sha(a.source)==BASE,'official source checksum mismatch; verify upstream signature first');require(sha(a.patch)in PATCHES,'upstream patch serialization checksum mismatch');require(not a.output.exists(),'output already exists; refuse replacement');require(shutil.disk_usage(a.output.parent).free>=4*1024**3,'at least4GiB scratch needed for this bounded source reconstruction')
 missing=[n for n in ['patch','gcc','g++','make','ninja','pkg-config','python3','bzip2']if shutil.which(n)is None];require(not missing,'missing documented QEMU source-build prerequisites: '+', '.join(missing));os.environ['SOURCE_DATE_EPOCH']='1793186090';a.output.mkdir(mode=0o700);(a.output/'RECONSTRUCTION_OWNERSHIP.json').write_text(json.dumps(dict(schema='wbl-qemu-reconstruction-stage-v1',sourceSHA256=BASE,upstreamFix='33e7c328e0ed776703fd4dc0ff222194e70f601d'))+'\n');rows=[]
 def run(label,args,cwd):
  started=time.monotonic();p=subprocess.run(args,cwd=cwd,capture_output=True,text=True);rows.append(dict(label=label,command=args,exit=p.returncode,seconds=time.monotonic()-started,stdout=p.stdout,stderr=p.stderr));(a.output/'COMMANDS.json').write_text(json.dumps(rows,indent=2)+'\n');require(p.returncode==0,label+' failed; inspect owned COMMANDS.json')
 source=extract(a.source,a.output);source.rename(a.output/'source');source=a.output/'source';require(sha(source/'accel/tcg/cpu-exec.c')==BEFORE,'stable source differs from qualified authority')
 run('apply-upstream-fix',['patch','--batch','--forward','-p1','-i',str(a.patch.resolve())],source);require(sha(source/'accel/tcg/cpu-exec.c')==AFTER,'patched production source differs from qualified backport')
 build=a.output/'build';build.mkdir()
 run('configure',['../source/configure','--python=/usr/bin/python3','--target-list=x86_64-softmmu','--without-default-features','--enable-tcg','--enable-vvfat','--disable-rust','--disable-docs','--disable-tools','--disable-guest-agent','--disable-fdt','--disable-werror','--disable-debug-info','--disable-download','--with-pkgversion=Waferbyte-local-backport-33e7c328','--prefix=/opt/waferbyte/qemu-11.1.3-wbl1','--extra-cflags=-ffile-prefix-map='+str(a.output.resolve())+'=/usr/src/waferbyte-qemu -fdebug-prefix-map='+str(a.output.resolve())+'=/usr/src/waferbyte-qemu'],build)
 run('compile',['ninja','-j2','qemu-system-x86_64'],build)
 payload=a.output/'local-install';(payload/'bin').mkdir(parents=True);(payload/'share/qemu').mkdir(parents=True);shutil.copy2(build/'qemu-system-x86_64',payload/'bin/qemu-system-x86_64')
 roms=['bios.bin','bios-256k.bin','vgabios-stdvga.bin','kvmvapic.bin','linuxboot_dma.bin','multiboot_dma.bin','efi-e1000.rom']
 for name in roms:shutil.copy2(source/'pc-bios'/name,payload/'share/qemu'/name)
 (payload/'licenses').mkdir()
 for name in ['COPYING','LICENSE','pc-bios/README']:shutil.copy2(source/name,payload/'licenses'/name.replace('/','-'))
 run('version',[str((payload/'bin/qemu-system-x86_64').resolve()),'--version'],build)
 inventory=[dict(path=str(p.relative_to(payload)),bytes=p.stat().st_size,sha256=sha(p))for p in sorted(payload.rglob('*'))if p.is_file()]
 report=dict(schema='wbl-qemu-reconstruction-receipt-v1',status='BUILT — local reconstruction, require directed compatibility qualification',recipeSHA256=sha(Path(__file__)),sourceDateEpoch=os.environ['SOURCE_DATE_EPOCH'],sourcePrefixMap='/usr/src/waferbyte-qemu',upstreamVersion='11.1.3',upstreamStableCommit='005c61c0ef6f6ae615283440b4bb7be51b2c6ddd',upstreamFix='33e7c328e0ed776703fd4dc0ff222194e70f601d',sourceArchiveSHA256=BASE,patchSHA256=sha(a.patch),patchedProductionFileSHA256=AFTER,files=inventory,networkAccess=False,globalInstallation=False,binaryRedistributionApproved=False,sourceExtractionOmission='Only roms/edk2/EmulatorPkg/Unix/Host/X11IncludeHack -> /opt/X11/include is omitted; unused macOS EDK2 build fixture, not compiled by the selected x86_64-softmmu/prebuilt-ROM recipe. Full authenticated source archive remains the complete source input.',sourceObligation='Official signed full source archive, exact upstream patch, recipe and per-file license/ROM notices must accompany any separately approved redistribution as applicable; this script does not grant that approval.')
 (a.output/'RECONSTRUCTION.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
