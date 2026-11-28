#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Owner-run public-input preparation only. Never generates or accesses secret keys."""
from pathlib import Path
import argparse,datetime,hashlib,importlib.util,json,re,shutil,subprocess,tempfile,sys
sys.dont_write_bytecode=True
V='15cc8ca205a19b534caa9b1b00b5a1572034f1e8e1ce643bc05c3251b0ce8f49'
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['release','verifier','public-key','artifacts','output']:p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--expected-primary',required=True);p.add_argument('--signing-fingerprint',required=True);p.add_argument('--issued-utc')
 a=p.parse_args();assert hashlib.sha256(a.verifier.read_bytes()).hexdigest()==V,'Unqualified verifier'
 assert not a.output.exists()and not a.output.is_symlink(),'Use an empty new output path'
 for v in [a.expected_primary,a.signing_fingerprint]:assert re.fullmatch('[A-F0-9]{40}',v),'Use real full uppercase fingerprints, never placeholders'
 assert a.expected_primary!=a.signing_fingerprint
 s=importlib.util.spec_from_file_location('qualified_verifier',a.verifier);v=importlib.util.module_from_spec(s);s.loader.exec_module(v)
 m=v.strict_json(a.release)
 policy=dict(schema='waferbyte.publisher.policy.v1',environment='production',product='waferbyte-sdk',minimumSequence=1,allowedChannels=['stable'],keys=[dict(primary=a.expected_primary,signers=[a.signing_fingerprint],status='active')])
 if a.issued_utc:
  t=v.release_time(a.issued_utc);m['issuedUTC']=a.issued_utc;m['expiresUTC']=datetime.datetime.fromtimestamp(t+90*86400,datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
 now=int(datetime.datetime.now(datetime.timezone.utc).timestamp());v.validate_release(m,policy,m['releaseId'],False,now)
 assert v.release_time(m['expiresUTC'])-v.release_time(m['issuedUTC'])==90*86400 and m['channel']=='stable'and m['sequence']==1
 assert a.public_key.is_file()and not a.public_key.is_symlink()and a.public_key.stat().st_size<=256*1024
 with tempfile.TemporaryDirectory(prefix='wbl-public-certificate-')as d:
  q=subprocess.run(['gpg','--no-options','--homedir',d,'--batch','--no-tty','--no-autostart','--no-auto-key-retrieve','--auto-key-locate','clear','--with-colons','--with-subkey-fingerprint','--show-keys',str(a.public_key.resolve())],capture_output=True,text=True);assert q.returncode==0,q.stderr
  rows=[x.split(':')for x in q.stdout.splitlines()];assert sum(x[0]=='pub'for x in rows)==1and not any(x[0]in ['sec','ssb']for x in rows)
  fingerprints=[x[9]for x in rows if x[0]=='fpr'];assert fingerprints[0]==a.expected_primary and a.signing_fingerprint in fingerprints[1:],'Public certificate/pin/subkey mismatch'
 for row in m['files']:
  f=a.artifacts/row['name'];assert f.is_file()and not f.is_symlink()and f.stat().st_size==row['bytes']and hashlib.sha256(f.read_bytes()).hexdigest()==row['sha256'],'Artifact mismatch: '+row['name']
 a.output.mkdir(mode=0o700)
 (a.output/'RELEASE.json').write_bytes(v.canonical_json(m));(a.output/'TRUSTED-POLICY.json').write_bytes(v.canonical_json(policy));shutil.copyfile(a.public_key,a.output/'publisher.pgp')
 (a.output/'SIGNING_REQUEST.json').write_text(json.dumps(dict(status='UNSIGNED_OWNER_SIGNING_INPUTS',releaseId=m['releaseId'],primaryFingerprint=a.expected_primary,signingFingerprint=a.signing_fingerprint,releaseManifestSHA256=hashlib.sha256((a.output/'RELEASE.json').read_bytes()).hexdigest(),policySHA256=hashlib.sha256((a.output/'TRUSTED-POLICY.json').read_bytes()).hexdigest(),privateKeysAccessed=False,signaturesCreated=False),indent=2)+'\n')
 print('Prepared canonical public signing inputs; no signature created. Review fingerprints through independent owner channels before signing.')
if __name__=='__main__':main()
