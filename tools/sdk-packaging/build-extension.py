#!/usr/bin/env python3
"""Build a versioned deterministic VSIX from locked source in a private root."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
args=p.parse_args();assert not args.output.exists(),'existing extension output'
with tempfile.TemporaryDirectory(prefix='wbl-extension-') as directory:
    root=Path(directory)/'extension'
    shutil.copytree(args.source,root,ignore=shutil.ignore_patterns('.git','node_modules','out','build','__pycache__'))
    # npm verifies locked tarball integrity. Installation is private, never global.
    command=['npm','ci','--ignore-scripts','--no-audit','--no-fund']
    if os.environ.get('WBL_NPM_OFFLINE','1')=='1':command.append('--offline')
    subprocess.run(command,cwd=root,check=True)
    subprocess.run(['npm','run','compile'],cwd=root,check=True)
    subprocess.run(['node','test/package-vsix.js'],cwd=root,check=True)
    version=json.loads((root/'package.json').read_text())['version']
    vsix=root/'build/vsix'/f'waferbyte-language-{version}.vsix'
    assert vsix.is_file(),'versioned VSIX packaging did not produce an artifact'
    args.output.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(vsix,args.output)
    report=dict(schema='wbl-extension-release-build-v1',version=version,
        packageLockSHA256=hashlib.sha256((root/'package-lock.json').read_bytes()).hexdigest(),
        VSIXSHA256=hashlib.sha256(args.output.read_bytes()).hexdigest(),dependencyIntegrity='npm ci package-lock tarball integrity',
        archiveNormalization='Maintained package-vsix.js sorted entries, fixed2000 timestamps/modes',globalInstall=False)
    sidecar=Path(str(args.output)+'.build.json');assert not sidecar.exists();sidecar.write_text(json.dumps(report,indent=2)+'\n')
