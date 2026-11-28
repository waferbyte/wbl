#!/usr/bin/env python3
"""Build a standalone RC component; never assemble or publish an SDK."""
from pathlib import Path
import argparse
import os
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--component', required=True, choices=['wblc', 'wblls', 'wbldbg', 'wbl-imports'])
p.add_argument('--output', required=True, type=Path)
p.add_argument('--cache', required=True, type=Path)
p.add_argument('--workspace', type=Path)
a = p.parse_args()
output = a.output.resolve()
if output.exists():
    raise SystemExit('Refusing to overwrite an existing component: ' + str(output))
if a.component == 'wblc':
    module = root / 'compiler-v3'
    package = './cmd/wblc'
    if not module.is_dir():
        raise SystemExit('Build wblc from the authenticated language source repository')
else:
    module = root
    package = './cmd/wbl-imports' if a.component == 'wbl-imports' else './' + a.component + '/cmd/' + a.component
    if not (module / package).is_dir():
        raise SystemExit('Build developer tools from the authenticated tools repository')
if a.component in ['wblls', 'wbl-imports'] and a.workspace is None:
    raise SystemExit('Frontend consumers require an authenticated immutable compiler-export workspace')
env = dict(os.environ, GOWORK=str(a.workspace.resolve()) if a.workspace else 'off',
           CGO_ENABLED='0' if a.component == 'wbldbg' else '1')
output.parent.mkdir(parents=True, exist_ok=True)
command = [sys.executable, '-B', str(root / 'scripts/with-supported-toolchain.py'),
           '--cache', str(a.cache.resolve()), '--', 'go', 'build', '-p', '1',
           '-trimpath', '-buildvcs=false', '-ldflags=-buildid=', '-o', str(output), package]
sys.exit(subprocess.run(command, cwd=module, env=env).returncode)
