#!/usr/bin/env python3
"""Run a build/test with authenticated local tools and isolated caches."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache', required=True, type=Path)
    parser.add_argument('--node', action='store_true')
    parser.add_argument('--verify-only', action='store_true')
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    lock = json.loads((root / 'BUILD_TOOLCHAINS.json').read_text())

    def selected(name, spec):
        value = os.environ.get(name, '')
        if not value or not Path(value).is_absolute():
            raise SystemExit(name + ' requires an explicit absolute executable; no PATH fallback')
        executable = Path(value).resolve(strict=True)
        if digest(executable) != spec['executableSHA256']:
            raise SystemExit(name + ' executable hash mismatch')
        option = 'version' if name == 'WBL_GO' else '--version'
        result = subprocess.run([str(executable), option], capture_output=True, text=True, check=True)
        if spec['version'] not in result.stdout.split():
            raise SystemExit(name + ' version mismatch: ' + result.stdout)
        return executable

    go = selected('WBL_GO', lock['go'])
    for relative, expected in lock['go']['criticalTools'].items():
        if digest(go.parents[1] / relative) != expected:
            raise SystemExit('Go critical tool hash mismatch: ' + relative)
    cache = args.cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    for leaf in ['go', 'mod', 'npm', 'tmp']:
        (cache / leaf).mkdir(exist_ok=True)
    env = dict(os.environ, GOTOOLCHAIN='local', GOENV='off', GOROOT=str(go.parents[1]),
               GOCACHE=str(cache / 'go'), GOMODCACHE=str(cache / 'mod'),
               GOTMPDIR=str(cache / 'tmp'), TMPDIR=str(cache / 'tmp'),
               GOWORK=os.environ.get('GOWORK', 'off'), GOFLAGS='-mod=readonly',
               GOMAXPROCS=os.environ.get('GOMAXPROCS', '2'))
    env.pop('GOEXPERIMENT', None)
    env.pop('NODE_OPTIONS', None)
    prefix = [str(go.parent)]
    node = None
    if args.node:
        node = selected('WBL_NODE', lock['node'])
        npm = node.parent / 'npm'
        for name in ['npm-user.npmrc', 'npm-global.npmrc']:
            config = cache / name
            if not config.exists():
                config.write_text('')
            if config.read_bytes():
                raise SystemExit('Private npm config must remain empty: ' + str(config))
        if digest(npm) != lock['npm']['cliSHA256']:
            raise SystemExit('npm CLI hash mismatch')
        result = subprocess.run([str(node), str(npm), '--version'], capture_output=True, text=True, check=True)
        if result.stdout.strip() != lock['npm']['version']:
            raise SystemExit('npm version mismatch')
        prefix.append(str(node.parent))
        env.update(npm_config_cache=str(cache / 'npm'),
                   npm_config_userconfig=str(cache / 'npm-user.npmrc'),
                   npm_config_globalconfig=str(cache / 'npm-global.npmrc'),
                   npm_config_update_notifier='false', npm_config_registry='https://registry.npmjs.org/',
                   npm_config_fund='false')
    env['PATH'] = os.pathsep.join(prefix + [os.environ.get('PATH', '/usr/bin:/bin')])
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if args.verify_only:
        keys = ['GOTOOLCHAIN', 'GOENV', 'GOROOT', 'GOCACHE', 'GOMODCACHE', 'GOTMPDIR', 'GOWORK']
        print(json.dumps(dict(go=str(go), node=str(node) if node else None,
                              environment={key: env[key] for key in keys}, PATHPrefix=prefix), indent=2))
        return 0
    if not command:
        raise SystemExit('A build/test command is required')
    name = Path(command[0]).name
    if name in ['go', 'node', 'npm', 'npx']:
        expected = {'go': go, 'node': node, 'npm': node.parent / 'npm' if node else None,
                    'npx': node.parent / 'npx' if node else None}[name]
        actual = Path(shutil.which(command[0], path=env['PATH']) or command[0]).resolve()
        if expected is None or actual != expected.resolve():
            raise SystemExit('Command selects an unauthenticated tool: ' + command[0])
    return subprocess.run(command, env=env).returncode


if __name__ == '__main__':
    sys.exit(main())
