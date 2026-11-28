#!/usr/bin/env python3
"""Independently compare an SDK archive, complete manifest and installation."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import tarfile
import zipfile
import io


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--archive', type=Path, required=True)
    ap.add_argument('--installed', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    files = {}
    seen = set()
    with tarfile.open(args.archive) as tar:
        for entry in tar.getmembers():
            name = PurePosixPath(entry.name)
            assert not name.is_absolute() and '..' not in name.parts and entry.name not in seen, entry.name
            seen.add(entry.name)
            assert entry.isdir() or entry.isfile(), entry.name+' unsupported member kind'
            assert entry.uid == entry.gid == 0
            if entry.isfile():
                relative = '/'.join(name.parts[1:])
                files[relative] = tar.extractfile(entry).read()
                expected = 0o755 if relative in ['bin/wblc', 'bin/wblls', 'bin/wbldbg'] else 0o644
                assert entry.mode == expected, (relative, entry.mode)
    manifest = json.loads(files['SDK_MANIFEST.json'])
    assert len({PurePosixPath(n).parts[0] for n in seen}) == 1
    expected_root = 'waferbyte-sdk-'+manifest['sdkVersion']+'-linux-x86_64'
    assert {PurePosixPath(n).parts[0] for n in seen} == {expected_root}
    declared = {row['path']:row for row in manifest['bundledFiles']}
    assert len(declared) == len(manifest['bundledFiles'])
    assert set(files) == set(declared) | {'SDK_MANIFEST.json', 'manifests/SDK_MANIFEST.json'}
    assert manifest['installedFileCount'] == len(files)
    for name, data in files.items():
        path = args.installed/name
        assert path.is_file() and not path.is_symlink() and path.read_bytes() == data, name
        expected_mode = 0o755 if name in ['bin/wblc', 'bin/wblls', 'bin/wbldbg'] else 0o644
        assert stat.S_IMODE(path.stat().st_mode) == expected_mode, name
        if name in declared:
            row = declared[name]
            assert row['size'] == len(data) and row['sha256'] == sha(data), name
        else:
            assert data == files['SDK_MANIFEST.json']
    actual = {p.relative_to(args.installed).as_posix() for p in args.installed.rglob('*') if p.is_file() or p.is_symlink()}
    assert actual == set(files), actual ^ set(files)
    index = json.loads(files['library/LIBRARY_INDEX.json'])
    modules = []
    for module in index['libraries']:
        data = files['library/'+module['path']]
        assert sha(data) == module['sha256'], module['name']
        modules.append({'module':module['name'], 'path':module['path'], 'sha256':sha(data), 'public_calls':len(module['publicCalls'])})
    vsix_name = manifest['components']['vscodiumExtension']['path']
    with zipfile.ZipFile(io.BytesIO(files[vsix_name])) as vsix:
        for name in vsix.namelist():
            path = PurePosixPath(name)
            assert not path.is_absolute() and '..' not in path.parts
        package = json.loads(vsix.read('extension/package.json'))
        assert package['version'] == manifest['components']['vscodiumExtension']['version']
        assert package['contributes']['breakpoints'] == [{'language':'wbl'}]
    report = {'schema':'wbl-sdk-archive-audit-v1', 'result':'PASS', 'archive':str(args.archive.resolve()),
              'archive_size':args.archive.stat().st_size, 'archive_sha256':sha(args.archive.read_bytes()),
              'manifest_sha256':sha(files['SDK_MANIFEST.json']), 'installed':str(args.installed.resolve()),
              'regular_files':len(files), 'manifest_authenticated_files':len(declared), 'external_manifest_copies':2,
              'public_modules':modules, 'member_paths_modes_owners_and_installation':'verified',
              'compiler_source_commit':manifest['compilerSourceCommit'], 'developer_tools_commit':manifest['developerToolsCommit']}
    args.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k != 'public_modules'}))


if __name__ == '__main__':
    main()
