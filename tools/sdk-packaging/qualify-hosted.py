#!/usr/bin/env python3
"""Run the maintained public matrices as disposable installed-SDK consumers.

Only test harnesses/fixtures are copied from the explicitly supplied fixture root.
Every compiler invocation uses the selected installation, a controlled PATH and
its installed library root. No compiler implementation is imported by Python.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--sdk', type=Path, required=True)
    ap.add_argument('--fixtures', type=Path)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    sdk, output = args.sdk.resolve(), args.output.resolve()
    fixtures = (args.fixtures or sdk/'examples/hosted-foundation/fixtures').resolve()
    assert not output.exists(), 'select a new consumer directory'
    assert sdk not in output.parents and fixtures not in output.parents
    output.mkdir(parents=True)
    harness = output/'harness'
    copied = {}
    for name in ['hosted_process_time', 'hosted_native_resources', 'hosted_transport', 'hosted_regular_file_read']:
        dest = harness/'compiler-v3/tests'/name
        dest.mkdir(parents=True)
        source = fixtures/name/'qualify.py'
        text = source.read_text()
        if name == 'hosted_native_resources':
            shutil.copy2(fixtures/name/'owned_io.wbl', dest/'owned_io.wbl')
        if name == 'hosted_regular_file_read':
            shutil.copy2(fixtures/name/'native_abi.c', dest/'native_abi.c')
        if name == 'hosted_process_time':
            # Add an explicit installed source authority without changing any
            # expected result, runtime assertion, timeout or negative test.
            before = '"profile": profile, "output": "app", "cache": {"enabled": False}}'
            assert text.count(before) == 1
            text = text.replace(before, '"profile": profile, "output": "app", "cache": {"enabled": False}, "libraryRoots": [str(self.library)]}')
            shutil.copy2(fixtures/name/'exec_raw.c', dest/'exec_raw.c')
        (dest/'qualify.py').write_text(text)
        copied[name] = {'source_sha256': digest(source), 'consumer_sha256': digest(dest/'qualify.py'),
                        'adaptation': 'explicit installed libraryRoots only; sources/imports/assertions unchanged' if name == 'hosted_process_time' else 'byte-identical'}
    authority = harness/'docs/specifications'
    authority.mkdir(parents=True)
    shutil.copy2(sdk/'docs/language/specifications/HOSTED_LINUX_API_1.0.0.json', authority/'HOSTED_LINUX_API_1.0.0.json')
    report = {'schema': 'wbl-host05r-installed-consumers-v1', 'sdk': str(sdk),
              'compiler': str(sdk/'bin/wblc'), 'compiler_sha256': digest(sdk/'bin/wblc'),
              'manifest_sha256': digest(sdk/'SDK_MANIFEST.json'), 'fixtures': copied, 'suites': []}
    try:
        for name in copied:
            command = ['/usr/bin/python3', str(harness/'compiler-v3/tests'/name/'qualify.py'),
                       '--compiler', str(sdk/'bin/wblc'), '--library-root', str(sdk/'library'),
                       '--output', str(output/name)]
            with (output/(name+'.log')).open('wb') as log:
                result = subprocess.run(command, cwd=output, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                                        stdout=log, stderr=subprocess.STDOUT, timeout=900)
            report['suites'].append({'name': name, 'command': command, 'exit': result.returncode})
            assert result.returncode == 0, name
            print('PASS', name, flush=True)
        report['result'] = 'PASS'
    except BaseException:
        report['result'] = 'FAIL'
        raise
    finally:
        (output/'consumer-results.json').write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    main()
