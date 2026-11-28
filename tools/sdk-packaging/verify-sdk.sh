#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <extracted-sdk-root>" >&2
  exit 2
fi

SDK_ROOT="$1"
if [[ -f "${SDK_ROOT}/SDK_MANIFEST.json" ]] && python3 -c 'import json,sys;sys.exit(json.load(open(sys.argv[1])).get("sdkVersion") != "2.0.0")' "${SDK_ROOT}/SDK_MANIFEST.json"; then
  exec python3 -B "$(dirname "$0")/sdk2-verify.py" "${SDK_ROOT}"
fi
VERIFY_TEMP="$(mktemp -d "${TMPDIR:-/tmp}/waferbyte-sdk-verify.XXXXXX")"
trap 'rm -rf "${VERIFY_TEMP}"' EXIT
if [[ ! -d "${SDK_ROOT}" ]]; then
  echo "SDK root not found: ${SDK_ROOT}" >&2
  exit 1
fi

SDK_ROOT="$(python3 -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "${SDK_ROOT}")"
MANIFEST="${SDK_ROOT}/SDK_MANIFEST.json"
COMPONENTS="${SDK_ROOT}/SDK_COMPONENTS.lock"

if [[ ! -f "${MANIFEST}" ]]; then
  echo "SDK_MANIFEST.json not found under ${SDK_ROOT}" >&2
  exit 1
fi
if [[ ! -f "${COMPONENTS}" ]]; then
  echo "SDK_COMPONENTS.lock not found under ${SDK_ROOT}" >&2
  exit 1
fi

python3 - "${SDK_ROOT}" "${MANIFEST}" <<'PY'
import hashlib
import json
import os
from pathlib import PurePosixPath
import sys

root, manifest_path = sys.argv[1:3]
with open(manifest_path, "r", encoding="utf-8") as f:
    manifest = json.load(f)

if manifest.get("schema") != "waferbyte-sdk-manifest-v1":
    raise SystemExit("unsupported SDK manifest schema")
if manifest.get("sdkVersion") != "1.1.0":
    raise SystemExit("unexpected SDK version")
abis = manifest.get("abis", {})
if abis.get("toolingApi") != 1 or abis.get("debugIntrospectionAbi") != 1 or abis.get("systemDebugMappingAbi") != 1:
    raise SystemExit("unexpected ABI version set")

seen = set()
for entry in manifest.get("bundledFiles", []):
    rel = entry["path"]
    parts = PurePosixPath(rel)
    if parts.is_absolute() or ".." in parts.parts or parts.as_posix() != rel:
        raise SystemExit(f"unsafe bundled path: {rel}")
    if rel in seen:
        raise SystemExit(f"duplicate bundled file entry: {rel}")
    seen.add(rel)
    path = os.path.join(root, rel)
    if not os.path.isfile(path) or os.path.islink(path):
        raise SystemExit(f"bundled file missing: {rel}")
    with open(path, "rb") as f:
        data = f.read()
    got = hashlib.sha256(data).hexdigest()
    if got != entry["sha256"]:
        raise SystemExit(f"hash mismatch for {rel}: got {got}, want {entry['sha256']}")
    if len(data) != entry["size"]:
        raise SystemExit(f"size mismatch for {rel}: got {len(data)}, want {entry['size']}")

actual=set()
for current, dirs, names in os.walk(root):
    for name in names:
        actual.add(os.path.relpath(os.path.join(current,name),root))
manifest_copies=set(manifest.get('manifestCopies',[]))
if actual != seen | manifest_copies:
    raise SystemExit(f"SDK payload membership differs: {actual ^ (seen | manifest_copies)}")
if manifest.get('installedFileCount') != len(actual):
    raise SystemExit('installed file count differs')
for rel in manifest_copies:
    if open(os.path.join(root,rel),'rb').read() != open(manifest_path,'rb').read():
        raise SystemExit('public manifest copies differ')

for name, component in manifest.get("components", {}).items():
    rel = component.get("path")
    want = component.get("sha256")
    if not rel or not want:
        continue
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        raise SystemExit(f"component file missing for {name}: {rel}")
    with open(path, "rb") as f:
        got = hashlib.sha256(f.read()).hexdigest()
    if got != want:
        raise SystemExit(f"component hash mismatch for {name}: got {got}, want {want}")

for key, resource in manifest.get("resources", {}).items():
    rel = resource.get("path")
    want = resource.get("sha256")
    if not rel or not want:
        continue
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        raise SystemExit(f"resource missing for {key}: {rel}")
    with open(path, "rb") as f:
        got = hashlib.sha256(f.read()).hexdigest()
    if got != want:
        raise SystemExit(f"resource hash mismatch for {key}: got {got}, want {want}")
PY

run_expect() {
  local description="$1"
  shift
  if ! "$@" >"${VERIFY_TEMP}/stdout" 2>"${VERIFY_TEMP}/stderr"; then
    echo "${description} failed" >&2
    sed -n '1,80p' "${VERIFY_TEMP}/stderr" >&2 || true
    exit 1
  fi
}

check_static() {
  local tool="$1"
  local ldd_output
  ldd_output="$(ldd "${SDK_ROOT}/bin/${tool}" 2>&1 || true)"
  if [[ "${ldd_output}" != *"not a dynamic executable"* ]]; then
    echo "${tool} is not statically linked" >&2
    printf '%s\n' "${ldd_output}" >&2
    exit 1
  fi
}

check_static wblc
check_static wblls
check_static wbldbg

run_expect "wblc --version" "${SDK_ROOT}/bin/wblc" --version
grep -q "wblc 1.1.0" "${VERIFY_TEMP}/stdout" || {
  echo "wblc version mismatch" >&2
  exit 1
}

run_expect "wblc tooling-info" "${SDK_ROOT}/bin/wblc" tooling-info --json
grep -q '"compilerVersion": "1.1.0"' "${VERIFY_TEMP}/stdout" || {
  echo "wblc tooling-info compiler version mismatch" >&2
  exit 1
}
grep -q '"systemDebugMappingAbi": 1' "${VERIFY_TEMP}/stdout" || {
  echo "wblc tooling-info system debug ABI mismatch" >&2
  exit 1
}

run_expect "wblc targets" "${SDK_ROOT}/bin/wblc" targets
run_expect "wblc libraries" "${SDK_ROOT}/bin/wblc" libraries

run_expect "wblls --version" "${SDK_ROOT}/bin/wblls" --version
grep -q "wblls 0.2.0" "${VERIFY_TEMP}/stdout" || {
  echo "wblls version mismatch" >&2
  exit 1
}

run_expect "wbldbg --version" "${SDK_ROOT}/bin/wbldbg" --version
grep -q "wbldbg 0.3.6" "${VERIFY_TEMP}/stdout" || {
  echo "wbldbg version mismatch" >&2
  exit 1
}
grep -q "System Debug Mapping ABI 1" "${VERIFY_TEMP}/stdout" || {
  echo "wbldbg system debug ABI mismatch" >&2
  exit 1
}

python3 - "${SDK_ROOT}/vscodium/waferbyte-language-0.4.0.vsix" <<'PY'
import json
import sys
import zipfile

vsix = sys.argv[1]
with zipfile.ZipFile(vsix) as archive:
    with archive.open("extension/package.json") as f:
        package = json.load(f)
if package.get("version") != "0.4.0":
    raise SystemExit(f"VSIX extension version mismatch: {package.get('version')}")
breakpoints = package.get("contributes", {}).get("breakpoints")
if breakpoints != [{"language": "wbl"}]:
    raise SystemExit(f"VSIX WBL breakpoint contribution missing: {breakpoints!r}")
debuggers = package.get("contributes", {}).get("debuggers", [])
if not any(item.get("type") == "wbl" and "wbl" in item.get("languages", []) for item in debuggers):
    raise SystemExit("VSIX WBL debugger/language contribution missing")
PY

python3 - "${SDK_ROOT}" <<'PY'
import os
import sys

root = sys.argv[1]
ignored_exts = {".pdf", ".png", ".wasm", ".vsix"}
home_marker = ("/" + "home" + "/").encode("ascii")
wafer_marker = b"/Waferbyte"
matches = []
for current, dirs, files in os.walk(root):
    for name in files:
        path = os.path.join(current, name)
        if os.path.splitext(path)[1] in ignored_exts:
            continue
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if home_marker in data and (b"/asura3/" in data or wafer_marker in data):
            matches.append(os.path.relpath(path, root))
if matches:
    print("developer home path leaked into SDK root", file=sys.stderr)
    for match in matches:
        print(match, file=sys.stderr)
    raise SystemExit(1)
PY

rm -f "${VERIFY_TEMP}/stdout" "${VERIFY_TEMP}/stderr"
echo "SDK verification passed: ${SDK_ROOT}"
