#!/usr/bin/env bash
set -euo pipefail

# Explicit experimental SDK2 profile. Historical release assembly below is not
# an SDK2 fallback and is never used by this path.
if [[ "${1:-}" == "--experimental-sdk2" ]]; then
  shift
  exec python3 -B "$(dirname "$0")/sdk2-build.py" "$@"
fi

SDK_VERSION="1.1.1"
DEB_VERSION="1.1.1-1"
SDK_NAME="waferbyte-sdk-${SDK_VERSION}-linux-x86_64"
PACKAGE_NAME="waferbyte-sdk"
LANGUAGE_VERSION="1.1.1"
EXTENSION_VERSION="0.4.1"
WBLLS_VERSION="0.2.1"
WBLDBG_VERSION="0.3.7"
BASE_SDK_VERSION="1.0.22"
BASE_SDK_NAME="waferbyte-sdk-${BASE_SDK_VERSION}-linux-x86_64"
BASE_SDK_SHA="99651b0da12522768e74ced0fbd2dde0846a36266e3bd6bbb6aeb435c3fba075"
WBLDBG_RELEASE_SHA="79727e185b05060eb85dfd5d50d84df472c1f65dc80caf72d1c3e5a67b9d719a"
export BASE_SDK_VERSION

OUTPUT_DIR=""
ALLOW_DIRTY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output)
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --allow-dirty)
      ALLOW_DIRTY=1
      shift
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

ROOT="$(git rev-parse --show-toplevel)"
cd "${ROOT}"

if [[ -z "${OUTPUT_DIR}" ]]; then
  OUTPUT_DIR="${ROOT}/../releases/sdk/${SDK_VERSION}"
fi

if [[ "${ALLOW_DIRTY}" != "1" ]]; then
  if ! git diff --quiet || ! git diff --cached --quiet || [[ -n "$(git ls-files --others --exclude-standard)" ]]; then
    echo "developer-tools worktree must be clean; use --allow-dirty only for pre-commit local checks" >&2
    exit 1
  fi
fi

DEVTOOLS_COMMIT="$(git rev-parse HEAD)"
if [[ -n "$(git ls-files '*.pyc' '*.pyo' '*/__pycache__/*')" ]]; then
  echo "generated Python bytecode must not be tracked in SDK release source" >&2
  exit 1
fi
export HOST04_DEVTOOLS_COMMIT="${DEVTOOLS_COMMIT}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git show -s --format=%ct HEAD)}"
export SOURCE_DATE_EPOCH

LANG_RELEASE="${WBL_LANGUAGE_RELEASE:-${ROOT}/../releases/language/${LANGUAGE_VERSION}}"
LANG_WORK="${LANG_RELEASE}/work/waferbyte-language-${LANGUAGE_VERSION}-linux-x86_64"
LOCK="${ROOT}/toolchain/WBL_TOOLCHAIN.lock"
export WBL_TOOLING_SOURCE_PIN_FILE="${ROOT}/toolchain/COMPILER_TOOLING_SOURCE.json"
BASE_SDK_RELEASE="${SDK_BASELINE_RELEASE:-${ROOT}/../releases/sdk/${BASE_SDK_VERSION}}"
BASE_SDK_ARCHIVE="${BASE_SDK_RELEASE}/${BASE_SDK_NAME}.tar.gz"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "required build tool not found: $1" >&2
    exit 1
  }
}

need go
need npm
need python3
need tar
need gzip
need sha256sum
need dpkg-deb
need unzip

OUTPUT_DIR="$(python3 -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "${OUTPUT_DIR}")"
case "${OUTPUT_DIR}" in
  /|/tmp|/home|"${ROOT}")
    echo "refusing unsafe SDK output directory: ${OUTPUT_DIR}" >&2
    exit 1
    ;;
esac

lock_value() {
  local key="$1"
  awk -F'"' -v key="${key}" '$0 ~ "^" key " = " { print $2; exit }' "${LOCK}"
}

check_sha() {
  local path="$1"
  local want="$2"
  local got
  got="$(sha256sum "${path}" | awk '{print $1}')"
  if [[ "${got}" != "${want}" ]]; then
    echo "hash mismatch for ${path}: got ${got}, want ${want}" >&2
    exit 1
  fi
}

if [[ ! -d "${LANG_WORK}" ]]; then
  echo "language release work tree not found: ${LANG_WORK}" >&2
  exit 1
fi
if [[ ! -f "${BASE_SDK_ARCHIVE}" ]]; then
  echo "baseline SDK archive not found: ${BASE_SDK_ARCHIVE}" >&2
  exit 1
fi

LANG_COMMIT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sourceCommit"])' "${LANG_RELEASE}/RELEASE_MANIFEST.json")"
export WBL_RELEASE_LANGUAGE_COMMIT="${LANG_COMMIT}"
check_sha "${BASE_SDK_ARCHIVE}" "${BASE_SDK_SHA}"
if [[ "$(lock_value git_commit)" != "${LANG_COMMIT}" ]]; then
  echo "WBL_TOOLCHAIN.lock does not pin the authenticated compiler release source commit" >&2
  exit 1
fi

check_sha "${WBL_TOOLING_SOURCE_PIN_FILE}" "$(lock_value tooling_source_pin_sha256)"
check_sha "${LANG_WORK}/bin/wblc" "$(lock_value compiler_binary_sha256)"
check_sha "${LANG_WORK}/specification/Waferbyte_Language_Specification_1.1.md" "$(lock_value specification_sha256)"
check_sha "${LANG_WORK}/library/LIBRARY_INDEX.json" "$(lock_value library_index_sha256)"
check_sha "${LANG_RELEASE}/waferbyte-language-${LANGUAGE_VERSION}-linux-x86_64.tar.gz" "$(lock_value linux_archive_sha256)"
check_sha "${LANG_RELEASE}/waferbyte-language-${LANGUAGE_VERSION}-source.tar.gz" "$(lock_value source_archive_sha256)"

if [[ -e "${OUTPUT_DIR}" ]]; then
  echo "SDK output already exists; choose a new output directory: ${OUTPUT_DIR}" >&2
  exit 2
fi
mkdir -p "${OUTPUT_DIR}"

WORK="$(mktemp -d)"
cleanup() {
  rm -rf "${WORK}"
}
trap cleanup EXIT

# Build semantic tools from the verified compiler source archive, never whatever
# compiler checkout happens to be selected by the surrounding Go workspace.
mkdir -p "${WORK}/compiler-source"
tar -xzf "${LANG_RELEASE}/waferbyte-language-${LANGUAGE_VERSION}-source.tar.gz" -C "${WORK}/compiler-source"
cat > "${WORK}/go.work" <<EOF
 go 1.18
 use (
   ${ROOT}
   ${WORK}/compiler-source/waferbyte-language-${LANGUAGE_VERSION}-source/compiler-v3
 )
EOF
export GOWORK="${WORK}/go.work"
python3 - "${WORK}/compiler-source/waferbyte-language-${LANGUAGE_VERSION}-source/compiler-v3" <<'PYSOURCE'
from pathlib import Path
import hashlib,json,os
module=Path(__import__('sys').argv[1]);pin=json.load(open(os.environ['WBL_TOOLING_SOURCE_PIN_FILE']))
if pin['compilerCommit']!=os.environ['WBL_RELEASE_LANGUAGE_COMMIT'] or str(pin['toolingAPI'])!='1':
    raise SystemExit('immutable compiler/Tooling API pin mismatch')
lines=[]
for p in sorted(module.rglob('*')):
    if p.is_file():lines.append(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.relative_to(module).as_posix()+'\n')
if hashlib.sha256(''.join(lines).encode()).hexdigest()!=pin['moduleManifestSHA256']:
    raise SystemExit('authenticated compiler module source manifest mismatch')
if hashlib.sha256((module/'parser/parser.go').read_bytes()).hexdigest()!=pin['parserSHA256']:
    raise SystemExit('authenticated compiler parser mismatch')
PYSOURCE


SDK_ROOT="${WORK}/${SDK_NAME}"
mkdir -p "${SDK_ROOT}/bin" \
  "${SDK_ROOT}/docs/language" \
  "${SDK_ROOT}/docs/developer-tools" \
  "${SDK_ROOT}/examples" \
  "${SDK_ROOT}/vscodium" \
  "${SDK_ROOT}/debug/freestanding" \
  "${SDK_ROOT}/debug/uefi" \
  "${SDK_ROOT}/licenses" \
  "${SDK_ROOT}/manifests"

install -m 0755 "${LANG_WORK}/bin/wblc" "${SDK_ROOT}/bin/wblc"
cp -R "${LANG_WORK}/library" "${SDK_ROOT}/library"
cp -R "${LANG_WORK}/specification" "${SDK_ROOT}/specification"
cp -R "${LANG_WORK}/docs/." "${SDK_ROOT}/docs/language/"
cp "${LANG_WORK}/ACTUAL_CURRENT_EXECUTION_CONTEXT_1.0.17.md" "${SDK_ROOT}/docs/language/"
for doc in HOSTED_LINUX_RELEASE_1.1.0.md RELEASE_NOTES_1.1.0.md KNOWN_LIMITATIONS_1.1.0.md HOSTED_LINUX_RUNTIME_FOUNDATION_1.0.0.md HOSTED_LINUX_PROCESS_TIME_HOST01.md HOSTED_LINUX_OWNED_NATIVE_IO_HOST02.md HOSTED_LINUX_TRANSPORT_SHM_EVENTS_HOST03.md HOSTED_LINUX_RELEASE_1.0.23.md HOSTED_LINUX_RELEASE_1.0.22.md RELEASE_NOTES_1.0.23.md KNOWN_LIMITATIONS_1.0.23.md; do
  cp "${LANG_WORK}/${doc}" "${SDK_ROOT}/docs/language/"
done
python3 - "${ROOT}/docs" "${SDK_ROOT}/docs/developer-tools" <<'PYDOC'
from pathlib import Path
import shutil,sys
for source in Path(sys.argv[1]).iterdir():
    if source.name == 'qualification':
        continue
    dest=Path(sys.argv[2])/source.name
    if source.is_dir(): shutil.copytree(source,dest)
    else: shutil.copy2(source,dest)
(Path(sys.argv[2])/'QUALIFICATION.md').write_text('Complete SDK release evidence is included under docs/qualification in the companion SDK source archive.\n')
PYDOC
cp -R "${ROOT}/sdk-packaging/examples/." "${SDK_ROOT}/examples/"

# Ship public qualification fixtures from the verified compiler source archive.
# The installed SDK can reproduce IPC/shared-memory/readiness without a checkout.
FOUNDATION="${SDK_ROOT}/examples/hosted-foundation"
mkdir -p "${FOUNDATION}/fixtures"
LANG_SOURCE="${WORK}/compiler-source/waferbyte-language-${LANGUAGE_VERSION}-source"
for fixture in hosted_process_time hosted_native_resources hosted_transport hosted_regular_file_read; do
  mkdir -p "${FOUNDATION}/fixtures/${fixture}"
  cp "${LANG_SOURCE}/compiler-v3/tests/${fixture}/qualify.py" "${FOUNDATION}/fixtures/${fixture}/"
done
cp "${LANG_SOURCE}/compiler-v3/tests/hosted_process_time/exec_raw.c" "${FOUNDATION}/fixtures/hosted_process_time/"
cp "${LANG_SOURCE}/compiler-v3/tests/hosted_native_resources/owned_io.wbl" "${FOUNDATION}/fixtures/hosted_native_resources/"
cp "${LANG_SOURCE}/compiler-v3/tests/hosted_regular_file_read/native_abi.c" "${FOUNDATION}/fixtures/hosted_regular_file_read/"
cp "${ROOT}/sdk-packaging/qualify-hosted.py" "${FOUNDATION}/qualify.py"
cp "${ROOT}/sdk-packaging/qualify-tooling.py" "${FOUNDATION}/tooling.py"
cp "${ROOT}/sdk-packaging/qualify-compatibility.py" "${FOUNDATION}/compatibility.py"
cp "${ROOT}/sdk-packaging/HOSTED_QUALIFICATION_README.md" "${FOUNDATION}/README.md"

# Reproduce owned-memory correctness and performance using this installation.
MEMORY="${SDK_ROOT}/examples/owned-memory"
mkdir -p "${MEMORY}"
for fixture in qualify.py desktop_copy_original.wbl; do
  cp "${LANG_SOURCE}/compiler-v3/tests/owned_memory/${fixture}" "${MEMORY}/"
done
cp "${LANG_SOURCE}/compiler-v3/tests/hosted_native_resources/tooling_compat.py" "${MEMORY}/tooling_client.py"
cp "${ROOT}/sdk-packaging/qualify-memory-tooling.py" "${MEMORY}/tooling.py"
cp "${ROOT}/sdk-packaging/qualify-memory-compatibility.py" "${MEMORY}/compatibility.py"
cp "${ROOT}/sdk-packaging/OWNED_MEMORY_QUALIFICATION_README.md" "${MEMORY}/README.md"

# Ordinary WBL checked bulk consumers, with only portable harness path adaptation.
SPANS="${SDK_ROOT}/examples/checked-spans"
mkdir -p "${SPANS}"
for fixture in bench.py compare.py contracts.py correctness.py shape.py tooling.py release_limits.py; do
  cp "${LANG_SOURCE}/compiler-v3/tests/checked_spans/${fixture}" "${SPANS}/"
done
python3 - "${SPANS}" "${EXTENSION_VERSION}" <<'PYSPAN'
from pathlib import Path
import sys
for p in Path(sys.argv[1]).glob('*.py'):
    s=p.read_text().replace("'owned_memory'", "'owned-memory'").replace("'owned_memory/tooling.py'", "'owned-memory/tooling.py'")
    if p.name == 'tooling.py':
        # Release-specific component identity; all LSP/DAP/runtime assertions stay.
        old="manifest['version']=='0.3.2'"
        if s.count(old) != 1:
            raise SystemExit('unexpected span qualifier extension identity fixture')
        s=s.replace(old,"manifest['version']=="+repr(sys.argv[2]))
        s=s.replace('packaged metadata/unchanged language grammar; no editor UI execution',
                    'packaged extension identity; no editor UI execution')
    p.write_text(s)
PYSPAN
cp "${ROOT}/sdk-packaging/qualify-spans.py" "${SPANS}/qualify.py"
cp "${ROOT}/sdk-packaging/CHECKED_SPANS_README.md" "${SPANS}/README.md"




# Installed scalar fixtures use the packaged compiler/library and retain the
# qualified correctness program and native-owner transition assertions.
mkdir -p "${SDK_ROOT}/examples/scalar"
cp "${ROOT}/sdk-packaging/qualify-scalar.py" "${ROOT}/sdk-packaging/scalar-semantics.wbl" "${ROOT}/sdk-packaging/scalar-native-owners.json" "${SDK_ROOT}/examples/scalar/"
cp "${ROOT}/sdk-packaging/SDK_README.md" "${SDK_ROOT}/README.md"
cp "${ROOT}/toolchain/WBL_TOOLCHAIN.lock" "${SDK_ROOT}/WBL_TOOLCHAIN.lock"
cp "${WBL_TOOLING_SOURCE_PIN_FILE}" "${SDK_ROOT}/manifests/COMPILER_TOOLING_SOURCE.json"
cp "${ROOT}/LICENSING.md" "${SDK_ROOT}/LICENSING.md"
cp "${ROOT}/THIRD_PARTY_NOTICES.md" "${SDK_ROOT}/THIRD_PARTY_NOTICES.md"
cp "${LANG_WORK}/licenses/MPL-2.0.txt" "${SDK_ROOT}/licenses/MPL-2.0.txt"
cp "${LANG_WORK}/licenses/Apache-2.0.txt" "${SDK_ROOT}/licenses/Apache-2.0.txt"
cp "${LANG_WORK}/licenses/CC-BY-4.0.txt" "${SDK_ROOT}/licenses/CC-BY-4.0.txt"
cp "${LANG_WORK}/licenses/Go-1.18.1-LICENSE.txt" "${SDK_ROOT}/licenses/Go-1.18.1-LICENSE.txt"
cp "${LANG_WORK}/licenses/Go-1.18.1-PATENTS.txt" "${SDK_ROOT}/licenses/Go-1.18.1-PATENTS.txt"

cat >"${SDK_ROOT}/debug/freestanding/README.md" <<'EOF'
# Freestanding QEMU Debug Assets

`wbldbg 0.3.7` embeds the project-owned minimal freestanding debug-loader
assembly and linker script in the debugger binary. It writes generated loader,
small GRUB core disk, FAT16 payload disk, and QEMU boot artifacts to a private
session temporary directory.

The freestanding debug loader uses a 256 KiB 16-byte-aligned execution stack
with a 4 KiB non-present lower guard page so valid large WBL invocation frames
cannot silently overwrite loader page-table state.

No developer-tools checkout files are required at runtime.

External host tools required by the current freestanding QEMU path:

- qemu-system-x86_64
- gdb
- nasm
- ld from binutils
- grub-mkimage
- GRUB i386-pc boot files
EOF

cat >"${SDK_ROOT}/debug/uefi/README.md" <<'EOF'
# UEFI QEMU Debug Assets

The SDK does not bundle OVMF firmware. Configure OVMF CODE/VARS paths in the
VSCodium extension or pass them to `wbldbg`. `wbldbg` copies VARS to a private
session temporary directory and never mutates the master firmware VARS file.
EOF

build_static_go() {
  local package="$1"
  local out="$2"
  local first="${WORK}/$(basename "${out}").first"
  local second="${WORK}/$(basename "${out}").second"
  CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags=-buildid= -o "${first}" "${package}"
  CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags=-buildid= -o "${second}" "${package}"
  cmp -s "${first}" "${second}" || {
    echo "non-reproducible Go binary: ${package}" >&2
    exit 1
  }
  install -m 0755 "${first}" "${out}"
}

BASE_EXTRACT="${WORK}/baseline-sdk"
mkdir -p "${BASE_EXTRACT}"
tar -xzf "${BASE_SDK_ARCHIVE}" -C "${BASE_EXTRACT}"
BASE_ROOT="${BASE_EXTRACT}/${BASE_SDK_NAME}"
build_static_go "./wblls/cmd/wblls" "${SDK_ROOT}/bin/wblls"
build_static_go "./wbldbg/cmd/wbldbg" "${SDK_ROOT}/bin/wbldbg"
check_sha "${SDK_ROOT}/bin/wbldbg" "${WBLDBG_RELEASE_SHA}"
python3 -B "${ROOT}/sdk-packaging/build-extension.py" --source "${ROOT}/vscodium-extension" --output "${SDK_ROOT}/vscodium/waferbyte-language-${EXTENSION_VERSION}.vsix"
mv "${SDK_ROOT}/vscodium/waferbyte-language-${EXTENSION_VERSION}.vsix.build.json" "${SDK_ROOT}/manifests/EXTENSION_BUILD.json"

for tool in wblc wblls wbldbg; do
  ldd_output="$(ldd "${SDK_ROOT}/bin/${tool}" 2>&1 || true)"
  if [[ "${ldd_output}" != *"not a dynamic executable"* ]]; then
    echo "${tool} is unexpectedly dynamic" >&2
    printf '%s\n' "${ldd_output}" >&2
    exit 1
  fi
done

python3 - "${SDK_ROOT}/vscodium/waferbyte-language-${EXTENSION_VERSION}.vsix" "${EXTENSION_VERSION}" <<'PY'
import json
import sys
import zipfile

vsix, expected_version = sys.argv[1:3]
with zipfile.ZipFile(vsix) as archive:
    with archive.open("extension/package.json") as f:
        package = json.load(f)
if package.get("version") != expected_version:
    raise SystemExit(f"VSIX extension version mismatch: {package.get('version')} != {expected_version}")
breakpoints = package.get("contributes", {}).get("breakpoints")
if breakpoints != [{"language": "wbl"}]:
    raise SystemExit(f"VSIX WBL breakpoint contribution missing: {breakpoints!r}")
debuggers = package.get("contributes", {}).get("debuggers", [])
if not any(item.get("type") == "wbl" and "wbl" in item.get("languages", []) for item in debuggers):
    raise SystemExit("VSIX WBL debugger/language contribution missing")
PY

python3 - "${SDK_ROOT}" <<'PYPUBLIC'
from pathlib import Path
import hashlib,json,sys
root=Path(sys.argv[1]);index=json.loads((root/'library/LIBRARY_INDEX.json').read_text())
rows=[]
for module in sorted(index['libraries'],key=lambda r:r['path']):
    p=root/'library'/module['path'];h=hashlib.sha256(p.read_bytes()).hexdigest()
    if h!=module['sha256']:raise SystemExit('public source hash mismatch: '+module['name'])
    rows.append(h+'  library/'+module['path']+'\n')
(root/'manifests/PUBLIC_SOURCE_MANIFEST.sha256').write_text(''.join(rows))
PYPUBLIC

sha_file() {
  sha256sum "$1" | awk '{print $1}'
}

size_file() {
  stat -c '%s' "$1"
}

WBL_C_SHA="$(sha_file "${SDK_ROOT}/bin/wblc")"
WBLLS_SHA="$(sha_file "${SDK_ROOT}/bin/wblls")"
WBLDBG_SHA="$(sha_file "${SDK_ROOT}/bin/wbldbg")"
VSIX_SHA="$(sha_file "${SDK_ROOT}/vscodium/waferbyte-language-${EXTENSION_VERSION}.vsix")"
SPEC_SHA="$(sha_file "${SDK_ROOT}/specification/Waferbyte_Language_Specification_1.1.md")"
LIB_SHA="$(sha_file "${SDK_ROOT}/library/LIBRARY_INDEX.json")"
LANG_ARCHIVE_SHA="$(sha_file "${LANG_RELEASE}/waferbyte-language-${LANGUAGE_VERSION}-linux-x86_64.tar.gz")"
LANG_SOURCE_SHA="$(sha_file "${LANG_RELEASE}/waferbyte-language-${LANGUAGE_VERSION}-source.tar.gz")"
MPL_SHA="$(sha_file "${SDK_ROOT}/licenses/MPL-2.0.txt")"

GO_VERSION="$(go version)"
NODE_VERSION="$(node --version)"
NPM_VERSION="$(npm --version)"

python3 - "$SDK_ROOT" "$DEVTOOLS_COMMIT" "$SDK_VERSION" "$DEB_VERSION" "$WBL_C_SHA" "$WBLLS_SHA" "$WBLDBG_SHA" "$VSIX_SHA" "$SPEC_SHA" "$LIB_SHA" "$LANG_ARCHIVE_SHA" "$LANG_SOURCE_SHA" "$MPL_SHA" "$GO_VERSION" "$NODE_VERSION" "$NPM_VERSION" <<'PY'
import datetime
import hashlib
import json
import os
import sys

root, commit, sdk_version, deb_version = sys.argv[1:5]
wblc_sha, wblls_sha, wbldbg_sha, vsix_sha, spec_sha, lib_sha, lang_archive_sha, lang_source_sha, mpl_sha = sys.argv[5:14]
go_version, node_version, npm_version = sys.argv[14:17]

def digest(rel):
    with open(os.path.join(root, rel), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()

def size(rel):
    return os.path.getsize(os.path.join(root, rel))

tracked = [
    "bin/wblc",
    "bin/wblls",
    "bin/wbldbg",
    "library/LIBRARY_INDEX.json",
    "specification/Waferbyte_Language_Specification_1.1.md",
    "vscodium/waferbyte-language-0.4.1.vsix",
    "WBL_TOOLCHAIN.lock",
    "README.md",
    "LICENSING.md",
    "THIRD_PARTY_NOTICES.md",
    "licenses/MPL-2.0.txt",
    "licenses/Apache-2.0.txt",
    "licenses/CC-BY-4.0.txt",
    "licenses/Go-1.18.1-LICENSE.txt",
    "licenses/Go-1.18.1-PATENTS.txt",
]

manifest = {
    "schema": "waferbyte-sdk-manifest-v1",
    "sdkVersion": sdk_version,
    "debianVersion": deb_version,
    "product": "Waferbyte SDK",
    "displayName": f"Waferbyte SDK {sdk_version}",
    "architecture": "linux-x86_64",
    "supportedHost": "Ubuntu/Linux x86-64",
    "supportedWBLTargets": ["x86_64-linux-hosted", "x86_64-freestanding", "x86_64-uefi"],
    "copyrightHolder": "Siliconlegis Private Limited",
    "productUrl": "https://waferbyte.com",
    "corporateUrl": "https://siliconlegis.com",
    "trademark": "Waferbyte\u2122",
    "trademarkStatus": "application pending",
    "components": {
        "wblc": {"version": "1.1.1", "path": "bin/wblc", "sha256": wblc_sha, "license": "MPL-2.0"},
        "wblls": {"version": "0.2.1", "path": "bin/wblls", "sha256": wblls_sha, "license": "MPL-2.0"},
        "wbldbg": {"version": "0.3.7", "path": "bin/wbldbg", "sha256": wbldbg_sha, "license": "MPL-2.0"},
        "vscodiumExtension": {"version": "0.4.1", "path": "vscodium/waferbyte-language-0.4.1.vsix", "sha256": vsix_sha, "license": "MPL-2.0"},
        "language": {"version": "1.1", "compilerRelease": "1.1.1", "linuxArchiveSha256": lang_archive_sha, "sourceArchiveSha256": lang_source_sha},
    },
    "abis": {"toolingApi": 1, "debugIntrospectionAbi": 1, "systemDebugMappingAbi": 1},
    "resources": {
        "libraryIndex": {"path": "library/LIBRARY_INDEX.json", "sha256": lib_sha, "license": "Apache-2.0"},
        "specification": {"path": "specification/Waferbyte_Language_Specification_1.1.md", "sha256": spec_sha, "license": "CC-BY-4.0"},
        "baselineSpecification": {"path":"specification/Waferbyte_Language_Specification_1.0.pdf", "sha256":digest("specification/Waferbyte_Language_Specification_1.0.pdf"), "license":"CC-BY-4.0"},
        "publicSources": {"path":"manifests/PUBLIC_SOURCE_MANIFEST.sha256", "sha256":digest("manifests/PUBLIC_SOURCE_MANIFEST.sha256")},
    },
    "bundledFiles": [{"path": rel, "sha256": digest(rel), "size": size(rel)} for rel in tracked],
    "externalRequirements": {
        "hostedDebug": ["gdb"],
        "uefiQemuDebug": ["gdb", "qemu-system-x86_64", "OVMF CODE/VARS firmware"],
        "freestandingQemuDebug": ["gdb", "qemu-system-x86_64", "nasm", "ld", "grub-mkimage", "GRUB i386-pc boot files"],
        "editor": ["VSCodium or compatible VS Code host"],
    },
    "licenses": {
        "developerTools": "MPL-2.0",
        "compiler": "MPL-2.0",
        "runtimeStandardLibraryExamples": "Apache-2.0",
        "specificationDocumentation": "CC-BY-4.0",
        "canonicalMplSha256": mpl_sha,
    },
}

components_lock = f'''schema = "waferbyte.sdk.components.lock.v1"
sdk_version = "{sdk_version}"
debian_version = "{deb_version}"
sdk_packaging_git_commit = "{commit}"

[language]
language_version = "1.1"
wblc_version = "1.1.1"
compiler_commit = "{os.environ['WBL_RELEASE_LANGUAGE_COMMIT']}"
compiler_tag = "v1.1.1"
wblc_sha256 = "{wblc_sha}"
linux_archive_sha256 = "{lang_archive_sha}"
source_archive_sha256 = "{lang_source_sha}"
specification_sha256 = "{spec_sha}"
library_index_sha256 = "{lib_sha}"
tooling_api_version = "1"
debug_introspection_abi = "1"
system_debug_mapping_abi = "1"

[developer_tools]
commit = "{commit}"
wblls_version = "0.2.1"
wblls_sha256 = "{wblls_sha}"
wbldbg_version = "0.3.7"
wbldbg_sha256 = "{wbldbg_sha}"
vscodium_extension_version = "0.4.1"
vscodium_extension_sha256 = "{vsix_sha}"

[licenses]
mpl_2_0_sha256 = "{mpl_sha}"
'''

spdx = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": f"Waferbyte SDK {sdk_version}",
    "documentNamespace": f"https://waferbyte.com/spdx/sdk/{sdk_version}/{commit}",
    "creationInfo": {
        "created": datetime.datetime.utcfromtimestamp(int(os.environ.get("SOURCE_DATE_EPOCH", "0"))).replace(microsecond=0).isoformat() + "Z",
        "creators": ["Organization: Siliconlegis Private Limited", "Tool: sdk-packaging/build-sdk.sh"],
    },
    "packages": [
        {"name": "Waferbyte SDK", "SPDXID": "SPDXRef-Package-SDK", "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION"},
        {"name": "wblc", "SPDXID": "SPDXRef-Package-wblc", "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "licenseConcluded": "MPL-2.0", "licenseDeclared": "MPL-2.0", "versionInfo": "1.1.1", "checksums": [{"algorithm": "SHA256", "checksumValue": wblc_sha}]},
        {"name": "wblls", "SPDXID": "SPDXRef-Package-wblls", "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "licenseConcluded": "MPL-2.0", "licenseDeclared": "MPL-2.0", "versionInfo": "0.2.1", "checksums": [{"algorithm": "SHA256", "checksumValue": wblls_sha}]},
        {"name": "wbldbg", "SPDXID": "SPDXRef-Package-wbldbg", "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "licenseConcluded": "MPL-2.0", "licenseDeclared": "MPL-2.0", "versionInfo": "0.3.7", "checksums": [{"algorithm": "SHA256", "checksumValue": wbldbg_sha}]},
        {"name": "Waferbyte VSCodium extension", "SPDXID": "SPDXRef-Package-vsix", "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "licenseConcluded": "MPL-2.0", "licenseDeclared": "MPL-2.0", "versionInfo": "0.4.1", "checksums": [{"algorithm": "SHA256", "checksumValue": vsix_sha}]},
        {"name": "Waferbyte Language standard library", "SPDXID": "SPDXRef-Package-wbl-library", "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "licenseConcluded": "Apache-2.0", "licenseDeclared": "Apache-2.0", "versionInfo": "1.0", "checksums": [{"algorithm": "SHA256", "checksumValue": lib_sha}]},
        {"name": "Waferbyte Language specification", "SPDXID": "SPDXRef-Package-wbl-spec", "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "licenseConcluded": "CC-BY-4.0", "licenseDeclared": "CC-BY-4.0", "versionInfo": "1.1", "checksums": [{"algorithm": "SHA256", "checksumValue": spec_sha}]},
        {"name": "Go runtime and standard library", "SPDXID": "SPDXRef-Package-go-runtime", "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "licenseConcluded": "BSD-3-Clause", "licenseDeclared": "BSD-3-Clause", "versionInfo": "1.18.1"},
        {"name": "vscode-languageclient runtime dependency family", "SPDXID": "SPDXRef-Package-vscode-languageclient", "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "licenseConcluded": "MIT", "licenseDeclared": "MIT", "versionInfo": "8.1.0"},
    ],
    "relationships": [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package-SDK"},
        {"spdxElementId": "SPDXRef-Package-SDK", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-Package-wblc"},
        {"spdxElementId": "SPDXRef-Package-SDK", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-Package-wblls"},
        {"spdxElementId": "SPDXRef-Package-SDK", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-Package-wbldbg"},
        {"spdxElementId": "SPDXRef-Package-SDK", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-Package-vsix"},
    ],
}

provenance = {
    "schema": "waferbyte-sdk-build-provenance-v1",
    "sdkVersion": sdk_version,
    "developerToolsCommit": commit,
    "compilerCommit": os.environ["WBL_RELEASE_LANGUAGE_COMMIT"],
    "compilerTag": "v1.1.1",
    "goVersion": go_version,
    "nodeVersion": node_version,
    "npmVersion": npm_version,
    "buildFlags": {
        "wblc": ["copied from authenticated Waferbyte Language 1.1.1 source build"],
        "wblls": ["built from developer-tools source against authenticated Waferbyte Language 1.1.1 export"],
        "wbldbg": ["Built WBLDBG0.3.7 from coordinated source; exact binary hash and V1 pairing require complete release qualification"],
        "unchangedComponents": ["public module sources"], "extension": ["locked npm ci; TypeScript/esbuild; deterministic maintained VSIX normalizer"],
        "archive": ["tar --sort=name", "gzip -n"],
        "deb": ["dpkg-deb --root-owner-group"],
    },
    "componentHashes": {"wblc": wblc_sha, "wblls": wblls_sha, "wbldbg": wbldbg_sha, "vsix": vsix_sha, "specification": spec_sha, "libraryIndex": lib_sha},
}

with open(os.path.join(root, "SDK_COMPONENTS.lock"), "w", encoding="utf-8") as f:
    f.write(components_lock)
with open(os.path.join(root, "manifests", "SDK_MANIFEST.json"), "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2, sort_keys=True)
    f.write("\n")
with open(os.path.join(root, "manifests", "SDK_SBOM.spdx.json"), "w", encoding="utf-8") as f:
    json.dump(spdx, f, indent=2, sort_keys=True)
    f.write("\n")
with open(os.path.join(root, "manifests", "SDK_BUILD_PROVENANCE.json"), "w", encoding="utf-8") as f:
    json.dump(provenance, f, indent=2, sort_keys=True)
    f.write("\n")
PY

cp "${SDK_ROOT}/manifests/SDK_MANIFEST.json" "${SDK_ROOT}/SDK_MANIFEST.json"
cp "${SDK_ROOT}/manifests/SDK_SBOM.spdx.json" "${SDK_ROOT}/SDK_SBOM.spdx.json"
cp "${SDK_ROOT}/manifests/SDK_BUILD_PROVENANCE.json" "${SDK_ROOT}/SDK_BUILD_PROVENANCE.json"

# Every regular payload file is authenticated, except the two identical manifest
# copies whose identity is necessarily supplied by external SHA256SUMS.
python3 - "${SDK_ROOT}" <<'PYFILES'
from pathlib import Path
import hashlib,json,sys
root=Path(sys.argv[1]);p=root/'SDK_MANIFEST.json'
manifest=json.loads(p.read_text())
files=[]
for f in sorted(root.rglob('*')):
    if not f.is_file() or f.relative_to(root).as_posix() in ['SDK_MANIFEST.json','manifests/SDK_MANIFEST.json']:
        continue
    data=f.read_bytes()
    files.append({'path':f.relative_to(root).as_posix(),'size':len(data),'sha256':hashlib.sha256(data).hexdigest()})
manifest['bundledFiles']=files
manifest['manifestCopies']=['SDK_MANIFEST.json','manifests/SDK_MANIFEST.json']
manifest['installedFileCount']=len(files)+2
manifest['compilerSourceCommit']=__import__('os').environ['WBL_RELEASE_LANGUAGE_COMMIT']
manifest['toolingSource']=json.load(open(__import__('os').environ['WBL_TOOLING_SOURCE_PIN_FILE']))
manifest['compilerReleaseTag']='v1.1.1'
manifest['developerToolsCommit']=__import__('os').environ.get('HOST04_DEVTOOLS_COMMIT','')
text=json.dumps(manifest,indent=2,sort_keys=True)+'\n'
p.write_text(text);(root/'manifests/SDK_MANIFEST.json').write_text(text)
PYFILES

normalize_tree() {
  local tree="$1"
  find "${tree}" -type d -exec chmod 0755 {} +
  find "${tree}" -type f -exec chmod 0644 {} +
  chmod 0755 "${tree}/bin/wblc" "${tree}/bin/wblls" "${tree}/bin/wbldbg"
  find "${tree}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
}

python3 - "${SDK_ROOT}" <<'PYBYTECODE'
from pathlib import Path
import sys
bad=[str(p) for p in Path(sys.argv[1]).rglob('*')
     if p.suffix in ('.pyc','.pyo') or '__pycache__' in p.parts]
if bad: raise SystemExit('Generated bytecode in SDK payload: '+', '.join(bad))
PYBYTECODE
normalize_tree "${SDK_ROOT}"

PORTABLE="${OUTPUT_DIR}/${SDK_NAME}.tar.gz"
(
  cd "${WORK}"
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH}" \
    --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
    -cf - "${SDK_NAME}" | gzip -n > "${PORTABLE}"
)

PKGROOT="${WORK}/deb-root"
mkdir -p "${PKGROOT}/DEBIAN" "${PKGROOT}/opt/waferbyte/sdk" "${PKGROOT}/usr/bin" "${PKGROOT}/usr/share/doc/waferbyte-sdk"
cp -R "${SDK_ROOT}" "${PKGROOT}/opt/waferbyte/sdk/${SDK_VERSION}"
ln -s "${SDK_VERSION}" "${PKGROOT}/opt/waferbyte/sdk/current"
ln -s "../../opt/waferbyte/sdk/current/bin/wblc" "${PKGROOT}/usr/bin/wblc"
ln -s "../../opt/waferbyte/sdk/current/bin/wblls" "${PKGROOT}/usr/bin/wblls"
ln -s "../../opt/waferbyte/sdk/current/bin/wbldbg" "${PKGROOT}/usr/bin/wbldbg"
cp "${ROOT}/docs/SDK_INSTALL_UBUNTU.md" "${PKGROOT}/usr/share/doc/waferbyte-sdk/SDK_INSTALL_UBUNTU.md"
cp "${SDK_ROOT}/README.md" "${PKGROOT}/usr/share/doc/waferbyte-sdk/README.md"
cat >"${PKGROOT}/usr/share/doc/waferbyte-sdk/copyright" <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: Waferbyte SDK
Source: https://waferbyte.com

Files: *
Copyright: 2026 Siliconlegis Private Limited
License: MPL-2.0 and Apache-2.0 and CC-BY-4.0
 Waferbyte developer tools and compiler are MPL-2.0.
 Waferbyte runtime, standard library, and examples are Apache-2.0.
 Waferbyte Language specification and documentation are CC-BY-4.0.
 Canonical license texts are installed under /opt/waferbyte/sdk/current/licenses/.
EOF

INSTALLED_SIZE="$(du -sk "${PKGROOT}" | awk '{print $1}')"
cat >"${PKGROOT}/DEBIAN/control" <<EOF
Package: ${PACKAGE_NAME}
Version: ${DEB_VERSION}
Section: devel
Priority: optional
Architecture: amd64
Maintainer: Siliconlegis Private Limited
Homepage: https://waferbyte.com
Installed-Size: ${INSTALLED_SIZE}
Recommends: gdb, qemu-system-x86, ovmf, nasm, binutils, grub-common, grub-pc-bin
Description: Waferbyte SDK 1.1.0
 Complete Waferbyte Language development SDK for Linux x86-64.
 Includes wblc, wblls, wbldbg, WBL libraries/specification, and the VSCodium extension.
EOF

find "${PKGROOT}" -type d -exec chmod 0755 {} +
find "${PKGROOT}" -type f -exec chmod 0644 {} +
find "${PKGROOT}/opt/waferbyte/sdk/${SDK_VERSION}/bin" -type f -exec chmod 0755 {} +
find "${PKGROOT}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

DEB="${OUTPUT_DIR}/waferbyte-sdk_${DEB_VERSION}_amd64.deb"
dpkg-deb --root-owner-group --build "${PKGROOT}" "${DEB}" >/dev/null

SOURCE_ARCHIVE="${OUTPUT_DIR}/waferbyte-sdk-${SDK_VERSION}-source.tar.gz"
if [[ "${ALLOW_DIRTY}" == "1" ]]; then
  SOURCE_LIST="${WORK}/source-files.txt"
  git ls-files -co --exclude-standard | LC_ALL=C sort > "${SOURCE_LIST}"
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${SOURCE_DATE_EPOCH}" \
    --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
    --transform="s#^#waferbyte-sdk-${SDK_VERSION}-source/#" \
    -cf - -T "${SOURCE_LIST}" | gzip -n > "${SOURCE_ARCHIVE}"
else
  git archive --format=tar --prefix="waferbyte-sdk-${SDK_VERSION}-source/" HEAD | gzip -n > "${SOURCE_ARCHIVE}"
fi
touch -d "@${SOURCE_DATE_EPOCH}" "${SOURCE_ARCHIVE}" "${PORTABLE}" "${DEB}"

cp "${SDK_ROOT}/SDK_COMPONENTS.lock" "${OUTPUT_DIR}/SDK_COMPONENTS.lock"
cp "${SDK_ROOT}/manifests/SDK_MANIFEST.json" "${OUTPUT_DIR}/SDK_MANIFEST.json"
cp "${SDK_ROOT}/manifests/SDK_SBOM.spdx.json" "${OUTPUT_DIR}/SDK_SBOM.spdx.json"
cp "${SDK_ROOT}/manifests/SDK_BUILD_PROVENANCE.json" "${OUTPUT_DIR}/SDK_BUILD_PROVENANCE.json"
cp "${ROOT}/docs/SDK_INSTALL_UBUNTU.md" "${OUTPUT_DIR}/SDK_INSTALL_UBUNTU.md"
cp "${ROOT}/docs/SDK_COMPONENTS_1.1.0.md" "${OUTPUT_DIR}/SDK_COMPONENTS_1.1.0.md"
cp "${ROOT}/docs/SDK_1.1.0_RELEASE_NOTES.md" "${OUTPUT_DIR}/SDK_1.1.0_RELEASE_NOTES.md"
cp "${ROOT}/docs/SDK_1.1.0_FREEZE.md" "${OUTPUT_DIR}/SDK_1.1.0_FREEZE.md"
find "${OUTPUT_DIR}" -type f -exec touch -d "@${SOURCE_DATE_EPOCH}" {} +

(
  cd "${OUTPUT_DIR}"
  sha256sum \
    "${SDK_NAME}.tar.gz" \
    "waferbyte-sdk_${DEB_VERSION}_amd64.deb" \
    "waferbyte-sdk-${SDK_VERSION}-source.tar.gz" \
    SDK_COMPONENTS.lock \
    SDK_MANIFEST.json \
    SDK_SBOM.spdx.json \
    SDK_BUILD_PROVENANCE.json \
    SDK_INSTALL_UBUNTU.md \
    SDK_COMPONENTS_1.1.0.md \
    SDK_1.1.0_RELEASE_NOTES.md \
    SDK_1.1.0_FREEZE.md \
    | LC_ALL=C sort -k2 > SHA256SUMS
)

echo "Waferbyte SDK ${SDK_VERSION} artifacts written to ${OUTPUT_DIR}"
