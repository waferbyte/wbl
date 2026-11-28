# Prerequisites and supported profiles

Verified 2026-11-26: Ubuntu 22.04.5 LTS Linux x86-64, local filesystem with
procfs, O_TMPFILE, renameat2 and directory fsync. Other distributions, processor
architectures and physical firmware are not qualified by this candidate. Ubuntu
22.04 standard security maintenance ends May 2027; use vendor security updates.
These VM observations are not universal hardware minimums.

## Smallest hosted installation

Use Ubuntu's authenticated package repositories to obtain `python3` if absent:

```sh
sudo apt-get update --error-on=any
sudo apt-get install --no-install-recommends python3
```

OS package administration may require an administrator. SDK installation into an
owned directory does not. Do not install Go, Node, GCC, GDB, QEMU or an editor for
ordinary hosted development. The four packaged native tools and generated hosted
applications do not need an external compiler/linker. Python 3.10.12 with Ubuntu
security backports was tested; a version string alone does not establish security.
Do not acquire an unsupported vanilla Python 3.10 build in place of Ubuntu updates.
The minimal isolated Ubuntu Base fixture needed 44 Python dependency packages,
18,813,218 downloaded bytes. A normal Desktop already supplies many of them.

Authenticate the candidate's archive/manager through a separately trusted owner
record, then follow INSTALLATION.md and FIRST_PROJECT.md. The local candidate is
unsigned and unpublished. A checksum file downloaded with its payload is not an
independent publisher identity. Installation and normal project work use no network.

```sh
python3 -B "$SDK/tools/sdk-manager.py" doctor --sdk-root "$SDK" --profile minimal
python3 -B "$SDK/tools/sdk-manager.py" doctor --sdk-root "$SDK" --profile minimal --json
```

Doctor is read-only/offline, never installs or elevates, and returns 0 for READY,
2 for unavailable selected requirements. JSON schema is wbl-prerequisite-report-v1.
Repeated --profile selects the union. Unselected optional tools cannot block the
minimal profile. Python is needed to run this check: if `python3` is absent, use
the Ubuntu acquisition route first. The check reports discovery/compatibility and
SDK integrity, not vulnerability absence or proof of every filesystem operation.
Do not run diagnostic version probes on unauthenticated downloaded executables.

## Optional profiles

| Doctor profile | Additional prerequisites and purpose |
| --- | --- |
| editor | Official Microsoft VS Code 1.148.0 Linux x64, GUI/display and vendor Ubuntu shared-library dependencies; no separate Node. See EDITOR_DEBUGGER.md. |
| hosted-debug | Ubuntu gdb 12.1. Editor is optional; WBLDBG is a DAP executable. |
| uefi-build | None beyond minimal: compiler emits the UEFI artifact itself. Execution is a separate profile. |
| uefi-debug | gdb 12.1, qualified QEMU 11.1.3 with the specific upstream backport, OVMF CODE/VARS. |
| freestanding-object | None beyond minimal: compiler emits the native object itself. |
| native-embed | Ubuntu gcc 11.4.0, binutils ld 2.38, libc6-dev; use program-specific context queries. |
| freestanding-debug | gdb 12.1, qualified QEMU/ROMs, nasm 2.15.05, ld 2.38, grub-mkimage 2.06 and grub-pc-bin i386-pc data. |
| source-native | Official Go 1.27.4, gcc 11.4.0, binutils/libc6-dev; supplied corresponding source. |
| source-extension | Official Node 26.13.1 LTS with npm 11.20.0 and the exact locked npm graph; no runtime requirement for SDK users. |

Versions are qualified points, not an assertion that arbitrary newer/older releases
work. Ubuntu vendor revisions are recorded in manifests/EXTERNAL_DEPENDENCIES.json.
APT authenticated repository metadata and package hashes remain the authority for
OS packages; do not install a different downloaded binary just because --version
matches. GUI libraries include GTK3, NSS, X11/xcb, GBM/DRM, ALSA, libsecret and DBus
as required by the official editor package. A normal Ubuntu Desktop provides the
GUI/session. Xvfb, AT-SPI test automation, bubblewrap, fakeroot and historical test
compilers are qualification infrastructure, not ordinary user prerequisites.

```sh
sudo apt-get install --no-install-recommends gdb
sudo apt-get install --no-install-recommends gcc binutils libc6-dev
sudo apt-get install --no-install-recommends nasm grub-common grub-pc-bin ovmf
python3 -B "$SDK/tools/sdk-manager.py" doctor --sdk-root "$SDK" --profile hosted-debug
python3 -B "$SDK/tools/sdk-manager.py" doctor --sdk-root "$SDK" --profile uefi-debug --tool qemu-system-x86_64="$QEMU/bin/qemu-system-x86_64" --firmware-code /usr/share/OVMF/OVMF_CODE.fd --firmware-vars /usr/share/OVMF/OVMF_VARS.fd
```

These install commands are separate choices: install only the selected capability.
Installing GRUB data does not mean installing a bootloader; never run grub-install
for this SDK workflow. See NATIVE_PREREQUISITES.md before selecting a QEMU binary.
`--tool NAME=PATH` reports the selected actual executable; it does not change PATH.
`--destination DIRECTORY` adds a read-only permission/free-space observation.
A 32 MiB diagnostic threshold is a preflight observation, not a product disk minimum.

## Authentication and acquisition

Ubuntu packages: https://packages.ubuntu.com/jammy/ and the signed Ubuntu APT
repositories, independently trusted /usr/share/keyrings/ubuntu-archive-keyring.gpg.
APT verifies InRelease signatures, index SHA-256 and package SHA-256. Standard
Ubuntu HTTP transport is permitted by this signed chain; HTTP is not TLS publisher
authentication. Do not use trusted=yes, allow-unauthenticated or ignore failed updates.
Exact temporary package versions can disappear from mirrors: use supported updates,
or retain an authenticated cache for exact repeatability and requalify changed inputs.

Official editor: https://code.visualstudio.com/updates/v1_148 and Microsoft stable
update API; see EDITOR_DEBUGGER.md. Official QEMU signed source and exact patch:
NATIVE_PREREQUISITES.md. Official source-build Go and Node: SOURCE_BUILDS.md.
No external binary is redistributed inside this SDK. Source-build artifacts are
optional local outputs, not an authorized third-party binary pack.

## Optional offline Python acquisition

The clean target must already be an authentic compatible Ubuntu installation with
APT and its independently trusted Ubuntu archive keyring. A connected compatible
Ubuntu preparer can create a sparse mirror with the original Ubuntu signed metadata.
This is optional bootstrap delivery, not a mandatory monolithic pack. Use a fresh
owned working directory and normal authenticated main repositories:

```sh
mkdir -p python-cache/partial
: > empty-status
sudo apt-get update --error-on=any
sudo apt-get --download-only --no-install-recommends --reinstall -o Dir::State::status="$PWD/empty-status" -o Dir::Cache::archives="$PWD/python-cache" install python3
python3 -B "$SDK/tools/prerequisites/make-offline-python-mirror.py" --cache python-cache --output python-mirror --acquire-indexes
```

The preparer requires Python, gpgv, APT and dpkg-deb. --acquire-indexes explicitly
permits fetching three compressed Ubuntu indexes bound by verified signatures; it
installs nothing. Default helper operation is local-only: instead supply
--compressed-indexes DIRECTORY with jammy-Packages.xz, jammy-updates-Packages.xz
and jammy-security-Packages.xz matching retained signed metadata. Mirror preparation
refuses corrupt, unlisted or mismatched package bytes.

Transfer the mirror over an owner-approved route. On the offline target, use a
separately selected APT sources file containing these three entries, replacing
/MEDIA/python-mirror with its actual absolute mount path:

```text
deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] file:/MEDIA/python-mirror jammy main
deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] file:/MEDIA/python-mirror jammy-updates main
deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] file:/MEDIA/python-mirror jammy-security main
```

Use the same explicit options for update and install (normal OS administrator
permission is required):

```sh
sudo apt-get -o Dir::Etc::sourcelist="$PWD/offline.list" -o Dir::Etc::sourceparts=- update --error-on=any
sudo apt-get -o Dir::Etc::sourcelist="$PWD/offline.list" -o Dir::Etc::sourceparts=- install --no-install-recommends python3
```

Retain original signatures/indexes and an acquisition date. Honor Ubuntu metadata
expiry; refresh acquisition when stale, never disable validity checks. An invalid
signature must stop update; --error-on=any prevents reuse warnings from looking
successful. Qualification used 44 packages and 79,408,458 regular bytes including
full signed indexes. Inventory checksums alone are not publisher authentication.
Package copying/source/license obligations remain applicable; no public dependency
pack or commercial redistribution is approved. Once Python is provisioned, SDK
verification, installation, init, import check/update, builds and hosted runs work
offline. Initial OS/editor/source acquisition requires a connected preparer unless
an already authenticated complete input set is available.

## Support and controlled failures

Retain doctor JSON, selected executable paths/versions, SDK manifest/archive digest,
Ubuntu release/architecture, command, exit status and the smallest reproducible
project. Redact personal paths/source before sharing. Missing optional capabilities
need not be installed for basic use. Missing libraries require the official Ubuntu
package dependency closure; do not create arbitrary symlinks to substitute libraries.
A wrong PATH executable can be avoided with --tool and explicit tool paths/editor
settings. No permission is gained by rerunning doctor with sudo. Read-only/conflicting
SDK destinations are refused; choose a new owned destination. See INSTALLATION.md
for interruption, side-by-side upgrade and verified uninstall. No telemetry is added
by the SDK; an external editor has its own documented vendor privacy behavior.
