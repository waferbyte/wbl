# Waferbyte Language

WBL is a systems programming language by Chandan Kumar Shahi. You can print text in a Linux terminal, decode fields in a binary sensor record and inspect how a change to storage affects the values linked to it.

## Install WBL and run your first program

Use Ubuntu 22.04.5 LTS on x86-64. These steps use the released SDK and the Bash shell. Allow each step to finish before continuing. The README created by this compiler still describes its packaging checkpoint. Follow the steps here for the published signing edition.

<!-- first-use:start -->

### 1. Open Bash

Working directory · any folder

On Ubuntu Desktop press Ctrl+Alt+T. On Ubuntu Server sign in at the console or via SSH. A prompt waits for input.

If stuck — Sign in as your ordinary user before continuing.

### 2. Check Ubuntu

Working directory · any folder

```bash
cat /etc/os-release
```

Look for Ubuntu 22.04.5 LTS.

If stuck — Stop on a different OS.

### 3. Check the architecture

Working directory · any folder

```bash
uname -sm
```

Linux x86_64

If stuck — Stop on another architecture.

### 4. Check the clock

Working directory · any folder

```bash
date -u
```

The current UTC date and time. Release and signature validity depend on it.

If stuck — Correct the system clock before verifying.

### 5. Refresh Ubuntu’s package lists

Working directory · any folder

```bash
sudo apt-get update
```

The configured Ubuntu repositories finish updating.

If stuck — Stop on a repository or signature error.

### 6. Install the hosted prerequisites

Working directory · any folder

```bash
sudo apt-get install -y ca-certificates curl gnupg python3
```

Ubuntu installs missing packages or reports that they are current.

If stuck — Read the package error before continuing.

### 7. Create your private working folder

Working directory · any folder

```bash
mkdir -m 700 ~/wbl-course
```

A new directory in your home folder.

If stuck — If it already exists, inspect it before continuing or use the resume instructions.

### 8. Enter the working folder

Working directory · any folder

```bash
cd ~/wbl-course
```

Your terminal is now in wbl-course.

If stuck — Check the folder name.

### 9. Create the download folder

Working directory · ~/wbl-course

```bash
mkdir delivery
```

An empty delivery folder.

If stuck — Use a fresh working folder for this installation.

### 10. Download the twelve installation files

Working directory · ~/wbl-course

```bash
(
for name in EXTERNAL_DEPENDENCIES.json \
  RELEASE.json \
  RELEASE.json.sig \
  RELEASE_LICENSE_INVENTORY.json \
  SDK-archive.sig \
  TRUSTED-POLICY.json \
  TRUSTED-POLICY.json.sig \
  publisher.pgp \
  sdk-manager-next.py \
  sdk-manager-next.py.sig \
  sdk-manager.py \
  waferbyte-sdk-2.0.0-linux-x86_64-final01.tar.gz; do
  curl --disable --fail --location --proto '=https' --proto-redir '=https' --output "delivery/$name" "https://github.com/waferbyte/wbl/releases/download/wbl-1.2-sdk-2.0.0-final01/$name" || exit 1
done
)
```

Twelve completed transfers. Matching source is included in the SDK and available separately on the release page.

If stuck — Repeat the download on any transfer error.

### 11. Compare the publisher identity

Working directory · ~/wbl-course

Read the complete fingerprint on https://waferbyte.com/downloads/ and https://gist.github.com/waferbyte/83d4c4b0ea0dfe0cd2df9d6c353b3cdd . Both must match 337EE58859C68FF3BBAA871F1AF448D251524E3F.

If stuck — Stop if either channel is unavailable or differs.

### 12. Save the fingerprint you compared

Working directory · ~/wbl-course

```bash
export PRIMARY_FINGERPRINT=337EE58859C68FF3BBAA871F1AF448D251524E3F
```

The shell remembers the confirmed primary key identity.

If stuck — Check every character against both channels.

### 13. Authenticate the downloaded helper, policy and archive

Working directory · ~/wbl-course

```bash
bash <<'VERIFY_SIGNATURES'
set -eu
: "${PRIMARY_FINGERPRINT:?Compare both official fingerprints and enter the full value first}"
COURSE="$PWD"
DELIVERY="$COURSE/delivery"
umask 077
CHECKS=$(mktemp -d "$COURSE/publisher-check.XXXXXXXX")
ARCHIVE=waferbyte-sdk-2.0.0-linux-x86_64-final01.tar.gz
SIGNER=A7D560A7C74A6AA507E8E74819E6C9FDDDB1BCAC

for FILE in sdk-manager-next.py TRUSTED-POLICY.json "$ARCHIVE"; do
  KEY_HOME=$(mktemp -d)
  SIG="$FILE.sig"
  if [ "$FILE" = "$ARCHIVE" ]; then SIG=SDK-archive.sig; fi
  gpg_check() { /usr/bin/gpg --no-options --homedir "$KEY_HOME" --batch --no-autostart "$@"; }
  gpg_check --with-colons --fingerprint --show-keys "$DELIVERY/publisher.pgp" > "$CHECKS/key-list"
  awk -F: -v pin="$PRIMARY_FINGERPRINT" '
    $1=="sec" || $1=="ssb" {bad=1}
    $1=="pub" {pubs++}
    $1=="fpr" && !primary {primary=1; if ($10!=pin) bad=1}
    END {exit(bad || pubs!=1 || !primary || length(pin)!=40 || pin!~/^[0-9A-F]+$/)}
  ' "$CHECKS/key-list"
  gpg_check --import "$DELIVERY/publisher.pgp"
  gpg_check --no-auto-key-retrieve --auto-key-locate clear --status-fd 1 \
    --verify "$DELIVERY/$SIG" "$DELIVERY/$FILE" > "$CHECKS/$SIG.status"
  awk -v pin="$PRIMARY_FINGERPRINT" -v signer="$SIGNER" '
    $1=="[GNUPG:]" && $2=="VALIDSIG" {
      valid++; if ($12!=pin || $3!=signer || $7!=4 || $9!=22 || $10!=8 || $11!="00") bad=1
    }
    $1=="[GNUPG:]" && $2~/^(BADSIG|ERRSIG|NO_PUBKEY|EXPKEYSIG|EXPSIG|REVKEYSIG|KEYREVOKED|KEYEXPIRED|SIGEXPIRED|FAILURE|ERROR|NODATA|UNEXPECTED)$/ {bad=1}
    END {exit(bad || valid!=1)}
  ' "$CHECKS/$SIG.status"
done

echo "Publisher signatures verified"
VERIFY_SIGNATURES
```

Ubuntu GnuPG reports valid signatures, and the last line reads Publisher signatures verified.

If stuck — Stop on a fingerprint mismatch, signature error or missing success line.

### 14. Authenticate the release manifest and required payloads

Working directory · ~/wbl-course

```bash
python3 -B "delivery/sdk-manager-next.py" verify-release \
  --manifest "delivery/RELEASE.json" --signature "delivery/RELEASE.json.sig" \
  --public-key "delivery/publisher.pgp" --expected-primary "$PRIMARY_FINGERPRINT" \
  --policy "delivery/TRUSTED-POLICY.json" --expected-release WBL-SDK-2.0.0-stable-1 \
  --artifacts "delivery" --gpg /usr/bin/gpg
```

The result contains AUTHENTICATED_RELEASE. A manifest lists files and their exact content hashes. The signed policy determines which release can be accepted.

If stuck — Stop unless the exact success status appears.

### 15. Create installation and project directories

Working directory · ~/wbl-course

```bash
mkdir installed projects
```

Two directories inside wbl-course.

If stuck — Check that the working folder is fresh and owned by you.

### 16. Install the authenticated archive

Working directory · ~/wbl-course

```bash
python3 -B delivery/sdk-manager-next.py install --archive delivery/waferbyte-sdk-2.0.0-linux-x86_64-final01.tar.gz --sha256 22ec2548466a9802e634d58d136509f2f7297a9b33400119beec84704765f543 --destination installed/sdk-2.0.0-final01
```

INSTALLED

If stuck — Stop on any digest or destination error.

### 17. Select the SDK for this terminal

Working directory · ~/wbl-course

```bash
export COURSE="$HOME/wbl-course" WBL_HOME="$HOME/wbl-course/installed/sdk-2.0.0-final01" SDK="$HOME/wbl-course/installed/sdk-2.0.0-final01" PATH="$HOME/wbl-course/installed/sdk-2.0.0-final01/bin:$PATH"
```

The shell now looks in this SDK for its tools.

If stuck — Check the installation folder.

### 18. Check the installed manifest

Working directory · ~/wbl-course

```bash
python3 -B delivery/sdk-manager.py verify "$SDK" --expect-manifest b752eae010299e7e5c9304aefe900a90e1a82448f10e37b2a6aabd73db767fc9
```

VERIFIED

If stuck — Stop and check the installation receipt.

### 19. Check the inventory

Working directory · ~/wbl-course

```bash
python3 -B "$SDK/tools/verify-sdk.py" "$SDK"
```

PASS

If stuck — Recheck the verified archive and destination.

### 20. Check the minimal hosted profile

Working directory · ~/wbl-course

```bash
python3 -B "$SDK/tools/sdk-manager.py" doctor --sdk-root "$SDK" --profile minimal
```

READY

If stuck — Read the missing requirement before proceeding.

### 21. Locate the selected compiler

Working directory · ~/wbl-course

```bash
command -v wblc
```

The path ends in installed/sdk-2.0.0-final01/bin/wblc.

If stuck — Repeat SDK selection.

### 22. Read the compiler version

Working directory · ~/wbl-course

```bash
wblc --version
```

wblc 1.2.0

If stuck — Stop if the first line differs.

### 23. Enter the projects folder

Working directory · ~/wbl-course

```bash
cd "$COURSE/projects"
```

Your terminal is in projects.

If stuck — Repeat SDK selection.

### 24. Initialize the practice project

Working directory · ~/wbl-course/projects

```bash
wblc init practice
```

The compiler creates practice/wbl.json and src/main.wbl inside practice.

If stuck — For an existing project, use the resume steps.

### 25. Enter the project

Working directory · ~/wbl-course/projects

```bash
cd practice
```

Your terminal is in the folder with wbl.json.

If stuck — Check the initializer output.

### 26. Write the complete program

Working directory · ~/wbl-course/projects/practice

```bash
cat > src/main.wbl <<'WBL'
import platform/linux/1.0/linux.wbl 3e1a483b207a9d6433a428eb81462cdbbfad31442cb058c2df5d84bc66a7ea20 as system as linux

set to Start for
    greeting = "hello world\n"
    get call linux.ConsoleWrite for greeting to written
    success 0
done
WBL
```

The prompt returns. The import identifies the Linux library by its content hash. Start writes the message and reports success.

If stuck — Copy the full block including its last WBL line.

### 27. Remove the previous generated executable

Working directory · ~/wbl-course/projects/practice

```bash
rm -f -- build/app
```

Only the generated executable is removed.

If stuck — Stop on a permission error.

### 28. Check the imported library

Working directory · ~/wbl-course/projects/practice

```bash
wbl-imports check --project wbl.json
```

SYNCHRONIZED

If stuck — Restore the complete import line before building.

### 29. Compile the project

Working directory · ~/wbl-course/projects/practice

```bash
wblc build --project wbl.json
```

The build produces build/app.

If stuck — Stop on any error and repeat from executable removal.

### 30. Run the program

Working directory · ~/wbl-course/projects/practice

```bash
./build/app
```

hello world followed by a newline.

If stuck — If the file is missing, repeat the check and build.

### 31. Change the message

Working directory · ~/wbl-course/projects/practice

```bash
sed -i 's/hello world/hello WBL/' src/main.wbl
```

The saved source now says hello WBL.

If stuck — Check that src/main.wbl contains the original greeting.

### 32. Remove the previous generated executable

Working directory · ~/wbl-course/projects/practice

```bash
rm -f -- build/app
```

Only the generated executable is removed.

If stuck — Stop on a permission error.

### 33. Check the imported library

Working directory · ~/wbl-course/projects/practice

```bash
wbl-imports check --project wbl.json
```

SYNCHRONIZED

If stuck — Restore the complete import line before building.

### 34. Compile the project

Working directory · ~/wbl-course/projects/practice

```bash
wblc build --project wbl.json
```

The build produces build/app.

If stuck — Stop on any error and repeat from executable removal.

### 35. Run the program

Working directory · ~/wbl-course/projects/practice

```bash
./build/app
```

hello WBL followed by a newline.

If stuck — If the file is missing, repeat the check and build.

### 36. Resume by selecting the SDK again

Working directory · a new terminal

```bash
export COURSE="$HOME/wbl-course" WBL_HOME="$HOME/wbl-course/installed/sdk-2.0.0-final01" SDK="$HOME/wbl-course/installed/sdk-2.0.0-final01" PATH="$HOME/wbl-course/installed/sdk-2.0.0-final01/bin:$PATH"
```

The new Bash session can find the SDK.

If stuck — Check that the installation is still in wbl-course.

### 37. Return to the existing project

Working directory · a new terminal

```bash
cd "$COURSE/projects/practice"
```

You are back beside wbl.json.

If stuck — Check the project name.

### 38. Run the last successful build

Working directory · ~/wbl-course/projects/practice

```bash
./build/app
```

hello WBL followed by a newline.

If stuck — After a source change, repeat the removal, check and build before running.

<!-- first-use:end -->

## Keep learning

[Read a program from top to bottom](https://waferbyte.com/learn/first-program/) continues in your practice project. The [ordered course](https://waferbyte.com/learn/) includes exercises. Use the [example catalog](https://waferbyte.com/examples/) to find a program by task. You can also visit the [official Waferbyte YouTube channel](https://www.youtube.com/@waferbyte).

## Help and contributions

Ask a setup or language question in [WBL Discussions](https://github.com/waferbyte/wbl/discussions). The [welcome post](https://github.com/waferbyte/wbl/discussions/3) explains where to share a project or propose an idea.

[Report a reproducible problem](https://github.com/waferbyte/wbl/issues) or [contribute to WBL](CONTRIBUTING.md). Report security concerns through [SECURITY.md](SECURITY.md).

## Research & Publications

Three papers by Chandan Kumar Shahi document the WBL data model, developer tooling and an experimental design decision. The [Waferbyte publications page](https://waferbyte.com/publications/) provides reading notes and PDF mirrors.

- [Binary-native variables with invocation restoration, stable observation and live topology](https://doi.org/10.5281/zenodo.24685945) — How live Views, stable observation identity and call restoration work together.
- [Exact-source dependency authentication with reviewed transitive hash transactions](https://doi.org/10.5281/zenodo.24688707) — How a change to one source file propagates through its importers and becomes a reviewed update.
- [Threshold-triggered Wheel-and-Spoke preservation storage: bounded experiment and non-adoption results](https://doi.org/10.5281/zenodo.24689407) — Why a hosted memory experiment reduced some growth costs but was kept out of SDK 2.0.0.

## Rebuild and redistribute

The four release attachments contain the exact matching source for the binaries and installer. Each is byte-identical to its copy in the SDK’s `sources/` directory. The signed release covers `RELEASE_LICENSE_INVENTORY.json`, which records the source digests and file inventories. GitHub also generates tag snapshots of this assembled repository. Use the four named source packages to reconstruct the released components. Their extracted source is organized under `language/`, `tools/`, `publisher-verification/` and `packaging/`. Follow [source build instructions](docs/SOURCE_BUILDS.md), component locks and [the source inventory](manifests/CORRESPONDING_SOURCE.json).

The compiler implementation, developer tools, extension and SDK scripts use MPL-2.0. The native runtime, public libraries and executable examples use Apache-2.0. The specification and documentation use CC-BY-4.0. Authors choose the licence for their own application source. Keep applicable runtime, third-party notices and corresponding source with redistributions. See [licensing](LICENSING.md), [third-party notices](THIRD_PARTY_NOTICES.md) and [application and source notices](notices/CORRESPONDING_SOURCE_AND_APPLICATIONS.md). Frozen SDK documents describe the earlier packaging checkpoint. The signed manifest and the current verification instructions identify this signing edition.

For ordinary correspondence or a confidential security report, email [siliconlegis@gmail.com](mailto:siliconlegis@gmail.com). The publisher monitors this mailbox. Access is limited to the owner and authorized handlers. Support is best effort, with no response-time guarantee. Use [GitHub Issues](https://github.com/waferbyte/wbl/issues) for ordinary bugs that can be reported publicly. See [ordinary issues](CONTRIBUTING.md), [security reports](SECURITY.md) and [qualified limitations](docs/LIMITATIONS.md).
