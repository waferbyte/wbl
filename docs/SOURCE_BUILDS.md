# Corresponding production source and optional reconstruction

sources/ contains deterministic corresponding-production-source archives identified
in manifests/CORRESPONDING_SOURCE.json against exact Git commits/trees. All four
native component sources, embedded frontend/runtime inputs, locked extension build
inputs and public extension Markdown/.node-version metadata are present. Historical
qualification tests, personal paths, research and caches are omitted; this source
kit does not replace the maintained full-source test repository.

Only source rebuilders need these tools. Obtain Go1.27.4 linux-amd64 from
https://go.dev/dl/. Archive70680823bytes, SHA-256
7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840,
verified against official HTTPS release metadata. No detached Go signature is claimed.
Obtain Node26.13.1 linux-x64.tar.xz from https://nodejs.org/dist/v26.13.1/:
34093052bytes, SHA-256
5c063e46bab0fbc1c17cc445d7ff129cbdcd0471be6ed83b6ab864f8143bc864.
Verify SHASUMS256.txt.sig using an independently trusted official Node release keyring
from https://github.com/nodejs/release-keys. Tested signer fingerprint:
5BE8A3F6C8A5C01D106C0AD820B1A390B168D356. The archive includes npm11.20.0.
Keep user-local extracted tools separate from SDK binaries; no global replacement.

Native reconstruction requires Ubuntu gcc/binutils/libc6-dev and exact Go:

```sh
python3 -B "$SDK/tools/sdk-manager.py" doctor --sdk-root "$SDK" --profile source-native
python3 -B "$SDK/tools/prerequisites/rebuild-native.py" --sdk "$SDK" --output "$PWD/native-reproduction"
```

The helper authenticates both source archives against the selected SDK manifest,
checks extraction boundaries, creates a workspace selecting only those sources,
uses empty initial module/build caches and GOPROXY=off/GOSUMDB=off. It builds with
-p1 -trimpath -buildvcs=false -ldflags=-buildid=; CGO_ENABLED=1 for compiler/LS/imports
and0 for debugger, GOTOOLCHAIN=local and GOENV=off. It compares all four output hashes
with the unchanged qualified SDK components. It never installs or downloads.

Extension source reconstruction uses the tools source archive. Extract into a new
owned directory after authenticating its hash. In tools/vscodium-extension:

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run compile
npm run package:vsix
```

Select Node26.13.1/npm11.20.0 explicitly on PATH. npm ci is documented initial online
acquisition; the exact lock records every URL/integrity and runtime/build license.
An authenticated complete npm cache permits `npm ci --offline --ignore-scripts
--no-audit --no-fund`; compile/package themselves require no network. No placeholders
or dependencies outside the lock may be substituted. Compare the normalized VSIX
SHA-256 with SDK_MANIFEST.json. Independent fresh builds reproduced extension0.9.0
exactly. Public Markdown and .node-version packaging inputs are included; qualification
harnesses remain outside corresponding production source. See BUILD_DEPENDENCIES.json,
licenses/ and DEPENDENCY_SECURITY.md for actual notices and maintenance limits.

Publisher-verification source and final-assembly source are also supplied in sources/, identified by manifests/CORRESPONDING_SOURCE.json. The original two component-source archives remain unchanged. Reproducing the notice-only successor does not require recompiling the unchanged qualified components.
