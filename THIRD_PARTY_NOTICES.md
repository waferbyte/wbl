# SDK 2.0.0 third-party notices

All four Go binaries (wblc, wblls, wbldbg and wbl-imports) include Go 1.27.4 runtime/standard-library code. Keep licenses/Go-1.27.4-LICENSE.txt (BSD-3-Clause) and Go-1.27.4-PATENTS.txt. Approval to distribute the WBL compiler's Go implementation under MPL-2.0 does not relicense the upstream Go toolchain or its runtime.

The unchanged extension bundles these locked runtime dependencies:

| Package | Version | Licence |
| --- | --- | --- |
| balanced-match | 1.0.2 | MIT |
| brace-expansion | 2.1.7 | MIT |
| minimatch | 5.1.9 | ISC |
| semver | 7.8.5 | ISC |
| vscode-jsonrpc | 8.1.0 | MIT |
| vscode-languageclient | 8.1.0 | MIT |
| vscode-languageserver-protocol | 3.17.3 | MIT |
| vscode-languageserver-types | 3.17.3 | MIT |

Actual copyright/licence texts are preserved in licenses/ and hashed by manifests/THIRD_PARTY_LICENSES.json. The historical embedded extension summary is not rewritten; this complete accompanying inventory corrects its incomplete human-readable package list. Keep source and full notices together if delivering the VSIX separately.

Build-only dependencies are listed in manifests/BUILD_DEPENDENCIES.json and locked source inputs. Microsoft VSCE-SIGN is not bundled or cleared for redistribution. No custom QEMU, OVMF, GnuPG, Microsoft Code, Go/Node installation, OS image or external native-tool binary is bundled. Users obtain optional capabilities through the authenticated official routes in docs/PREREQUISITES.md and NATIVE_PREREQUISITES.md. An ability to run those tools is not an assumed right to redistribute them.

Historical audit observations are dated evidence, not a vulnerability-free guarantee or indefinite security-support promise. Upstream licence texts and actual copied-code obligations remain authoritative.
