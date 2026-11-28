Current radix-authoring lane: extension 0.7.0, WBLLS 0.4.0. The optional
`wbl/radixPlan` request is source-version owned and read-only. Tooling API 1 and
the exact compiler 1.2.0 frontend pin are unchanged. Prior component lanes remain
immutable and are not substituted for this tuple.

# Waferbyte Extension Toolchain Requirements

## Current 0.6.0 candidate

Requires the exact authenticated WBL 1.2 / compiler 1.2.0 / WBLLS 0.4.0 /
WBLDBG 0.3.7 / wbl-imports 1.0.0 component tuple, SDK 2.0.0 library contracts,
Tooling API 1 and unchanged V1 debugger ABIs. Version ranges alone are not
authentication. See the included IMPORT_HASH_MAINTENANCE.md guide. Import-writing
commands require a trusted workspace and an absolute authenticated compiler
with the exact sibling import tool; they never fall back to PATH. No source
changes happen on Save. This tuple awaits coordinated SDK packaging.

## Historical extension 0.3.x requirements

The following records the historical lane and does not authorize mixing it
with the current candidate.

Extension `0.3.x` targets:

- Waferbyte Language `1.0`
- `wblls >=0.1.0` and `<0.2.0`
- `wblc >=1.0.1` and `<1.1.0` for live language intelligence
- `wblc >=1.0.3` and `<1.1.0` for integrated debug builds
- `wbldbg >=0.3.0` and `<0.4.0`
- Tooling API `1`
- Debug Introspection ABI `1`
- System Debug Mapping ABI `1`
- hosted debug adapter `1`
- QEMU debug target `1`

Manual saved-file compiler commands still accept compatible `wblc 1.0.x` compilers. Live diagnostics and semantic editor features require `wblc 1.0.1` or newer within the `1.0.x` line because `wblls` requires Tooling API V1.

The unified F5 workflow uses `wblc 1.0.3` for all targets. Hosted debug builds use ordinary debug artifacts. UEFI and freestanding QEMU debug builds additionally pass `--debug-rendezvous qemu` so `wbldbg 0.3.x` can acquire System Debug Mapping ABI V1 metadata.

Discovery order:

1. Explicit extension setting path:
   - `waferbyte.compilerPath`
   - `waferbyte.languageServerPath`
   - `waferbyte.debuggerPath`
2. `waferbyte.sdkRoot/bin`.
3. `$WBL_HOME/bin`.
4. `PATH`.

Prefer keeping `wblc`, `wblls`, and `wbldbg` under the same SDK root. Explicit separate paths are supported only when each binary validates against the same Waferbyte Language and ABI family.

Changing `waferbyte.compilerPath`, `waferbyte.sdkRoot`, `waferbyte.languageServerPath`, or `waferbyte.languageServer.trace` restarts and revalidates the language server. Changes to process environment variables such as `WBL_HOME` normally require an extension-host restart.

Debugging also depends on external tools:

- hosted: GNU GDB
- UEFI/QEMU: GNU GDB, `qemu-system-x86_64`, OVMF CODE/VARS firmware
- freestanding/QEMU: GNU GDB and `qemu-system-x86_64`; the freestanding debug harness is provided by `wbldbg`

The VSIX is editor integration only and does not bundle these binaries. The SDK package will provide the Waferbyte binaries in SDK-10.
