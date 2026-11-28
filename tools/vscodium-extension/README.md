## Radix input convenience

Extension 0.7.0 / WBLLS 0.4.0 supports hexadecimal and binary numeric entry,
converted to decimal on completion or supported saves. Use **WBL: Save Canonical
Source** for refusal of invalid/incomplete input before saving. Ordinary editor
Save participants cannot cancel every save path; retained invalid input is
clearly diagnosed and the compiler rejects it. See `RADIX_EDITOR_INPUT.md` for
exact bounds, protected text, undo and save guarantees. UTF-8 strings stay readable.

# SDK 2.0.0 / WBL 1.2 extension 0.7.0 candidate

This candidate profile pairs WBL1.2/compiler1.2.0/WBLLS0.3.1/WBLDBG0.3.7,
Tooling API1 and SDK2.0.0 library contracts. Exact authenticated source and binary
identities distinguish it from earlier0.4.1 candidates. It is not an official
SDK release and is not authorized for public distribution.

SDK2 uses strict PAER, explicit GET results, module-owned names and independent
mutable module instances. Select the coherent SDK root, not a previous SDK1.1.1
candidate. The SDK manifest must authenticate its library index and every indexed
raw-source file in addition to compiler/frontend/debugger identities.

The tested QEMU support baseline is a locally patched11.1.3 TCG build containing
upstream correction33e7c328e0ed776703fd4dc0ff222194e70f601d. It is not an unmodified
upstream release. The historical no-progress single-step failure remains part of
the record; its exact internal trigger was not fully observed. The original five
UEFI fault sessions,90-second deadline,authentic F@ marker,exit195 and cleanup
remain mandatory. No unrestricted QEMU/platform reliability claim is made.

# Waferbyte Language Extension

Waferbyte Language support for VSCodium and VS Code-compatible extension hosts.

This candidate extension0.6.0 profile provides lexical `.wbl` editing support, saved-file compiler command integration, live language intelligence through `wblls`, and standard VSCodium debugging through `wbldbg` for Waferbyte Language1.2. The extension is an editor integration layer, not the WBL semantic or debugger authority.

## Readable quoted binary literals

WBL1.2 adds double-quoted UTF-8 values such as `message = "नमस्ते दुनिया!"`.
Saved and reopened source remains readable. Empty values have zero bytes; there
is no implicit terminator or permanent string type. Basic escapes cover quote,
backslash, newline, carriage return, tab and explicit NUL. There is no implicit
concatenation, interpolation or multiline syntax. Exact imports still hash the
raw saved source bytes. Compiler1.2.0 and the separate1.2 amendment are required.

This is a successor component candidate. The previous qualified SDK RC remains
unchanged; complete SDK assembly/installed qualification is a later gate.

## Features

- `.wbl` file recognition using language id `wbl`.
- Lexical TextMate highlighting covering the preserved WBL1.0/1.1 forms and WBL1.2 quoted literals, released lexer/token packages, parser forms, and shipped examples.
- Dot-based WBL comment configuration, line-continuation highlighting, canonical decimal literal highlighting, block indentation, and folding markers.
- Snippets for canonical WBL constructs.
- JSON recognition and validation scaffolding for `wbl.json` and `wbl.lock`.
- Waferbyte output channel for compiler command output.
- Saved-file commands for compiler version, toolchain status, check, project build, import verification, file hash, tokens, AST, HIR, and IR.
- Standard LSP client integration for `wblls`.
- Live unsaved-buffer diagnostics.
- Hover, go to definition, find references, document symbols, workspace symbols, semantic completion, signature help, and semantic highlighting.
- Language server status and restart commands.
- Standard debug type `wbl` / `Waferbyte`.
- F5 build-before-debug orchestration for hosted, UEFI/QEMU, and freestanding/QEMU projects.
- Standard DAP adapter launch through `wbldbg --stdio`.
- VSCodium Variables, Watch, Call Stack, stepping, breakpoints, registers, and memory through `wbldbg`.

## Compiler Discovery

The extension searches for `wblc` in this deterministic order:

1. `waferbyte.compilerPath`
2. `waferbyte.sdkRoot/bin/wblc`
3. `$WBL_HOME/bin/wblc`
4. `wblc` on `PATH`

Discovery probes `wblc --version` through the WBL1.2 lane. Before a requested compiler command runs,this candidate profile additionally verifies the exact SDK2 compiler identity and,when sdkRoot is configured,the complete component/library pairing. A version string alone does not authorize a compiler operation.

Language-server startup requires the exact authenticated compiler1.2.0 and WBLLS0.3.1 binaries, language1.2 and Tooling API1.

Integrated debugging requires the exact paired WBLDBG0.3.7 binary and the existing V1 native/debug contracts. The debugger truthfully reports its language1.0/V1 adapter metadata; this is not rewritten to1.1.

## Language Server Discovery

The extension searches for `wblls` in this deterministic order:

1. `waferbyte.languageServerPath`
2. `waferbyte.sdkRoot/bin/wblls`
3. `$WBL_HOME/bin/wblls`
4. `wblls` on `PATH`

After discovery it runs `wblls --version`; the generic discovery lane accepts WBLLS0.3.x/language1.2/API1, and this candidate profile then requires exact WBLLS0.3.1/compiler1.2.0 hashes. The same discovered compatible `wblc` path is passed to `wblls` through initialization options.

## Debugger Discovery

The extension searches for `wbldbg` in this deterministic order:

1. `waferbyte.debuggerPath`
2. `waferbyte.sdkRoot/bin/wbldbg`
3. `$WBL_HOME/bin/wbldbg`
4. `wbldbg` on `PATH`

After discovery it runs `wbldbg --version` and requires the exact paired `wbldbg 0.3.7` version and binary hash, Waferbyte Language `1.0`, hosted debug adapter `1`, Debug Introspection ABI `1`, System Debug Mapping ABI `1`, and QEMU debug target `1`.

## Debugging

Press F5 in a simple WBL project to start a dynamic Waferbyte launch configuration. The extension infers the target from `wbl.json`:

- `x86_64-linux-hosted` -> hosted
- `x86_64-uefi` -> UEFI/QEMU
- `x86_64-freestanding` -> freestanding/QEMU

Project debug launches build with the debug profile by default. UEFI/freestanding QEMU targets add `--debug-rendezvous qemu`. The extension never edits `wbl.json`, `wbl.lock`, imports, or source files; dirty `.wbl` buffers are refused before a debug build.

UEFI/QEMU debugging needs OVMF CODE/VARS firmware. Set `waferbyte.uefiFirmwareCode` and `waferbyte.uefiFirmwareVars`, or use one of the bounded Linux discovery locations documented in `docs/VSCODIUM_DEBUG_V1.md`.

The extension uses VSCodium's built-in debug UI. Variables, descriptors, registers, watch/evaluate, raw memory, and WBL logical memory come from standard DAP responses produced by `wbldbg`; there is no custom debugger UI or TypeScript expression evaluator.

## Commands

- `Waferbyte: Show Toolchain Status`
- `Waferbyte: Show Language Server Status`
- `Waferbyte: Show Debugger Status`
- `Waferbyte: Restart Language Server`
- `Waferbyte: Debug Hosted`
- `Waferbyte: Debug UEFI`
- `Waferbyte: Debug Freestanding`
- `Waferbyte: Show Compiler Version`
- `Waferbyte: Check Current File`
- `Waferbyte: Build Project`
- `Waferbyte: Verify Imports`
- `Waferbyte: Hash Current File`
- `Waferbyte: Show Tokens`
- `Waferbyte: Show AST`
- `Waferbyte: Show HIR`
- `Waferbyte: Show IR`

Compiler commands use argument arrays and never concatenate shell command strings. Commands that operate on a source file require a real saved `.wbl` document. Dirty editor buffers are refused with a clear message. Live unsaved-buffer analysis comes from `wblls`, while explicit compiler commands continue to operate on saved disk bytes.

## Current Limitations

- Rename/refactor
- Formatting
- Hot reload
- Custom memory inspector UI

TextMate highlighting remains lexical only; semantic tokens, diagnostics, navigation, and editor intelligence come from `wblls`. Debugger intelligence comes from `wbldbg`.

The VSIX intentionally does not bundle `wblc`, `wblls`, `wbldbg`, GDB, QEMU, OVMF, compiler source, OS source, or release archives. SDK packages provide those tools separately and the extension discovers them through explicit paths, `waferbyte.sdkRoot`, `WBL_HOME`, or `PATH`.

## Development

```sh
npm ci --ignore-scripts
npm run compile
WBL_SDK_TEST_ROOT=/absolute/authenticated/sdk2-root npm test
npm run lint
```

VSIX packaging is local-only and must not publish to any marketplace:

```sh
npm run package:vsix
```

SDK identity is established only by an explicitly configured, verified sdkRoot.
Explicit invalid component selections fail without PATH fallback. Legacy SDK1.0.22 users retain extension0.3.2, and frozen SDK1.1.0 retains its original components. Never substitute their binaries or VSIX files for SDK2.0.0 candidates.

Use an isolated editor profile for experimental VSIX installation. Workspace trust remains enabled; trust only the local project whose code you intend to execute. Final SDK packaging,independent extractions,installation/support,licensing and publication authorization remain separate gates.

For a saved file inside a `wbl.json` project, **Check Current File** checks the
project graph using `wblc imports verify --project`. This command performs the
compiler semantic analysis with that project’s exact imports and library roots.
Outside a project, it retains the standalone `wblc check --module app` command.

## Explicit import maintenance candidate

WBL 1.2 now has an explicit, transactional `wbl-imports check|plan|apply|recover`
authoring workflow and extension 0.7.0 review/apply commands. Exact import
authentication remains mandatory. See the included `IMPORT_HASH_MAINTENANCE.md` workflow guide. This component set awaits coordinated SDK packaging.
