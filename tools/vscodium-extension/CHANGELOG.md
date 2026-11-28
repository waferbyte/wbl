# 0.8.0 — physical structural linking candidate

Authenticated WBL1.2 `_` frontend/semantic-operator support; compatible WBLLS0.5.0, WBLDBG0.3.8 and import-maintenance1.0.1 identities. Radix conversion, source preservation and explicit import transactions remain unchanged. SDK assembly/qualification and public release are separate gates.

# 0.7.0

- Add decimal-normalizing radix authoring using authenticated WBLLS 0.4.0.
- Add controlled canonical Save/Save All, stale revision protection, whole-token
  validation and import-update coordination. No compiler grammar changes.
- Preserve quoted UTF-8, comments, imports, undo and exact component validation.
- Document ordinary save-participant limitations explicitly.

# Changelog

## 0.6.0 (SDK 2.0 candidate; unpublished)

- Add explicit import-hash review, external-consent, apply and recovery commands.
- Reuse authenticated compiler parsing/resolution; preserve exact raw-byte hashes.
- Reject dirty buffers, stale proposals and changed component identities.
- Pair compiler 1.2.0, WBLLS 0.3.1, wbl-imports 1.0.0 and unchanged WBLDBG 0.3.7.
- Make normalized VSIX timestamps independent of the build timezone.

## 0.3.2

- Declare standard WBL source-breakpoint support with `contributes.breakpoints`.
- Preserve standard VSCodium gutter and F9 breakpoint behavior without custom breakpoint UI.

## 0.3.1

- Suppress editor debug-start auto-save for WBL debug launches so dirty source is refused before build/debug.
- Harden language-server lifecycle restart/stop handling and multi-root debug project resolution.

## 0.3.0

- Register Waferbyte debug type `wbl` using the standard VSCodium debug contribution.
- Launch `wbldbg --stdio` through `DebugAdapterExecutable`; no DAP proxy or debugger logic is implemented in TypeScript.
- Add F5 build-before-debug orchestration for hosted, UEFI/QEMU, and freestanding/QEMU projects.
- Discover and validate `wbldbg`, `wblc`, `wblls`, GDB, QEMU, and OVMF firmware settings.
- Add launch snippets, debugger status, dirty-source prebuild protection, and source-drift warnings during active sessions.
- Keep VSIX packaging editor-only; compiler, language server, debugger, GDB, QEMU, and OVMF remain SDK/toolchain dependencies.

## 0.2.0

- Integrate `wblls 0.1.0` through a standard LSP client.
- Add live diagnostics, hover, definition, references, document/workspace symbols, semantic completion, signature help, and semantic tokens.
- Add language-server discovery, validation, status, restart, and trace settings.
- Preserve saved-file compiler command behavior and dirty-buffer refusal.
- Keep debugger, formatter, rename/refactor, and hash rewrite workflows out of scope.

## 0.1.0

- Add SDK-02 Waferbyte Language extension foundation.
- Register `.wbl` files as language id `wbl`.
- Add lexical TextMate grammar, language configuration, snippets, project JSON schemas, and saved-file compiler commands.
- Reserve future wblls and wbldbg integration points without implementing LSP or DAP clients.

## 0.9.0 — unreleased Variable Views successor

- Authenticate the compiler1.2.0/WBLLS0.6.0/WBLDBG0.4.0/import-tool1.0.2 lane.
- Recognize contextual non-destructive live view bindings through the shared
  compiler frontend; preserve physical linking, UTF-8, radix and import workflows.
- Inspect readonly view identities and ordered live contents in the debugger.
