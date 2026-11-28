# Explicit project import maintenance (WBL 1.2 / SDK 2.0 candidate)

`wbl-imports` 1.0.0 is an authoring tool. The compiler still requires every
import's exact raw-source SHA-256. No language amendment or new project manifest
is introduced. The tool uses the authenticated compiler lexer, parser, semantic
analyzer and project source provider. It never compiles against stale hashes.

## First project workflow

Use the absolute `bin/wbl-imports` and `bin/wblc` paths from the same authenticated
SDK component set. These components await coordinated SDK packaging; an older
qualified SDK does not acquire this capability automatically.

```sh
/path/to/sdk/bin/wbl-imports check --project ./wbl.json
/path/to/sdk/bin/wbl-imports plan --project ./wbl.json --out ./reviewed-imports.json
/path/to/sdk/bin/wbl-imports apply --project ./wbl.json --plan ./reviewed-imports.json --expect-plan PLAN_ID
/path/to/sdk/bin/wbl-imports check --project ./wbl.json
/path/to/sdk/bin/wblc build --project ./wbl.json --no-cache
```

Replace `PLAN_ID` with the exact digest printed in the reviewed preview. Plan
files are create-only: choose a new output path for a new proposal. Check and
plan never edit source, locks or caches. `--json` produces a structured report;
`plan --json` includes the complete proposal. Normal compiler commands remain
unchanged. Source changes are never triggered by saving a file.

An existing manifest's `sources` roots define the authorized scope, confined to
its directory. The root's reachable import graph is synchronized; unreferenced
modules are not silently added. Internal, current-user-owned regular source
files in that scope are eligible. System, external, locked and shipped sources
are read-only. Reaching one physical source with conflicting ownership fails.
Repeated imports retain the compiler's logical identity and alias rules.

For example, `main.wbl` importing `a.wbl` and `b.wbl`, both importing `leaf.wbl`,
requires leaf-first computation. Editing this leaf:

```wbl
message = "Hello, World!"
greeting = "नमस्ते दुनिया!"
value = 9
```

updates the two parent pins, then the two main pins to the newly calculated
parent bytes. Only parser-selected 64-character hash tokens change. Comments,
quoted text, Unicode normalization form, BOM policy and LF/CRLF bytes are not
rewritten. Hashes cover exact file bytes, including whitespace and comments.

## External review

A changed external dependency produces `EXTERNAL_REVIEW_REQUIRED`. Inspect the
actual provider change before consenting to its exact selected logical target
and actual digest. Consent must be supplied separately to both plan and apply:

```sh
/path/to/sdk/bin/wbl-imports plan --project wbl.json --accept-external path/to/provider.wbl=EXACT_SHA256 --out reviewed-external.json
/path/to/sdk/bin/wbl-imports apply --project wbl.json --plan reviewed-external.json --expect-plan PLAN_ID --accept-external path/to/provider.wbl=EXACT_SHA256
```

Targets are relative to the manifest directory unless absolute or a selected
compiler library logical identity. No wildcard or persistent trust cache exists.
External provider source is never rewritten, even with consent. A provider with
stale imports of its own must first supply internally coherent source. Consent
to old bytes does not authorize later changes. The preview lists read-only
selected dependencies; provider selection is the existing compiler policy.

## Strict checking and graph validation

`check` uses ordinary strict semantic analysis of disk bytes. Its hash rejection
still precedes parsing/traversal of an unauthenticated dependency, as in the
compiler. `plan` necessarily inspects the unverified authoring graph to propose
repairs, detects structural cycles with visiting/completed states, and then
runs the unchanged strict semantic analyzer on the complete proposed snapshots.
A proposed graph must pass before any source is staged. A diamond's completed
shared node is valid. Logical identity conflicts remain errors. No SHA-256
fixed-point search or verification exemption is introduced.

Errors include compiler source-located `E-IMPORT-HASH`, `E-IMPORT-CYCLE` and
`E-IMPORT-IDENTITY`, plus authoring ownership, stale-plan, concurrent-edit,
external-review and recovery diagnostics. The compiler's diagnostic precedence
is not claimed for an unverified authoring plan. Hash locations come from shared
lexer/parser spans, not regular-expression parsing of WBL source.

## Transaction and recovery contract

Apply recomputes and matches the complete reviewed proposal and its original
manifest/source identities. A plan is not a trusted replacement payload.
Every selected source is checked again. The supported implementation is Linux
amd64 on a local filesystem with procfs, directory fsync, `O_TMPFILE`, atomic
`renameat2` exchange and no-replace support. Unsupported capabilities fail closed.
All modified files must be on the project directory's filesystem.

A private, exclusively acquired `.wbl-imports-transaction` directory coordinates
apply/recover processes. Fully written and fsynced anonymous files are linked
only after durable creation receipts identify their inodes and contents. Each
source replacement is atomic; the **multi-file operation is recoverable, not
simultaneously atomic to all readers**. A durable journal precedes replacements.
The displaced original inode and a private backup remain until ordinary strict
post-commit verification and snapshot validation succeed. The committed marker
precedes cleanup. File mode, owner and group are preserved. Wide filesystem
identity values are decimal strings in JSON to survive editor round trips.

```sh
/path/to/sdk/bin/wbl-imports recover --project ./wbl.json --json
```

After interruption, explicit recovery rolls back an uncommitted transaction or
finishes cleanup of a committed one. Recovery can itself be restarted. Active
transactions are rejected. Ordinary failures attempt rollback. A changed or
unknown file is retained and reported instead of overwritten/deleted; manual
reconciliation may be required. Retain the complete journal and stage files in
that situation. Do not delete them or retry with forged metadata. Stop other
writers and inspect the diagnostic and backups before deliberate reconciliation.
The journal is not a permanent qualification archive and is removed on success.

Unchanged sources remain byte-identical. Changed sources receive new inodes.
Symlink components, hardlinked owned sources, special files, path escapes,
ambiguous ownership and owned files carrying extended attributes/ACLs or special
mode bits are rejected. Permissions are not relaxed. This conservative authoring
profile does not remove the compiler's existing supported symlink behavior.

Independent writers are not locked out by the tool. Preflight, per-file exchange
validation and post-verification detect observed concurrent changes and preserve
conflicts. No guarantee is made against arbitrary writes after commit or a
filesystem that violates fsync/rename durability. Finish recovery before another
build or authoring transaction. Repeating the same approved plan against its
exact verified post-state returns `ALREADY_APPLIED` without writes; other stale
plans are rejected. Physical source-version changes before apply are not ignored.

Exit statuses: 0 successful check/plan/apply/recovery; 1 stale/invalid strict
check; 2 invalid command, plan, ownership or external consent; 4 busy/recovery
attention. JSON diagnostics identify the precise error; no errors are suppressed.

## Editor

Extension 0.6.0 offers **WBL: Review Import Hash Changes**, **Accept Reviewed
External Import Hashes**, **Apply Reviewed Import Hash Changes**, and **Recover
Import Hash Update**. A stale-hash diagnostic also offers a review quick fix.
The review is a read-only document containing affected files and exact hash
replacements. Applying is a separate explicit command. External acceptance is a
separate modal target/digest review followed by a fresh plan and explicit apply.

The command requires a trusted workspace and the exact authenticated sibling
`bin/wbl-imports` of the selected absolute compiler. No PATH fallback is used
for source-writing authoring commands. With an SDK root, every component and
source pin must match the tuple. Dirty project/dependency buffers are rejected;
they are neither saved nor discarded automatically. Source-version or disk
changes invalidate a review. Even a clean editor buffer must match the exact
reviewed disk snapshot. After commit, the command waits for open clean buffers
to reload before restarting diagnostics. A reload timeout reports the verified
disk status and requires deliberate reopening; it never discards a buffer. An editor change during apply cancels ongoing work;
any necessary disk recovery remains explicit. Successful updates restart the
existing WBLLS to refresh diagnostics. WBLLS never replaces a still-open older
source version silently. Use normal explicit save/reload choices if a source
buffer and disk differ.

## Compatibility and qualification

WBL 1.2, compiler 1.2.0, SDK 2.0.0 contracts, Tooling API 1 and debugger ABI remain.
WBLLS 0.3.1 authenticates the successor frontend; extension 0.6.0 adds commands;
WBLDBG 0.3.7 and all 17 public modules/196 declarations remain unchanged. No
runtime descriptor, PAER, Display Link, import mode or public library signature
changes. The new compiler binary has a new identity because its project API
export changed; prior binaries and SDK RC archives are immutable.

Maintained tests reside in `importmaint/`, `wblls/server/import_maintenance_test.go`,
and `vscodium-extension/test/import-maintenance.js` plus the real editor workflow.
Qualification uses explicit compiler/tool binaries and authenticated source
exports. Native graph tests require `WBL_PARAMETERLESS_COMPILER`; LSP tests also
require `WBL_IMPORTS_TEST_BINARY` and `WBL_IMPORTS_TEST_BINARY_SHA256`. Recovery
interruption injection is private to Go tests and is not a production CLI mode.
The subsequent coordinated SDK campaign must assemble and independently qualify
this complete exact component set before release. No public distribution is
implied by source-level qualification.

## Radix-authoring successor

The current editor tuple is WBLLS 0.4.0 / extension 0.7.0. Compiler 1.2.0,
`wbl-imports` 1.0.0, authenticated frontend and transaction protocol are unchanged.
Radix conversion is an ordinary source edit; reviewed plans become stale and
require review again. Explicit canonical saves and import apply/recovery share a
window-level writer lease. Independent disk writers remain subject to native
transaction identity/recovery checks. No dependent hash is synchronized on Save.
See `RADIX_EDITOR_INPUT.md` for exact save API limits and protected source rules.
