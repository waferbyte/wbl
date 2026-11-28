# Decimal source with hexadecimal and binary entry

Extension 0.7.0 with authenticated WBLLS 0.4.0 adds authoring convenience to WBL
1.2. The compiler remains 1.2.0 and accepts decimal numeric source. Tooling API 1,
UTF-8 literals, binary variables and all native/runtime ABIs remain unchanged.

Type `0xFF`, `0Xff`, `0b101010` or `0B101010` in an ordinary numeric expression.
After a delimiter or caret departure, the extension replaces a complete token
with `255` or `42`. At EOF the caret still belongs to the token; leave it, save,
or run **WBL: Convert Radix Inputs to Decimal**. Paste and multiple carets use the
same whole-token rules. Conversion forms a separate undo step. Undo/redo does
not immediately reapply it; a later explicit conversion/save may normalize again.

Conversion uses exact integers. The currently qualified native decimal literal
profile accepts magnitudes from 0 through 18446744073709551615. Larger entries
are diagnosed and retained, never truncated. A preceding `-` remains WBL's unary
operator; it does not create a permanent signed type. Leading radix zeroes are
removed by decimal conversion. Existing decimal spelling is left alone.

Strings (including readable Unicode and escapes), comments, whole import
statements/paths/digests, identifiers, declarations' storage amounts, formal and
result names are protected. The compiler's lexer and parser determine ownership
and numeric expression positions; the UI does not contain a second WBL parser.
`buffer 0b` remains a zero-byte storage declaration. Unsupported contexts and
malformed statements are diagnosed without converting a valid prefix. `_` is
currently an identifier character, not a specified concatenation operator.

## Saving and the editor API boundary

Normal manual Save, Save All and autosave use VSCodium's will-save participant
for valid conversions. This participant has a shared 1.5-second editor budget;
VS Code may ignore late/failing participants, and extensions cannot cancel every
save path. Ordinary Save can therefore persist invalid or unconverted input.
A warning and diagnostics identify this; the unchanged compiler still rejects
it. No universal persistence guarantee is claimed for arbitrary editors, direct
filesystem writes, save participants that time out, or extension/server failure.

Use **WBL: Save Canonical Source** for a controlled operation that refuses
incomplete, invalid, unsupported, read-only or stale input before calling Save.
**WBL: Save All Canonical Sources** preflights every dirty WBL buffer before
saving each; it is not an atomic multi-file disk transaction. Authentication,
workspace trust and a ready matching WBLLS are required. Show the source document
for explicit conversion. Neither command saves unrelated non-WBL buffers.

Every plan is tied to the server-owned document version and exact UTF-8 SHA-256.
Concurrent edits invalidate it. Other source writers in this window share a
lease; independent processes still require the import tool's disk transaction
and recovery checks. The extension never discards unsaved edits.

## Exact imports

Decimal normalization changes real source bytes. It does not update dependent
hashes. Stale pins remain `E-IMPORT-HASH`; use the explicit import review, external
consent, apply and recover commands described in IMPORT_HASH_MAINTENANCE.md.
Changing a buffer after reviewing a plan requires a fresh review. No external
provider source is silently accepted or rewritten.

This feature does not add radix literals to the language or change runtime
interpretation. The same saved decimal source compiles identically outside the
editor. The new component tuple requires coordinated SDK integration before a
new package; old qualified packages and binaries remain immutable.
