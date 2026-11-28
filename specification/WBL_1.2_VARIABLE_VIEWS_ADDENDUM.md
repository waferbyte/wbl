# WBL 1.2 pre-release addendum — live Variable Views

Copyright © 2026 Siliconlegis Private Limited. CC-BY-4.0.

Owner authority: WBL-VARIABLE-VIEWS-CONTRACT-AND-IMPLEMENTATION-01. This additive,
separately authenticated pre-release contract preserves frozen WBL1.0/1.1, the
1.2 UTF-8 amendment and qualified physical structural-linking addendum. SDK2.0.0
is unreleased. No publication is authorized by this document.

## Contextual binding syntax

```
view empty
view single = first
view combined = first _ second
view other = second _ first _ second
view nested = combined _ other
```

`view` is contextual only when followed by a binding name in this statement
form. Existing `view = 7`, `view 8b` and `view __` retain their old meanings.
`view` remains an ordinary identifier elsewhere. The ambiguous name `__` after
`view` retains its existing storage-declaration interpretation. A new view head
must be an ordinary module-variable identity or a formal/result alias resolving
to one. The target must support an independent zero-byte external head and have
no occupied physical Left/Right links. Fixed-capacity targets are rejected.

The right side is an ordered composition of existing variable references with
standalone `_`, with the existing low precedence, left associativity, identifier
boundaries and parentheses. Qualified imported variable references use existing
alias resolution. Literal/computed operands must first be assigned explicitly to
ordinary variables; they are not retainable view references. The empty statement
binds/rebinds an empty view. There is no implicit concatenation or new data type.

**Inside this binding only**, `_` constructs reference metadata. It does not
execute physical structural linking. Ordinary `head = a _ b` retains its actual
reciprocal physical-link semantics. Creating, reading and destroying a view
changes no source descriptor field, payload, Display record or physical edge.
Payload bytes are never examined to decide whether a composition is meaningful.

## Identity, reads and live state

Each view has its own five-field descriptor and mandatory Display identity. Its
local Size is zero, its physical links are zero, and its nonzero Start names an
owned zero-byte external head with private reference bookkeeping. Bookkeeping
is not exposed as payload. No descriptor field or flag bit stores a view type.
A private sidecar authenticates the binding's role. No sixth field, pointer tag,
lock bit or permanent string/numeric type is introduced.

References identify variables in the current module instance, not payload
addresses or frozen values. A source's ordinary value replacement remains
visible without rebuilding the view. Each physical source contributes its
current ordinary logical Right-linked value. Nested views contribute their
current ordered logical contents. Repeated references are valid and contribute
repeated observations; many independent arrangements may coexist. No terminator,
padding, byte conversion, Unicode normalization or implicit materialization is
introduced. Empty sources/views contribute zero bytes; inline values contribute
the existing target-unit binary representation, not an invented text length.

`sizeOF`, bounded binary reads and chunk-aware consumers traverse the logical
contents. Passing a view as an ordinary variable actual preserves its identity
and does not copy the source payloads. A view is read-only: ordinary assignments,
range writes, native writes and physical link operations targeting it fail.
Explicit `view name ...` rebinding is permitted. `addressAT` and contiguous-only
consumers reject views instead of exposing bookkeeping or silently flattening.
Ordinary value-copy assignment (`snapshot = combined`) and explicit range-copy
operations retain their existing materialization semantics and produce independent
ordinary values. They are explicit copies, not live view aliases.

## Lifetime, PAER and topology

The initial maintained profile retains only current-context, source-visible
module identities. Module variables have module-instance lifetime even when
introduced in a function. Formal/result aliases may refer to those identities.
Private expression/activation descriptors, raw foreign descriptors and references
from a different mutable context are rejected. A view may therefore escape a
function through an explicit GET result without dangling activation storage.
Releasing/replacing a source **value** does not destroy its variable identity.
Destroying the whole context ends its views and sources together; existing
active-instance destruction rejection remains authoritative. No payload is copied
to conceal an unsafe lifetime, and views do not keep another context alive.

View references form a directed acyclic graph. Repeated visits and repeated
sources are not cycles. Rebinding is preflighted against the existing graph;
self-reference and indirect cycles fail before the target changes. Physical-link
relationships remain independent and retain their established safety rules.

Strict PAER applies to the head, reference bindings and sources. A non-result
rebind is restored; an explicit result may persist while non-result sources
restore, and its live reads then see the restored source state. Immutable semantic
reference vectors are pinned through PAER before-images and reclaimed safely.
Derived read caches are not source values or identity snapshots. Source mutation
and restoration advance dependent heads' Display observation generations, modulo
2^64, without changing any source Display identity or resetting history.

The native ABI requires exclusive execution ownership of one mutable context.
Independent contexts may execute concurrently with independent instances. This
addendum does not authorize concurrent native entry into the same context or
promise an atomic multi-variable snapshot. A synchronous chunked read leases its
reference structure; incompatible reentrant mutation is rejected. Native callers
must obey the existing context/storage/observer lifetime contract. No global lock,
OS-specific context identity, TLS slot or scheduler contract is introduced.

## Maintained profile bounds and failures

The initial x86-64 profile supports up to16,384 references per binding and a checked
nested traversal depth of256, subject to its existing4096-block owned-memory pool.
These are target resource limits, not language numeric widths or permanent types.
Allocation, arithmetic overflow, expired/foreign/private identity, cycle, readonly,
contiguous-consumer and malformed resource states fail deterministically under the
checked runtime failure96 contract. Preflight precedes semantic commit. Exhaustion
and future memory-growth policy remain separate required pre-release work.

Metadata uses ordinary owned pool blocks plus a context-private role index. It
adds32,896 context bytes only when views are present; a small binding uses one
4096-byte pool block, with16-byte identity/prefix entries and a256-byte header.
Larger bindings use indexed metadata blocks; creation work depends on reference
structure, not operand payload size. Logical identities resolve through the current
module registry, allowing a future qualified allocator to relocate backing without
changing reference semantics. This does not implement a relocating allocator.

## Compatibility and imports

WBL1.1 and all historical artifacts remain unchanged. This is a WBL1.2 pre-release
addendum on the compiler1.2.0 development line. Tooling API1 and native descriptor
ABI remain unchanged; changed artifacts require new immutable hashes. Saved quoted
UTF-8 stays readable. Raw-source SHA-256 includes every byte of view declarations;
stale imports remain errors, with explicit wbl-imports check/plan/apply/recover
required to authorize project-owned updates. Radix editor convenience remains
editor-only. No SDK package is rebuilt by this addendum.
