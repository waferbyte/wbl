# WBL 1.2 pre-release addendum — physical structural linking

Copyright © 2026 Siliconlegis Private Limited. CC-BY-4.0.

Owner authority: `WBL-BINARY-CONCATENATION-CONTRACT-RESOLUTION-01`, structural
clarification and subsequent Option 2 decision. This separately traceable
pre-release addendum preserves the frozen WBL 1.0/1.1 documents and the existing
WBL 1.2 UTF-8 literal amendment. It does not authorize public distribution.

## Expression and binding

A standalone identifier token `_` between two expressions is the physical
structural-link operator. It has lower precedence than the existing binary
operators and associates left to right. Parentheses retain their established
meaning. Embedded underscores remain identifier characters: `first_second` is
one identifier. An identifier named `_` remains valid in primary/name positions.
Token separation is required wherever the existing lexer would otherwise form
one identifier; this addendum does not split existing identifier tokens.

```wbl
first = "नमस्ते"
second = " दुनिया"
combined = first _ second
```

For an assignment/declaration whose outermost right-hand expression is `_`, the
destination identifies its **own independent zero-byte head descriptor**. The
destination must be a writable variable/binding capable of that representation,
not a fixed-capacity object, hardware register, raw address or range destination.
Only this expression-binding path changes. Ordinary `=` still copies a value;
`copy = combined` is an ordinary explicit value copy, not a structural alias.

An `_` expression used inside another expression or as a call actual has a
private compiler-owned head with the corresponding expression/activation
lifetime. Unnamed nested `_` expressions may be combined into one ordered
binding without creating observable intermediate identities. Named heads used
as operands keep their identities and their existing internal relationships.

## Physical topology, not content interpretation

An operand denotes an existing binary-variable descriptor, including the hidden
storage or private descriptor used for an ordinary literal/value expression.
Its contents are never classified as text, numbers, images or other data types.
There is no content-compatibility test, conversion, payload copying, flattening,
terminator insertion or Unicode normalization in the linking operation.

The head uses the existing external representation with a valid nonzero
zero-byte anchor and local Size zero. All descriptors retain exactly Start,
Size/inline payload, Left, Right and mandatory Display. Operand Start, local
Size/payload bits, Display identity and owned backing remain unchanged by `_`.

Each supplied operand is the root of a whole existing Right-linked component.
Components are joined in source order. The head precedes the first component;
the tail of each component precedes the next root. Every new `L.Right = R`
connection has reciprocal `R.Left = L`. Existing internal connections are kept.
The result is an ordinary WBL binary variable with a structural head, not a new
permanent type. An operand retains its identity and local payload, while its
logical Right-linked suffix can grow when its component is connected. Thus
`sizeOF(first)` and ordinary reads/copies from `first` follow the connected suffix,
as they do for established linked storage; `_` does not promise an independent
arrangement or a snapshot of the former value. Existing logical traversal follows Right links: an inline node
contributes one target unit; an external node contributes its exact local Size;
the head contributes zero. Capacity padding is not data.

A node cannot occupy two positions in one physical chain. Repeated identities,
self-links, cycles, overlapping components, occupied root Left links, foreign
contexts and inconsistent/unowned edges must be rejected before topology
changes. Rebinding an existing head may remove only that head's own connecting
edges; it must preserve other heads' internal connections. These are structural
safety rules, not judgments about whether particular payloads are meaningful.
The maintained profile rejects an external operand whose backing overlaps mutable
variable-descriptor or Display metadata. Such metadata-backed borrowing has no
qualified lifetime/restoration/observation contract for physical linking. An inline
operand keeps its own inline payload, and distinct descriptors may share ordinary
external payload storage when their ownership/lifetime and PAER conditions hold.
Ordinary assignments and low-level binary operations retain their own contracts;
this is an address-geometry boundary for `_`, not content/type checking.

## Identity, mutation and ownership

The links refer to identities, not frozen payload snapshots. A permitted in-place
payload edit is visible through the same linked structure. Whole-value assignment
and release retain their established replacement semantics: bindings borrowing
the replaced variable, and their dependent ancestor bindings, are dissolved
safely. Their heads become empty; unrelated nested bindings and the other
operands' owned storage remain intact. Reassignment does not create a dangling
borrow or make a head the owner of its operands. Explicit ordinary value copying
is allowed to copy bytes; the `_` operation is not.

Compiler temporaries are not programmer-visible local namespaces. Their reuse
and cleanup cannot leave a structural result referring to an expired activation.
A head must not retain an operand beyond that operand's supported lifetime.
Independent contexts have independent mutable descriptors, links and bookkeeping.
Sharing immutable compiled code does not authorize sharing mutable instances.

## PAER and observation

PAER restores non-result state, including physical links and ownership. A physical
link cannot persist across a return boundary while one endpoint must be restored
to its prior unlinked state. At every boundary a change escapes, affected owned
identities must have compatible explicit-result status. The first common
non-result boundary restores the change and ends its propagation. Unknown result
sets, incompatible aliases, pending restorations that would overwrite retained
links, and insufficient lifetimes must fail closed. A caller must explicitly
return the affected variables if it intends their structural changes to persist;
there are no implicit endpoint results or SET preservation exemptions.

Structural before-images contain edge ownership and zero-byte heads, not operand
payload copies. Ordinary payload writes retain ordinary PAER journaling.
Display identity remains stable; committed changes and required restorations
publish through the existing observation system after reciprocal topology is
coherent. History is not rolled back; generations wrap modulo 2^64.

## Validation, limits and compatibility

Malformed syntax uses existing parse/semantic diagnostics. Structural, lifetime,
overflow and resource failures use the maintained target storage-fault contract.
Preflight must finish before graph mutation. The x86-64 candidate bounds live
binding edges at 4,096 and Right traversal at the existing 4,098-node limit,
including the head. These are checked target limits, not source-language word
sizes or permission for unchecked pointer arithmetic.

Raw-byte SHA-256 imports, logical identities and supported acyclic graphs remain
mandatory. This additive unreleased lane remains WBL 1.2/compiler 1.2.0, with new
immutable source/binary identities; historical binaries are not relabelled.
SDK 2.0.0 packaging and final public acceptance remain separate gates.

Variable Views are a **mandatory separate pre-release feature**. They must be
non-destructive, read-only, live ordered references, including repeated references
and multiple arrangements. View construction must not invoke this physical
operator or modify operand links. The proposed `view` syntax remains provisional
and is not introduced by this addendum.
