# WBL 1.2 physical structural linking

`combined = first _ second` binds an independent zero-byte head to the existing
variable identities. Reciprocal Left/Right links connect their complete existing
components in order. It performs no content/type classification or operand
payload copying. Ordinary `copy = combined` remains an explicit value copy.

Use token boundaries: `first_second` is still one name. A standalone infix `_`
has the lowest binary precedence and associates left to right. `_` is still a
valid identifier in primary/name positions. UTF-8 quoted text stays readable;
quoted `_` is data. Radix input uses the existing explicit canonical-save path;
only valid completed numeric input converts to decimal. It never changes strings,
comments, import paths or hashes, and never synchronizes imports implicitly.

```wbl
first = "नमस्ते"
second = " दुनिया"
combined = first _ second
```

This is physical topology with identity-based live data, not a non-destructive
view. A variable cannot occupy two positions in a chain. Occupied roots, cycles,
insufficient lifetimes and incompatible result/restoration obligations are
rejected. A permitted in-place payload edit is visible through the structure.
Whole-value replacement dissolves affected physical bindings safely; other
variables retain their ownership. A head never owns its operands' backing.

A GET that retains new physical links must explicitly return the affected
identities, not only the head:

```wbl
get from Link for a, b to head, a, b
    head = a _ b
done
get call Link for first, second to combined, first, second
```

SET and other non-result call boundaries restore state under strict PAER.
Ordinary independent alias replacement is different from an in-place write
through an alias. The latter must have compatible restoration requirements for
all affected physical values. The compiler does not turn a physical head into
a byte copy to resolve an alias conflict. Unknown/unbounded native effects have
no interception guarantee and retain their established fail-closed contract.

All descriptors retain five fields and mandatory Display. Exact external Size
represents a head's zero local bytes; inline values retain target-word meaning.
Right-linked logical reads can include both inline and external nodes. No NUL
terminator or content interpretation is introduced.

WBLLS uses the authenticated compiler frontend for operators, diagnostics,
positions and incremental editing. WBLDBG's successor reader handles mixed
inline/external chains and zero-byte heads without changing the V1 descriptor or
debug ABI. The successor component lane is compiler1.2.0, WBLLS0.5.0,
WBLDBG0.3.8, extension0.8.0 and wbl-imports1.0.1, with Tooling API1. Exact immutable
source and binary identities are required; a shared version banner alone is not
a component-authentication substitute. SDK2.0.0 reassembly and coordinated
installed qualification remain separate gates.

Project-owned import changes use the existing explicit
`check -> plan -> apply -> recover` workflow. Raw UTF-8 source bytes remain the
SHA-256 authority. External dependency acceptance and dirty-buffer protections
are unchanged.

Variable Views are mandatory before first public release in their own future
milestone. Their syntax is provisional. They must not invoke physical `_`, mutate
referenced links or copy payloads. This milestone does not implement views.
