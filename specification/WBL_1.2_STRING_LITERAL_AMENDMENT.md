# Waferbyte Language 1.2 — UTF-8 quoted binary literals

Copyright © 2026 Siliconlegis Private Limited. CC-BY-4.0.

Normative successor amendment, authorized by the owner in
WBL-UTF8-STRING-LITERAL-CONFORMANCE-IMPLEMENTATION-01. No public distribution
or release is authorized by this document.

WBL 1.2 consists of the preserved 1.0 specification (SHA-256
`ab85d7f35e19ce24a0adab3b2c0d7c5d886c91b49a452e048d04888c329a6bbb`),
the preserved 1.1 amendment (SHA-256
`21462a58e2c8261776b61e06127005a3802826c7c06d98d28be2471b5d40e67e`),
and this amendment. It adds the following literal production to Section 10
and expression primaries in Appendix A. It does not amend the frozen files.

## Quoted expression

```text
utf8-literal = '"' { unicode-character-except-quote-backslash-control
                     | '\"' | '\\' | '\n' | '\r' | '\t' | '\0' } '"'
```

The delimiters are ASCII double quotes. Direct characters must form valid
UTF-8 encoding of Unicode scalar values. Direct U+0000 through U+001F are
rejected; use the listed escapes. No normalization, case folding, BOM insertion
or terminator insertion occurs. UTF-8 byte sequences between delimiters are
copied unchanged, except for the following escapes:

| Source | Represented bytes (hexadecimal notation in this table only) |
|---|---|
| `\"` | 22 |
| `\\` | 5C |
| `\n` | 0A |
| `\r` | 0D |
| `\t` | 09 |
| `\0` | 00 |

`""` is zero bytes; `"A"` is one byte; `"\0"` is one zero byte.
There is no implicit NUL. Byte length is the number of represented UTF-8 bytes,
not characters, grapheme clusters, storage capacity or target words.
Decomposed and composed Unicode spellings remain distinct byte sequences.

Escapes not listed above, raw newlines, escape-newline continuation and
unterminated literals are invalid. Interpolation, implicit concatenation,
regular expressions and raw/multiline literal forms are not added. Dots,
comment markers, keywords, commas, parentheses and `~` inside a literal are
data. Outside literals, existing comments, continuation, canonical decimal
numeric syntax, identifiers, imports and operator precedence remain unchanged.
Imports still use their existing unquoted path production.

## Binary value and expression contexts

A literal is a binary-value expression, not a permanent variable type. It is
valid as a declaration initializer, assignment value and ordinary expression
argument, including GET/SET actual inputs. Existing numeric/bit operators apply
their existing binary interpretation; `+` does not become concatenation.
Result lists and assignment destinations still require valid destinations;
a literal is not one. Existing callable arity and formal/result alias rules
remain authoritative. A GET returns data only through its explicit results.

```wbl
message = "Hello, World!"
greeting = "नमस्ते दुनिया!"
name = ""
letter = "A"
workspace __ = "A"
exactBuffer 1b = "A"
get from Copy for source to result
    result = source
done
get call Copy for "नमस्ते" to answer
```

Quoted values and ordinary copies of these values preserve their exact byte
extent through unqualified and dynamic destinations, argument materialization,
explicit results, nested calls and recursion. Reassignment to an ordinary
numeric expression restores ordinary target-word numeric representation.
This representation policy is associated with the current binary value, not
with a source name, source hash or permanent string type.

An explicitly fixed-size destination retains its declared storage contract.
A declaration such as `empty 0b = ""` initializes a zero-byte external value.
An uninitialized zero-capacity declaration retains its existing default numeric
word semantics; zero capacity alone does not invent a logical text length.
Assignment of an exact-extent value is valid only when its byte extent equals
that fixed extent. A mismatch must be rejected, not silently truncated, padded,
or reported as a different string length. For example `buffer 8b = "A"` is a
storage-extent error. Explicit binary range-copy APIs remain available for
programs intentionally placing bytes in a larger buffer. No new syntax is
needed for those operations. Existing non-quoted binary/numeric fixed-storage
assignment behavior is unchanged.

## Representation, lifetime and observation

Each represented byte sequence is promoted to hidden WBL data storage; it is
not application data encoded as executable instruction immediates. The native
ABI still has exactly five fields: Start Address, Size/inline payload, Left
Link, Right Link and mandatory Display Link.

The x86-64 implementation uses the existing external representation for all
exact-extent quoted values, including zero and values shorter than one word.
Start Address is nonzero; Size counts meaningful local bytes; linked Size
fields sum to the exact extent. An empty value uses a valid zero-byte anchor.
Unused allocator capacity and seed padding are not data. No length is invented
from an inline word. Numeric inline values keep their existing meaning.

Implementation metadata may preserve that external-storage policy during
copies. It must not add a descriptor field, encode an alternative hidden length,
restrict binary interpretation, create a permanent variable type, or privilege
particular source identities. The policy itself must be restored by PAER when
it is changed on a non-result variable.

Module-owned names, independent mutable module instances, private compiler
temporaries, formal aliases and the native descriptor-address call ABI remain
unchanged. Strict PAER restores descriptor, bytes, links, ownership and
representation policy for every non-result. Mandatory Display identity remains
stable. Observation history is not rolled backward; committed mutations and
required restorations advance generation modulo 2^64.

## Source files, imports, diagnostics and compatibility

Saved source retains readable quoted text and chosen escape spelling. The
compiler and editor must not rewrite it into decimal character sequences.
Byte length applies to decoded value bytes; import identity applies to the
entire unchanged raw UTF-8 source file. Different Unicode spellings or escape
spellings change the source hash, even when decoded values are equal.

Lexical errors identify the source file and offending literal/escape span.
Malformed placement, destinations and arity use existing parse/semantic
diagnostics. A checked fixed-storage mismatch uses the target's existing
storage-fault mechanism. Target resource limits remain explicit diagnostics or
runtime faults, not silent truncation.

Previously supported WBL 1.1 source keeps its interpretation. Older compilers
reject the newly introduced quotes. Specification 1.2 and compiler 1.2.0 name
this additive language lane; the unreleased SDK remains 2.0.0. Tooling API 1
may be retained when the same frontend and additive literal classification are
qualified. Native debug record layouts remain V1; changed components require
new source and binary identities. Full SDK packaging and public release are
separate qualification and owner-authorization gates.
