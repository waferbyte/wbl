# Waferbyte Language Specification 1.1

Normative compatible revision: complete optional `for` syntax.
Copyright © 2026 Siliconlegis Private Limited. CC-BY-4.0.

## Authority and complete specification

WBL1.1 consists of the complete preserved Waferbyte Language Specification1.0
PDF, SHA-256 ab85d7f35e19ce24a0adab3b2c0d7c5d886c91b49a452e048d04888c329a6bbb,
and this normative successor amendment. Both documents must accompany a WBL1.1
distribution. Every baseline rule remains normative except the precise Section15
and Appendix A declaration/call template changes below. Appendix B's reserved
words and all other normative clauses remain unchanged.

This follows the frozen baseline's Appendix D change-control process. The owner
approved declarations and calls in WBL-PARAMETERLESS-CALL-FOR-COMPLETION-01,
approved the version tuple in WBL-1.1-RELEASE-VERSION-AND-COMPATIBILITY-POLICY-01,
and authorizes this local official successor in
WBL-1.1-OPTIONAL-FOR-COORDINATED-RELEASE-01 RESUME. Release qualification and
annotated source tags bind the final distribution; no public publication is
implied by this document.

## 1. Current frozen rule

The baseline canonical templates contain `for` in GET/SET declarations and calls.
Previously valid explicit-empty and nonempty-list forms remain valid.

## 2. Replacement rule — Section15 and Appendix A

For function and method/procedure declarations, `for` is optional exactly when
the formal parameter count is zero. For function and method/procedure calls,
`for` is optional exactly when the actual argument count is zero. A nonempty
formal parameter or actual argument list MUST follow `for`.

```text
get from name [for [formal-list]] to [result-list]
    body
done
set to name [for [formal-list]]
    body
done
get call qualified-name [for [argument-list]] to [destination-list]
set call qualified-name [for [argument-list]]
```

These templates reuse the baseline identifier, expression/list, separator and
logical-statement rules. They introduce no punctuation or empty-list marker.
GET CALL still requires `to`, including a supported empty destination list.
Results are destinations, not actual arguments. Existing argument/result count,
name, alias, ownership and callable-kind validations remain in force. SET calls
without `for` end at the existing newline/EOF logical boundary. Neither omitted
spelling consumes a following body statement. Existing comments, reserved names
and absolute-end-of-line `~` continuation rules are unchanged.

Complete accepted example:

```wbl
get from Read to result
    result = 7
done
set to Initialize
done
get call Read to result
set call Initialize
get call Read for to result
set call Initialize for
get from Add for a, b to result
    result = a + b
done
get call Add for 7, 9 to total
```

Historical `get call Tick for to` remains valid for a zero-result callable.
Multiple result destinations retain their original meaning. Examples of rejected
forms: `get call Add x, y to total`, `set call ClearBuffer buffer`,
`get call Read` without `to`, duplicate keywords and malformed separators.
Unknown/wrong-kind qualified callables and arity errors retain semantic checks;
historical unqualified unresolved calls retain their deferred native-build error
stage. No default arguments, implicit parameters or implicit results are added.

## 3. Why a library or IDE cannot implement this rule

This changes source recognition before semantic resolution. It belongs in the
single shared compiler frontend, not a library, IN, breakup, TRAP or editor
rewrite. WBLLS must use that same authenticated frontend through Tooling API1.

## 4. Backward compatibility and unchanged constitution

This is an additive spelling revision. All valid WBL1.0 source remains valid.
The five fields remain Start Address, Size/inline payload, Left Link, Right Link
and mandatory Display Link. Binary-only variable semantics, PAER first-touch and
restoration, linked/external/inline storage, aliasing, observer ordering,
execution-context identity, exact raw-source SHA-256 imports, return ownership,
native call ABI and V1 debug contracts are unchanged. No lock/dirty flag, static
type, runtime dispatch path or optimization is introduced by the spelling.

## 5. Affected compiler and tooling areas

Only the already-qualified GET/SET declaration/call parser paths implement the
revision. Runtime/backend/optimizer bytes are preserved. Tooling API1 remains
the interface; compiler source commit/tree/export/parser hashes bind its grammar.
Old official compiler1.0.23 does not implement the added spellings.

## 6. Migration and qualification

Compare old/new AST/HIR and argument/result bindings; execute hosted/freestanding/
UEFI witnesses, PAER/Display/linked ownership and exact-import negatives. Require
compiler/bootstrap/runtime regressions, tools/LSP/editor/debugger qualification,
independent builds and independently extracted SDK acceptance. Source locations
and DWARF producer metadata may differ without changing execution meaning.
Unchanged public WBL modules retain their exact original source hashes.

## 7. Owner decision and release identity

Approved precise rule: zero parameters/arguments permit omitted `for`; nonzero
lists require it, for both GET and SET declarations and calls. Specification1.1,
compiler1.1.0, SDK1.1.0, WBLLS0.2.0 and extension0.4.0 form the successor lane.
WBLDBG0.3.6 remains the unchanged V1-ABI debugger under the explicit compatibility
addendum. Historical WBL1.0/SDK1.0.22/editor0.3.2 installations remain independent.
