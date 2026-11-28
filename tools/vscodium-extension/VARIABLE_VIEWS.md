# Variable Views

Extension0.9.0 selects the exact WBLLS0.6.0/WBLDBG0.4.0/compiler1.2.0 successor
components. `view combined = first _ second` creates read-only live references;
ordinary `combined = first _ second` retains physical structural linking.
The shared authenticated frontend owns parsing, diagnostics, positions and tokens.
Quoted UTF-8 source remains readable after Save and reopening. No save hook
flattens a view, rewrites its strings or silently synchronizes import hashes.
Radix input remains a numeric-expression convenience; view operands are existing
variable references. Use explicit import review/apply/recover and controlled
canonical Save, with existing stale-version and dirty-buffer protections.

Debugger variable expansion includes the mandatory five fields, Display history,
read-only/live status and ordered reference identities. Bounded logical byte
inspection follows current variables without changing the stopped program.
The current SDK RC remains immutable; this component lane requires later SDK
assembly/installed qualification and owner release approval.
