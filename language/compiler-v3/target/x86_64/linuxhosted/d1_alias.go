package linuxhosted

import core "waferbyte/wbl/compiler-v3/ir"

// V1 aliases one formal to one descriptor. This is a native ABI validity
// constraint, not new WBL syntax or an implicit input-to-output copy channel.
func verifyNativeBindingAliases(p *core.Program) error {
	functions := map[string]*core.Function{}
	for _, f := range p.Functions {
		functions[f.ID] = f
		for _, b := range f.Bindings {
			if b.Input && b.Return && (b.ParamIndex < 0 || b.ParamIndex >= len(f.InputIDs) || b.ResultIndex < 0 || b.ResultIndex >= len(f.ReturnIDs)) {
				return capabilityError("invalid shared input/result binding indexes in %s", f.Name)
			}
		}
	}
	var blocks []*core.Block
	for _, m := range p.Modules {
		blocks = append(blocks, moduleBlocks(m)...)
	}
	for _, f := range p.Functions {
		blocks = append(blocks, f.Blocks...)
	}
	for _, block := range blocks {
		for _, op := range block.Operations {
			if op.Kind != "GetCall" {
				continue
			}
			f := functions[op.CalleeID]
			if f == nil {
				continue
			}
			for _, b := range f.Bindings {
				if !b.Input || !b.Return {
					continue
				}
				if b.ParamIndex >= len(op.Args) || b.ResultIndex >= len(op.Results) {
					return capabilityError("missing actual for shared input/result formal %q in %s", b.Name, f.Name)
				}
				a, r := op.Args[b.ParamIndex], op.Results[b.ResultIndex]
				// Computed argument temporaries cannot be result-name destinations.
				// Two module variable IDs are separate descriptors even if payloads alias.
				distinct := a != nil && r != nil && (a.Kind == "value" || (a.Kind == "variable" && r.Kind == "variable" && a.ID != r.ID))
				if distinct {
					return capabilityError("native V1 shared input/result formal %q in %s requires the same actual descriptor; use distinct formal names for distinct input and output roles", b.Name, f.Name)
				}
			}
		}
	}
	return nil
}

// Native callers and forwarded formal aliases may be unknown at compile time.
// Validate at callee entry, before PAER return selection or any WBL mutation.
// The native input-then-result slot layout and descriptor-address ABI stay intact.
func (g *generator) emitBindingAliasGuard(f *core.Function) {
	for _, b := range f.Bindings {
		if b.Input && b.Return {
			g.line("    mov rax, [rbp + %d]", 24+b.ParamIndex*8)
			g.line("    cmp rax, [rbp + %d]", 24+(len(f.InputIDs)+b.ResultIndex)*8)
			g.line("    jne __wbl_fail_96")
		}
	}
}
