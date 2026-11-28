package linuxhosted

import (
	"sort"
	core "waferbyte/wbl/compiler-v3/ir"
)

// This is a source-derived effect proof, not an authentication exemption.
// Unknown operations and native bodies retain the full ordinary PAER barrier.
// The proof omits payload backups only for actuals that cannot receive an
// ordinary write; structural heads have their own metadata journal.
type structuralEffect struct {
	unsafe   bool
	heads    map[string]*core.Reference
	physical map[string]bool
}

func structuralReferenceKey(r *core.Reference) string { return r.Kind + ":" + r.ID }

func (g *generator) structuralCallReference(call *core.Operation, r *core.Reference) *core.Reference {
	if r.Kind != "binding" {
		return r
	}
	f := g.functions[call.CalleeID]
	if f == nil {
		return nil
	}
	for _, b := range f.Bindings {
		if b.ID != r.ID {
			continue
		}
		if b.Input && b.ParamIndex < len(call.Args) {
			return call.Args[b.ParamIndex]
		}
		if b.Return && b.ResultIndex < len(call.Results) {
			return call.Results[b.ResultIndex]
		}
	}
	return nil
}

func (g *generator) structuralEffectFor(id string) *structuralEffect {
	if g.structuralEffects != nil {
		return g.structuralEffects[id]
	}
	g.structuralEffects = map[string]*structuralEffect{}
	for _, f := range g.program.Functions {
		e := &structuralEffect{heads: map[string]*core.Reference{}, physical: map[string]bool{}}
		g.structuralEffects[f.ID] = e
		for _, b := range f.Blocks {
			for _, op := range b.Operations {
				switch op.Kind {
				case "StructuralBind", "ViewBind":
					if op.Target != nil {
						e.heads[structuralReferenceKey(op.Target)] = op.Target
						e.physical[structuralReferenceKey(op.Target)] = e.physical[structuralReferenceKey(op.Target)] || op.Kind == "StructuralBind"
					}
				case "StructuralTargetCheck", "LoadVariable", "LoadBinding", "Unary", "Binary", "SizeOF", "AddressAT", "IN", "AT", "DirectAddress", "LoadHardware", "PAEREnter", "PAERExit", "ReturnBindings", "Completion":
				case "GetCall", "SetCall":
					if _, native := g.trapBindingForCall(op); native {
						e.unsafe = true
					}
				default:
					e.unsafe = true
				}
			}
		}
	}
	// The set contains only module variables and bindings/values present in the
	// finite input program. Recursive calls therefore reach a finite fixed point.
	for changed := true; changed; {
		changed = false
		for _, f := range g.program.Functions {
			e := g.structuralEffects[f.ID]
			if e.unsafe {
				continue
			}
			for _, b := range f.Blocks {
				for _, op := range b.Operations {
					if op.Kind != "GetCall" && op.Kind != "SetCall" {
						continue
					}
					child := g.structuralEffects[op.CalleeID]
					if child == nil || child.unsafe {
						e.unsafe = true
						changed = true
						continue
					}
					for _, h := range child.heads {
						r := g.structuralCallReference(op, h)
						if r == nil {
							e.unsafe = true
							changed = true
							continue
						}
						// A callee-private value cannot be one of its public head targets.
						if r.Kind == "value" && h.Kind != "binding" {
							continue
						}
						k := structuralReferenceKey(r)
						if child.physical[structuralReferenceKey(h)] && !e.physical[k] {
							e.physical[k] = true
							changed = true
						}
						if e.heads[k] == nil {
							e.heads[k] = r
							changed = true
						}
					}
				}
			}
		}
	}
	return g.structuralEffects[id]
}

func (g *generator) emitStructuralCallerPreservation(call *core.Operation, result *core.Reference) bool {
	if !g.usesStructural() && !g.usesViews() {
		return false
	}
	e := g.structuralEffectFor(call.CalleeID)
	if e == nil || e.unsafe {
		return false
	}
	keys := make([]string, 0, len(e.heads))
	for k := range e.heads {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		h := g.structuralCallReference(call, e.heads[k])
		if h == nil {
			return false
		}
		g.emitDescriptorAddress(result)
		g.line("    push rax")
		g.emitDescriptorAddress(h)
		g.line("    pop rdi")
		g.line("    cmp rdi, rax")
		g.line("    jne .structural_no_prepare_%s_%s_%d", safeLocal(call.ID), safeLocal(result.ID), i)
		if e.physical[k] {
			g.line("    call __wbl_structural_prepare_head")
		} else {
			g.line("    call __wbl_paer_owned_snapshot")
		}
		g.line(".structural_no_prepare_%s_%s_%d:", safeLocal(call.ID), safeLocal(result.ID), i)
	}
	return true
}
