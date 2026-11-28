package linuxhosted

import core "waferbyte/wbl/compiler-v3/ir"

// Every source call has one PAER mark, whether or not native lowering elides
// its ordinary WBL body. Explicit result addresses remain live until exit.
func (g *generator) emitStrictEnter(results []*core.Reference) {
	if len(results) > 0 {
		g.emitNativeStackArrayReservation(len(results) * 8)
		g.line("    sub rsp, %d", len(results)*8)
		for i, ref := range results {
			g.emitDescriptorAddress(ref)
			g.line("    mov [rsp + %d], rax", i*8)
		}
		g.line("    mov rsi, rsp")
	} else {
		g.line("    xor esi, esi")
	}
	g.line("    mov rdi, %d", len(results))
	g.line("    call __wbl_paer_enter_results")
}

func (g *generator) emitStrictFunctionEnter() {
	var results []*core.Reference
	for _, id := range g.currentFn.ReturnIDs {
		results = append(results, &core.Reference{Kind: "binding", ID: id})
	}
	g.emitStrictEnter(results)
	if g.usesStructural() {
		g.emitLoadCurrentContext("r11")
		g.line("    mov rax, [r11 + %d]", ContextPAERDepthOffset)
		g.line("    dec rax")
		g.line("    imul rax, rax, 24")
		g.line("    lea rax, [r11 + rax + %d]", g.structuralBase()+structuralFramesOffset)
		g.line("    mov [rax + 8], rbp")
		g.line("    mov qword [rax + 16], %d", g.frameSize)
	}
	for _, local := range g.currentFn.Locals {
		g.emitDescriptorAddress(&core.Reference{Kind: "variable", ID: local.ID})
		g.line("    mov rdi, rax")
		g.line("    call __wbl_paer_register_owner")
	}
	for _, binding := range g.currentFn.Bindings {
		g.emitDescriptorAddress(&core.Reference{Kind: "binding", ID: binding.ID})
		g.line("    mov rdi, rax")
		g.line("    call __wbl_paer_register_owner")
	}
	// Expression descriptors own allocator blocks too, although they are private
	// temporaries with no Display record. Enlist their lifetime for fault exits.
	for _, offset := range sortedOffsets(g.preservationTemporaries()) {
		g.line("    lea rdi, [rbp - %d]", offset)
		g.line("    call __wbl_paer_register_temporary")
	}
}

func (g *generator) emitTrapCall(op *core.Operation) bool {
	binding, ok := g.trapBindingForCall(op)
	if !ok {
		return false
	}
	for _, result := range op.Results {
		g.emitDescriptorAddress(result)
		g.line("    mov rdi, rax")
		g.line("    call __wbl_paer_touch")
	}
	g.emitStrictEnter(op.Results)
	g.emitNativeDestinationGuard(op, binding.OperationID)
	// All potential managed writes of opaque/raw native operations are enlisted.
	// Source identity selects an implementation, never a preservation privilege.
	switch binding.OperationID {
	case "std_memory_write_byte", "std_memory_write_word_raw", "std_memory_resize_zero":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_paer_touch_aliases")
	case "std_memory_copy_range":
		g.emitDescriptorAddress(op.Args[2])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_paer_touch_aliases")
	case "std_memory_zeroed", "std_memory_with_byte", "std_memory_with_word", "std_memory_with_range":
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_paer_touch_aliases")

	}
	var aliasTarget *core.Reference
	switch binding.OperationID {
	case "std_memory_write_byte", "std_memory_write_word_raw", "std_memory_resize_zero":
		aliasTarget = op.Args[0]
	case "std_memory_copy_range":
		aliasTarget = op.Args[2]
	case "std_memory_zeroed", "std_memory_with_byte", "std_memory_with_word", "std_memory_with_range":
		aliasTarget = op.Results[0]
	}
	if aliasTarget != nil {
		g.emitDescriptorAddress(aliasTarget)
		g.line("    mov rax, [rax + 32]")
		g.line("    mov rax, [rax + 40]")
		g.line("    push rax")
	}
	g.emitTrapCallBody(op)
	if aliasTarget != nil {
		g.line("    pop rdx")
		g.emitDescriptorAddress(aliasTarget)
		g.line("    mov rdi, rax")
		g.line("    mov rax, [rax + 32]")
		g.line("    cmp [rax + 40], rdx")
		g.line("    je .paer_no_alias_publication_%s", safeLocal(op.ID))
		g.line("    call __wbl_paer_notify_aliases")
		g.line(".paer_no_alias_publication_%s:", safeLocal(op.ID))
	}

	g.line("    call __wbl_paer_native_publish")
	g.line("    xor edi, edi")
	g.line("    xor esi, esi")
	g.line("    call __wbl_paer_exit")
	if len(op.Results) > 0 {
		g.line("    add rsp, %d", len(op.Results)*8)
	}
	return true
}

// Guard and first-touch the actual bounded destination. The common raw barrier
// preserves every intersecting owner/alias, rather than copying unrelated values.
// FileRead uses call-owned working storage and writes only its explicit results.
// No source identity grants a preservation exception.
func (g *generator) emitNativeDestinationGuard(op *core.Operation, operation string) {
	address, count, fixed := -1, -1, 0
	switch operation {
	case "std_memory_copy", "std_memory_move":
		address, count = 1, 2
	case "std_memory_zero":
		address, count = 0, 1
	case "std_memory_raw_write_byte":
		address, fixed = 0, 1
	case "std_sync_store", "std_sync_spin_lock", "std_sync_spin_unlock", "cmpxchg64":
		address, fixed = 0, 8
	case "write_mmio32":
		address, fixed = 0, 4
	}
	if address < 0 {
		return
	}
	g.loadReference(op.Args[address])
	g.line("    push rax")
	if count >= 0 {
		g.loadReference(op.Args[count])
		g.line("    mov rsi, rax")
	} else {
		g.line("    mov rsi, %d", fixed)
	}
	g.line("    pop rdi")
	g.line("    call __wbl_paer_raw_touch")
}

// Non-exposed word-result SSA temporaries cannot acquire owned backing or be
// addressed by native callees. They need neither ownership census nor fault
// cleanup. This is a producer/use proof, never a content or permanent-type test.
// Generic binary loads/IN and every escaped actual/address remain enrolled.
func (g *generator) preservationTemporaries() map[string]int {
	kept := map[string]int{}
	inline := map[string]bool{}
	exposed := map[string]bool{}
	for _, b := range g.currentFn.Blocks {
		for _, op := range b.Operations {
			switch op.Kind {
			case "Binary", "Unary", "LoadHardware", "AT", "DirectAddress", "AddressAT", "SizeOF":
				inline[op.Result] = true
			}
			if op.Kind == "GetCall" || op.Kind == "SetCall" || op.Kind == "StructuralBind" {
				for _, r := range op.Args {
					if r != nil && r.Kind == "value" {
						exposed[r.ID] = true
					}
				}
			}
			if op.Kind == "AddressAT" && op.Source != nil && op.Source.Kind == "value" {
				exposed[op.Source.ID] = true
			}
		}
	}
	for id, off := range g.valueSlots {
		if !inline[id] || exposed[id] {
			kept[id] = off
		}
	}
	return kept
}
