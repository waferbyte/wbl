package linuxhosted

import core "waferbyte/wbl/compiler-v3/ir"

// Expression snapshots carry a private copy-policy bit separately from the
// five-field descriptor. This is compiler control metadata, like a PAER mark,
// not a sixth descriptor field, source variable, length or permanent type.
// Actual call inputs already have their qualified Display records. Other
// expression temporaries keep their existing null-Display behavior.
func (g *generator) hasValueExtent(id string) bool {
	if g.currentFn != nil {
		_, ok := g.valueExtentSlots[id]
		return ok
	}
	if g.instance == nil {
		return false
	}
	_, ok := g.instance.offsets[label("value_extent", id)]
	return ok
}

func (g *generator) emitValueExtentAddress(reg, id string) {
	if g.currentFn != nil {
		g.line("    lea %s, [rbp - %d]", reg, g.valueExtentSlots[id])
		return
	}
	g.emitInstanceAddress(reg, label("value_extent", id))
}

func (g *generator) emitCopyValue(op *core.Operation) {
	if g.usesViews() && g.numericViewRead(op.Result) {
		scalarDone := ".view_scalar_done_" + safeLocal(op.ID)
		ordinary := ".view_scalar_ordinary_" + safeLocal(op.ID)
		g.line("    push rdi")
		g.line("    mov rdi,rsi")
		g.line("    call __wbl_view_find")
		g.line("    pop rdi")
		g.line("    test rax,rax")
		g.line("    jz %s", ordinary)
		g.line("    push rdi")
		g.line("    mov rdi,rsi")
		g.line("    call __wbl_view_load_word")
		g.line("    mov rsi,rax")
		g.line("    pop rdi")
		g.line("    call __wbl_set_inline")
		if g.hasValueExtent(op.Result) {
			g.emitValueExtentAddress("rax", op.Result)
			g.line("    mov qword [rax],0")
		}
		g.line("    jmp %s", scalarDone)
		g.line("%s:", ordinary)
		g.emitOrdinaryCopyValue(op)
		g.line("%s:", scalarDone)
		return
	}
	g.emitOrdinaryCopyValue(op)
}
func (g *generator) emitOrdinaryCopyValue(op *core.Operation) {
	if !g.hasValueExtent(op.Result) {
		g.line("    call __wbl_assign_descriptor")
		return
	}
	done := ".extent_input_" + safeLocal(op.ID)
	g.line("    xor edx, edx")
	g.line("    cmp qword [rsi], 0")
	g.line("    je %s", done)
	g.line("    mov rdx, [rsi + 32]")
	g.line("    test rdx, rdx")
	g.line("    jz %s", done)
	g.line("    mov rdx, [rdx + 32]")
	g.line("    and edx, %d", displayFlagExactBytes)
	g.line("%s:", done)
	g.emitValueExtentAddress("rax", op.Result)
	g.line("    mov [rax], rdx")
	g.line("    call __wbl_assign_value")
}

func (g *generator) emitStoreValue(ref *core.Reference) {
	if ref != nil && ref.Kind == "value" && g.hasValueExtent(ref.ID) {
		g.emitValueExtentAddress("rdx", ref.ID)
		g.line("    mov rdx, [rdx]")
		g.line("    call __wbl_assign_value")
		return
	}
	g.line("    call __wbl_assign_descriptor")
}
