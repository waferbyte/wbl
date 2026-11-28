package linuxhosted

// Checked target resource bounds, not a source-language recursion restriction.
// Native owners must provide the budget plus emergency/callback stack; CPU/OS
// stack overflow below that contract is not a recoverable WBL allocation fault.
const nativeHostedStackBudget = 1024 * 1024
const nativeFirmwareStackBudget = 64 * 1024
const nativeEmergencyStackBytes = 64 * 1024

func (g *generator) nativeStackBudget() int {
	if g.profile == profileFreestanding || g.isUEFI() {
		return nativeFirmwareStackBudget
	}
	return nativeHostedStackBudget
}

// Small transient vectors fit the separately required emergency headroom. Every
// source callee still checks its complete frame before allocating/touching it.
func (g *generator) emitNativeStackArrayReservation(bytes int) {
	if bytes > 4096 {
		g.emitNativeStackReservation(bytes)
	}
}
func (g *generator) emitNativeStackReservation(bytes int) {
	if bytes < 0 {
		bytes = 0
	}
	g.stackGuardSequence++
	n := g.stackGuardSequence
	// Only volatile rax/r11 are clobbered; all call actuals/results load afterward.
	// Inline this fixed check rather than spilling every register on ordinary calls.
	g.line("    mov rax, [rbp - 8]")
	g.line("    mov r11, [rax + %d]", ContextNativeStackBaseOffset)
	g.line("    test r11, r11")
	g.line("    jz .native_stack_rebase_%d", n)
	g.line("    cmp r11, rsp")
	g.line("    jae .native_stack_ready_%d", n)
	// Module initialization can make successive top-level calls with different
	// argument counts. A completed call's root may be below the next call's rsp.
	// Rebase only with no active source invocation; nested frames keep their root.
	g.line("    cmp qword [rax + %d], 0", ContextPAERDepthOffset)
	g.line("    jne __wbl_fail_96")
	g.line(".native_stack_rebase_%d:", n)
	g.line("    lea r11, [rbp + 16]")
	g.line("    mov [rax + %d], r11", ContextNativeStackBaseOffset)
	g.line(".native_stack_ready_%d:", n)
	g.line("    sub r11, rsp")
	g.line("    jc __wbl_fail_96")
	if bytes > 0 {
		g.line("    add r11, %d", bytes)
		g.line("    jc __wbl_fail_96")
	}
	g.line("    mov rax, [rax + %d]", ContextNativeStackBudgetOffset)
	g.line("    test rax, rax")
	g.line("    jnz .native_stack_budget_%d", n)
	g.line("    mov rax, %d", g.nativeStackBudget())
	g.line(".native_stack_budget_%d:", n)
	g.line("    cmp r11, rax")
	g.line("    ja __wbl_fail_96")
}

// Linux entry owns this platform query. Native embedding/firmware retain the
// explicit caller-stack contract, without any OS facility in ordinary WBL source.
func (g *generator) emitHostedStackBudgetRuntime() {
	g.line("__wbl_host_stack_budget_init:")
	g.line("    push rax")
	g.line("    push rcx")
	g.line("    push rdx")
	g.line("    push rdi")
	g.line("    push rsi")
	g.line("    push r11")
	g.line("    sub rsp, 16")
	g.line("    mov eax, 97")
	g.line("    mov edi, 3") // x86-64 Linux getrlimit(RLIMIT_STACK)
	g.line("    mov rsi, rsp")
	g.line("    syscall")
	g.line("    test rax, rax")
	g.line("    jnz __wbl_fail_96")
	g.line("    mov rax, [rsp]")
	g.line("    shr rax, 1") // reserve half for kernel startup vectors/embedding
	g.line("    cmp rax, %d", nativeEmergencyStackBytes)
	g.line("    jbe __wbl_fail_96")
	g.line("    sub rax, %d", nativeEmergencyStackBytes)
	g.line("    cmp rax, %d", nativeHostedStackBudget)
	g.line("    jbe .bounded")
	g.line("    mov rax, %d", nativeHostedStackBudget)
	g.line(".bounded:")
	g.line("    mov [rel wbl_default_context + %d], rax", ContextNativeStackBudgetOffset)
	g.line("    add rsp, 16")
	g.line("    pop r11")
	g.line("    pop rsi")
	g.line("    pop rdi")
	g.line("    pop rdx")
	g.line("    pop rcx")
	g.line("    pop rax")
	g.line("    ret")
}
