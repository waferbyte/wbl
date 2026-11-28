package linuxhosted

// HOST-02: image-owned generation records and opaque contiguous native buffers.
// No WBL descriptor/context layout changes; all pointers below remain private.
// Public calls still pass the ordinary transient descriptor-address array.
import "fmt"

const hostResourceSlots = 4096
const hostResourceRecordBytes = 64

// Record words: generation, owner ticket, kind, native handle/address, requested
// extent (FD access flags), mapping extent, borrow count, next free 1-based index.
// kind0 is free, -1 reserved/unpublished, 1 FD, 2 region, 3 socket,
// 4 sealed backing FD, 5 wake FD, 6 waitset. borrow=-1 marks close in
// progress. Generations have48 bits and retire rather than wrap. All kinds
// share this table/borrow protocol; kind-specific native state stays private.
func (g *generator) emitHostedResourceData() {
	for _, name := range []string{"lock_word", "initialized", "free_head", "page_size"} {
		g.line("__wbl_host_resource_%s: dq 0", name)
	}
	g.line("section .bss")
	g.line("align 16")
	g.line("__wbl_host_resource_table: resb %d", hostResourceSlots*hostResourceRecordBytes)
	g.line("section .data")
}

func (g *generator) emitHostedNativeResources() {
	g.emitResourceTableRuntime()
	g.emitNativeBufferRuntime()
	g.emitNativeFileRuntime()
	g.emitHostedTransportRuntime()
}

func (g *generator) emitResourceTableRuntime() {
	g.emitFoundationText(`
__wbl_host_resource_lock:
    mov rcx, 1
.retry:
    mov rax, 0
    lock cmpxchg qword [__wbl_host_resource_lock_word], rcx
    je .held
    pause
    jmp .retry
.held:
    cmp qword [__wbl_host_resource_initialized], 1
    je .done
    lea r8, [__wbl_host_resource_table]
    mov rcx, 4096
    mov r9, 2
.initialize:
    mov qword [r8], 1
    mov [r8 + 56], r9
    add r8, 64
    inc r9
    dec rcx
    jnz .initialize
    mov qword [r8 - 8], 0
    mov qword [__wbl_host_resource_free_head], 1
    mov qword [__wbl_host_resource_initialized], 1
.done:
    ret

__wbl_host_resource_unlock:
    mov qword [__wbl_host_resource_lock_word], 0
    ret

__wbl_host_resource_lookup:
    mov rdx, 0
    jmp __wbl_host_resource_lookup_common

; WakeSignal alone may bypass owner equality, but still requires a live current
; context, generation/kind validation and an atomic in-flight pin.
__wbl_host_resource_lookup_shared:
    mov rdx, 1

__wbl_host_resource_lookup_common:
    mov r8, rdi
    and r8, 65535
    test r8, r8
    jz .bad
    cmp r8, 4096
    ja .bad
    mov r9, rdi
    shr r9, 16
    test r9, r9
    jz .bad
    dec r8
    shl r8, 6
    lea rax, [__wbl_host_resource_table]
    add rax, r8
    cmp [rax], r9
    jne .bad
    mov r10, [rax + 16]
    test r10, r10
    jz .bad
    cmp r10, -1
    je .bad
    mov r11, [rbp - 8]
    mov r11, [r11 + 104]
    test r11, r11
    jz .owner
    test rdx, rdx
    jnz .owned
    cmp [rax + 8], r11
    jne .owner
.owned:
    test rsi, rsi
    jz .valid
    cmp r10, rsi
    jne .kind
.valid:
    mov rdx, 0
    ret
.bad:
    mov rax, 0
    mov rdx, 65539
    ret
.owner:
    mov rax, 0
    mov rdx, 65540
    ret
.kind:
    mov rax, 0
    mov rdx, 65541
    ret

__wbl_host_resource_reserve:
    mov r11, [rbp - 8]
    mov r11, [r11 + 104]
    test r11, r11
    jz .owner
    mov r8, [__wbl_host_resource_free_head]
    test r8, r8
    jz .limit
    cmp r8, 4096
    ja __wbl_fail_96
    dec r8
    shl r8, 6
    lea rax, [__wbl_host_resource_table]
    add rax, r8
    cmp qword [rax + 16], 0
    jne __wbl_fail_96
    cmp qword [rax], 0
    je __wbl_fail_96
    mov rcx, 281474976710655
    cmp [rax], rcx
    ja __wbl_fail_96
    mov r9, [rax + 56]
    cmp r9, 4096
    ja __wbl_fail_96
    mov [__wbl_host_resource_free_head], r9
    mov [rax + 8], r11
    mov qword [rax + 16], -1
    mov qword [rax + 24], 0
    mov qword [rax + 32], 0
    mov qword [rax + 40], 0
    mov qword [rax + 48], 0
    mov qword [rax + 56], 0
    mov rdx, 0
    ret
.owner:
    mov rax, 0
    mov rdx, 65540
    ret
.limit:
    mov rax, 0
    mov rdx, @limit@
    ret

__wbl_host_resource_ticket:
    mov rax, [rdi]
    shl rax, 16
    lea rdx, [__wbl_host_resource_table]
    mov rcx, rdi
    sub rcx, rdx
    shr rcx, 6
    inc rcx
    or rax, rcx
    ret

__wbl_host_resource_recycle:
    mov qword [rdi + 8], 0
    mov qword [rdi + 16], 0
    mov qword [rdi + 24], 0
    mov qword [rdi + 32], 0
    mov qword [rdi + 40], 0
    mov qword [rdi + 48], 0
    mov rax, 281474976710655
    cmp [rdi], rax
    je .retire
    inc qword [rdi]
    mov rax, [__wbl_host_resource_free_head]
    mov [rdi + 56], rax
    lea rax, [__wbl_host_resource_table]
    mov rcx, rdi
    sub rcx, rax
    shr rcx, 6
    inc rcx
    mov [__wbl_host_resource_free_head], rcx
    ret
.retire:
    mov qword [rdi], 0
    mov qword [rdi + 56], 0
    ret

__wbl_host_resource_pin:
    cmp qword [rax + 48], -2
    jae .busy
    inc qword [rax + 48]
    jz __wbl_fail_96
    mov rdx, 0
    ret
.busy:
    mov rdx, 65543
    ret

__wbl_host_resource_unpin:
    push r12
    mov r12, rdi
    call __wbl_host_resource_lock
    cmp qword [r12 + 48], 0
    je __wbl_fail_96
    cmp qword [r12 + 48], -1
    je __wbl_fail_96
    dec qword [r12 + 48]
    call __wbl_host_resource_unlock
    pop r12
    ret

__wbl_host_resource_page_size_query:
    mov rax, [__wbl_host_resource_page_size]
    test rax, rax
    jnz .done
    cmp qword [__wbl_host_ready], 1
    jne __wbl_fail_96
    mov rcx, [__wbl_host_env_end]
    add rcx, 8
    mov rdx, [__wbl_host_upper]
    sub rdx, 16
.scan:
    cmp rcx, rdx
    ja __wbl_fail_96
    mov rax, [rcx]
    test rax, rax
    jz __wbl_fail_96
    cmp rax, 6
    je .page
    add rcx, 16
    jmp .scan
.page:
    mov rax, [rcx + 8]
    test rax, rax
    jz __wbl_fail_96
    mov rdx, rax
    dec rdx
    test rdx, rax
    jnz __wbl_fail_96
    cmp rax, 0
    jl __wbl_fail_96
    mov [__wbl_host_resource_page_size], rax
.done:
    ret
`)
}

// One small common ABI shell, not a native service dispatcher. Each named body
// below owns its validation, borrows, syscall and cleanup. R13 points to private
// word slots: inputs0..24, outputs32/40, status48, mode56, temporary state64..120.
// Scalar setters allocate nothing. Binary output alone uses normal owned copy-out.
func (g *generator) emitResourceOperation(name string, inputs, outputs int, scalars []int, frame int, binaryOutput bool, body string) {
	g.emitFoundationText(fmt.Sprintf(`
%s:
    push r12
    push r13
    push r14
    push r15
    sub rsp, %d
    mov r12, rdi
    mov r13, rsp
    mov [r13 + 56], rsi
    mov qword [r13 + 32], 0
    mov qword [r13 + 40], 0
    mov qword [r13 + 48], 0
`, name, frame))
	for _, i := range scalars {
		g.line("    mov rdi, [r12 + %d]", i*8)
		g.line("    call __wbl_foundation_scalar")
		g.line("    test rdx, rdx")
		g.line("    jnz .invalid")
		g.line("    mov [r13 + %d], rax", i*8)
	}
	g.line("    lea rdi, [r12 + %d]", inputs*8)
	g.line("    mov rsi, %d", outputs)
	g.line("    call __wbl_foundation_unique_results")
	g.line("    test rax, rax")
	g.line("    jnz .error")
	g.emitFoundationText(body)
	g.emitFoundationText(`
    jmp .done
.invalid:
    mov rax, @invalid@
    jmp .error
.range:
    mov rax, @range@
    jmp .error
.overflow:
    mov rax, @overflow@
    jmp .error
.limit:
    mov rax, @limit@
.error:
    mov [r13 + 48], rax
.done:
`)
	if binaryOutput {
		g.line("    cmp qword [r13 + 48], 0")
		g.line("    je .binary_ready")
		g.line("    mov rdi, [r12 + %d]", inputs*8)
		g.line("    mov rsi, 0")
		g.line("    call __wbl_set_inline")
		g.line(".binary_ready:")
		g.line("    mov rdi, [r12 + %d]", (inputs+1)*8)
		g.line("    mov rsi, [r13 + 48]")
		g.line("    call __wbl_set_inline")
	} else {
		g.line("    mov rax, [r13 + 48]")
		g.line("    mov [r13 + %d], rax", 32+(outputs-1)*8)
		g.line("    lea rdi, [r12 + %d]", inputs*8)
		g.line("    lea rsi, [r13 + 32]")
		g.line("    mov rdx, %d", outputs)
		g.line("    call __wbl_foundation_publish_words")
	}
	g.line("    add rsp, %d", frame)
	g.line("    pop r15")
	g.line("    pop r14")
	g.line("    pop r13")
	g.line("    pop r12")
	g.line("    ret")
}

func (g *generator) emitNativeBufferRuntime() {
	g.emitResourceOperation("__wbl_host_buffer_create", 1, 2, []int{0}, 128, false, `
    mov rax, [r13]
    test rax, rax
    jz .invalid
    cmp rax, 0
    jl .overflow
    call __wbl_host_resource_page_size_query
    dec rax
    mov rdx, [r13]
    add rdx, rax
    jc .overflow
    not rax
    and rdx, rax
    cmp rdx, 0
    jle .overflow
    mov [r13 + 88], rdx
    call __wbl_host_resource_lock
    call __wbl_host_resource_reserve
    mov r14, rax
    mov r15, rdx
    call __wbl_host_resource_unlock
    test r15, r15
    jnz .reservation_error
    mov rdi, 0
    mov rsi, [r13 + 88]
    mov rdx, 3
    mov r10, 34
    mov r8, -1
    mov r9, 0
    mov rax, 9
    call __wbl_host_syscall
    cmp rax, -4095
    jae .map_error
    mov [r13 + 80], rax
    call __wbl_host_resource_lock
    mov rax, [r13 + 80]
    mov [r14 + 24], rax
    mov rax, [r13]
    mov [r14 + 32], rax
    mov rax, [r13 + 88]
    mov [r14 + 40], rax
    mov qword [r14 + 16], 2
    mov rdi, r14
    call __wbl_host_resource_ticket
    mov [r13 + 32], rax
    call __wbl_host_resource_unlock
    jmp .done
.map_error:
    neg rax
    mov [r13 + 48], rax
    call __wbl_host_resource_lock
    mov rdi, r14
    call __wbl_host_resource_recycle
    call __wbl_host_resource_unlock
    jmp .done
.reservation_error:
    mov rax, r15
    jmp .error
`)
	g.emitResourceOperation("__wbl_host_buffer_capacity", 1, 2, []int{0}, 128, false, `
    call __wbl_host_resource_lock
    mov rdi, [r13]
    mov rsi, 2
    call __wbl_host_resource_lookup
    test rdx, rdx
    jnz .lookup_error
    cmp qword [rax + 48], -1
    je .closing
    mov rcx, [rax + 32]
    mov [r13 + 32], rcx
    call __wbl_host_resource_unlock
    jmp .done
.closing:
    mov rdx, 65543
.lookup_error:
    mov r15, rdx
    call __wbl_host_resource_unlock
    mov rax, r15
    jmp .error
`)
	for _, copyOut := range []bool{false, true} {
		name, inputs, outputs := "__wbl_host_buffer_copy_in", 4, 1
		scalars := []int{0, 1, 3}
		if copyOut {
			name, inputs, outputs = "__wbl_host_buffer_copy_out", 3, 2
			scalars = []int{0, 1, 2}
		}
		body := `
    call __wbl_host_resource_lock
    mov rdi, [r13]
    mov rsi, 2
    call __wbl_host_resource_lookup
    test rdx, rdx
    jnz .lookup_error
    mov r14, rax
    call __wbl_host_resource_pin
    test rdx, rdx
    jnz .lookup_error
    call __wbl_host_resource_unlock
    mov rax, [r13 + 8]
    cmp rax, [r14 + 32]
    ja .range_unpin
    mov rcx, [r14 + 32]
    sub rcx, rax
`
		if copyOut {
			body += `
    cmp [r13 + 16], rcx
    ja .range_unpin
    mov rsi, [r14 + 24]
    add rsi, rax
    mov rdi, [r12 + 24]
    mov rdx, [r13 + 16]
    call __wbl_host_copy_bytes
`
		} else {
			body += `
    cmp [r13 + 24], rcx
    ja .range_unpin
    mov rdi, [r12 + 16]
    call __wbl_sizeof
    cmp [r13 + 24], rax
    ja .range_unpin
    ; A private borrowed descriptor views exactly the already validated
    ; pinned destination range. Ownership stays with the resource table.
    ; Reuse logical span copying; never rediscover the source for each byte.
    mov rax, [r14 + 24]
    add rax, [r13 + 8]
    mov [r13 + 64], rax
    mov rax, [r13 + 24]
    mov [r13 + 72], rax
    mov qword [r13 + 80], 0
    mov qword [r13 + 88], 0
    mov qword [r13 + 96], 0
    mov rdi, [r12 + 16]
    mov rsi, 0
    lea rdx, [r13 + 64]
    mov rcx, 0
    mov r8, [r13 + 24]
    call __wbl_copy_range
`
		}
		body += `
    mov rdi, r14
    call __wbl_host_resource_unpin
    jmp .done
.range_unpin:
    mov rdi, r14
    call __wbl_host_resource_unpin
    jmp .range
.lookup_error:
    mov r15, rdx
    call __wbl_host_resource_unlock
    mov rax, r15
    jmp .error
`
		g.emitResourceOperation(name, inputs, outputs, scalars, 128, copyOut, body)
	}
}
