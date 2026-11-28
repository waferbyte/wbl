package linuxhosted

// HOST-03 extends the existing image resource table and ordinary descriptor ABI.
// Only this private call frame is larger: six captured inputs, four result words,
// status, then operation-local scratch. Native addresses never leave the runtime.
import "fmt"

func (g *generator) emitHost03Operation(name string, inputs, outputs int, scalars []int, frame, binaryResult int, body string) {
	g.emitFoundationText(fmt.Sprintf(`
%s:
    push r12
    push r13
    push r14
    push r15
    sub rsp, %d
    mov r12, rdi
    mov r13, rsp
    mov qword [r13], 0
    mov qword [r13 + 8], 0
    mov qword [r13 + 16], 0
    mov qword [r13 + 24], 0
    mov qword [r13 + 32], 0
    mov qword [r13 + 40], 0
    mov qword [r13 + 48], 0
    mov qword [r13 + 56], 0
    mov qword [r13 + 64], 0
    mov qword [r13 + 72], 0
    mov qword [r13 + 88], 0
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
    mov [r13 + 88], rax
.done:
`)
	if name == "__wbl_host_waitset_wait" {
		// Even shape/duplicate-result rejection empties a valid owner's snapshot.
		// Captured ticket is zero if its own scalar shape was invalid.
		g.emitFoundationText(`
    cmp qword [r13 + 88], 0
    je .snapshot_done
    mov rdi, [r13]
    mov rsi, 6
    call __wbl_host_owned_pin
    test rdx, rdx
    jnz .snapshot_done
    mov rcx, [rax + 24]
    mov qword [rcx + 16], 0
    mov rdi, rax
    call __wbl_host_resource_unpin
.snapshot_done:
`)
	}
	for i := 0; i < outputs-1; i++ {
		if i == binaryResult {
			g.line("    cmp qword [r13 + 88], 0")
			g.line("    je .binary_ready")
			g.line("    mov rdi, [r12 + %d]", (inputs+i)*8)
			g.line("    mov rsi, 0")
			g.line("    call __wbl_set_inline")
			g.line(".binary_ready:")
			continue
		}
		g.line("    mov rdi, [r12 + %d]", (inputs+i)*8)
		g.line("    mov rsi, [r13 + %d]", 48+i*8)
		g.line("    call __wbl_set_inline")
	}
	g.line("    mov rdi, [r12 + %d]", (inputs+outputs-1)*8)
	g.line("    mov rsi, [r13 + 88]")
	g.line("    call __wbl_set_inline")
	g.line("    add rsp, %d", frame)
	g.emitFoundationText(`
    pop r15
    pop r14
    pop r13
    pop r12
    ret
`)
}

func (g *generator) emitHostedTransportRuntime() {
	g.emitHost03Support()
	g.emitUnixSocketRuntime()
	g.emitMessageRuntime()
	g.emitSharedMappingRuntime()
	g.emitWaitRuntime()
}

func (g *generator) emitHost03Support() {
	g.emitFoundationText(`
; Lookup, validation and borrow are atomic with respect to close and slot reuse.
; RDI=ticket RSI=kind (0:any); RAX=record RDX=status. Caller releases the pin.
__wbl_host_owned_pin:
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    call __wbl_host_resource_lock
    mov rdi, r12
    mov rsi, r13
    cmp rsi, -2
    je .file
    cmp rsi, -1
    je .fd
    call __wbl_host_resource_lookup
    jmp .checked
.file:
    call __wbl_host_file_lookup
    jmp .checked
.fd:
    call __wbl_host_fd_lookup
.checked:
    test rdx, rdx
    jnz .unlock
    call __wbl_host_resource_pin
.unlock:
    mov r12, rax
    mov r13, rdx
    call __wbl_host_resource_unlock
    mov rax, r12
    mov rdx, r13
    pop r13
    pop r12
    ret

__wbl_host_reserve_slot:
    push r12
    push r13
    call __wbl_host_resource_lock
    call __wbl_host_resource_reserve
    mov r12, rax
    mov r13, rdx
    call __wbl_host_resource_unlock
    mov rax, r12
    mov rdx, r13
    pop r13
    pop r12
    ret

__wbl_host_recycle_slot:
    push r12
    mov r12, rdi
    call __wbl_host_resource_lock
    mov rdi, r12
    call __wbl_host_resource_recycle
    call __wbl_host_resource_unlock
    pop r12
    ret

; Publish a fully initialized reserved record. No syscall or allocation under lock.
; RDI=record RSI=kind RDX=native RCX=capacity/flags R8=map extent/private state.
__wbl_host_publish_slot:
    push r12
    push r13
    push r14
    push r15
    push r8
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rcx
    call __wbl_host_resource_lock
    mov [r12 + 24], r14
    mov [r12 + 32], r15
    mov rax, [rsp]
    mov [r12 + 40], rax
    mov [r12 + 16], r13
    mov rdi, r12
    call __wbl_host_resource_ticket
    mov r12, rax
    call __wbl_host_resource_unlock
    mov rax, r12
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    ret

; Classify only native descriptor kinds. Generic received descriptors remain kind1;
; mapping safety is established from seals/extent, never guessed from a ticket.
; Native file I/O and shared mapping accept file/backing descriptors. Sockets
; use MSG_NOSIGNAL message operations; wake counters are drained by owner waits.
__wbl_host_file_lookup:
    mov rsi, 0
    call __wbl_host_resource_lookup
    test rdx, rdx
    jnz .done
    cmp r10, 1
    je .done
    cmp r10, 4
    je .done
    mov rax, 0
    mov rdx, 65541
.done:
    ret

__wbl_host_fd_lookup:
    mov rsi, 0
    call __wbl_host_resource_lookup
    test rdx, rdx
    jnz .done
    cmp r10, 1
    je .done
    cmp r10, 3
    je .done
    cmp r10, 4
    je .done
    cmp r10, 5
    je .done
    mov rax, 0
    mov rdx, 65541
.done:
    ret
`)
}
