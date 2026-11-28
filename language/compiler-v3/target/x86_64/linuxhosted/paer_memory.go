package linuxhosted

import core "waferbyte/wbl/compiler-v3/ir"

func (g *generator) emitStrictMemoryCall(op *core.Operation, operation string) {
	switch operation {
	case "std_memory_zeroed":
		g.loadReference(op.Args[0])
		g.line("    push rax")
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    pop rsi")
		g.line("    call __wbl_memory_resize_zero")
	case "std_memory_with_byte", "std_memory_with_word":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    push rax")
		g.loadReference(op.Args[2])
		g.line("    push rax")
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov r8, rax")
		g.line("    pop rdx")
		g.line("    pop rsi")
		g.line("    pop rdi")
		if operation == "std_memory_with_byte" {
			g.line("    call __wbl_paer_with_byte")
		} else {
			g.line("    call __wbl_paer_with_word")
		}
	case "std_memory_with_range":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    push rax")
		g.emitDescriptorAddress(op.Args[2])
		g.line("    push rax")
		g.loadReference(op.Args[3])
		g.line("    push rax")
		g.loadReference(op.Args[4])
		g.line("    push rax")
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov r9, rax")
		g.line("    pop r8")
		g.line("    pop rcx")
		g.line("    pop rdx")
		g.line("    pop rsi")
		g.line("    pop rdi")
		g.line("    call __wbl_paer_with_range")
	}
}

func (g *generator) emitStrictMemoryRuntime() {
	g.strictAssembly(`
; Exact logical copy for the new GET surface. Publication belongs to the outer
; native operation; private staging descriptors are not language variables.
__wbl_paer_clone:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    cmp r12, r13
    je .done
    call __wbl_paer_owned_snapshot
    cmp qword [r13], 0
    jne .external
    STRUCTURAL_CLONE_CHAIN
    mov r14, [r13 + 8]
    mov rdi, r12
    call __wbl_release_descriptor_current
    mov qword [r12], 0
    mov [r12 + 8], r14
    mov qword [r12 + 16], 0
    mov qword [r12 + 24], 0
    jmp .done
.external:
    mov rdi, r13
    call __wbl_sizeof
    mov r14, rax
    ; Reserve capacity before changing an exposed output. Pinned before-images
    ; are deliberately unavailable to this allocation; no early recycling.
    add rax, 4095
    jc __wbl_fail_96
    shr rax, 12
    push rax
    mov rdi, r12
    call __wbl_paer_reclaimable_blocks
    mov rdx, rax
    pop rax
    mov rcx, [rbp - 8]
    mov rcx, [rcx + {live}]
    sub rcx, rdx
    add rax, rcx
    cmp rax, {blockCount}
    ja __wbl_fail_96
    mov rdi, r12
    call __wbl_release_descriptor_current
    mov rdi, r12
    mov rsi, r14
    call __wbl_build_external_no_release
    mov rdi, r12
    mov rsi, r13
    call __wbl_copy_bytes
.done:
    mov rdi, r12
    mov rsi, r13
    call __wbl_extent_copy
    pop r14
    pop r13
    pop r12
    ret

; Count only current output blocks that the ordinary release path can reclaim.
; This is a read-only capacity check: pinned/shared blocks remain unavailable.
__wbl_paer_reclaimable_blocks:
    SAVE
    mov r12, [rbp - 8]
    mov r13, [r12 + {releaseOwner}]
    mov [r12 + {releaseOwner}], rdi
    mov r15, rdi
    xor r14d, r14d
    xor ebx, ebx
.node:
    inc rbx
    cmp rbx, {chainLimit}
    ja __wbl_fail_96
    mov rdi, [r15]
    test rdi, rdi
    jz .finish
    lea rax, [r12 + {payloads}]
    cmp rdi, rax
    jb .next
    mov rcx, rdi
    sub rcx, rax
    cmp rcx, {arenaBytes}
    jae .next
    mov rax, rcx
    and rax, 4095
    test rax, rax
    jnz .next
    shr rcx, 12
    cmp qword [r12 + rcx*8 + {used}], 1
    jne .next
    cmp qword [r12 + rcx*8 + {pins}], 0
    jne .next
    call __wbl_paer_block_referenced
    test eax, eax
    jnz .next
    inc r14
.next:
    mov r15, [r15 + 24]
    test r15, r15
    jnz .node
.finish:
    mov [r12 + {releaseOwner}], r13
    mov [rsp + 104], r14
    RESTORE
    ret
__wbl_paer_with_byte:
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, r8
    call __wbl_sizeof
    cmp r13, rax
    jae __wbl_fail_96
    mov rdi, r15
    mov rsi, r12
    call __wbl_paer_clone
    mov rdi, r15
    mov rsi, r13
    mov rdx, r14
    call __wbl_write_byte
    mov rdi, r15
    call __wbl_display_mutated
    pop r15
    pop r14
    pop r13
    pop r12
    ret
__wbl_paer_with_word:
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, r8
    call __wbl_sizeof
    cmp r13, rax
    ja __wbl_fail_96
    sub rax, r13
    cmp rax, 8
    jb __wbl_fail_96
    mov rdi, r15
    mov rsi, r12
    call __wbl_paer_clone
    mov rdi, r15
    mov rsi, r13
    mov rdx, r14
    call __wbl_write_word_raw
    mov rdi, r15
    call __wbl_display_mutated
    pop r15
    pop r14
    pop r13
    pop r12
    ret
__wbl_paer_with_range:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 112
    mov [rsp], rdi
    mov [rsp + 8], rsi
    mov [rsp + 16], rdx
    mov [rsp + 24], rcx
    mov [rsp + 32], r8
    mov [rsp + 40], r9
    mov qword [rsp + 88], 0
    mov qword [rsp + 96], 0
    test r8, r8
    jz .validated
    call __wbl_sizeof
    mov rcx, [rsp + 8]
    cmp rcx, rax
    ja __wbl_fail_96
    sub rax, rcx
    cmp [rsp + 32], rax
    ja __wbl_fail_96
    mov rdi, [rsp + 16]
    call __wbl_sizeof
    mov rcx, [rsp + 24]
    cmp rcx, rax
    ja __wbl_fail_96
    sub rax, rcx
    cmp [rsp + 32], rax
    ja __wbl_fail_96
.validated:
    mov rax, [rsp]
    cmp rax, [rsp + 16]
    jne .source_not_destination
    mov qword [rsp + 96], 1
    jmp .copy_destination
.source_not_destination:
    cmp rax, [rsp + 40]
    jne .copy_destination
    ; Result aliases source but not destination: stage source before replacing it.
    lea rdi, [rsp + 48]
    mov qword [rdi], 0
    mov qword [rdi + 8], 0
    mov qword [rdi + 16], 0
    mov qword [rdi + 24], 0
    mov qword [rdi + 32], 0
    mov rsi, [rsp]
    call __wbl_paer_clone
    lea rax, [rsp + 48]
    mov [rsp], rax
    mov qword [rsp + 88], 1
.copy_destination:
    mov rdi, [rsp + 40]
    mov rsi, [rsp + 16]
    call __wbl_paer_clone
    cmp qword [rsp + 96], 0
    je .copy
    ; Preserve forward-overlap behavior when both original inputs were one owner.
    mov rax, [rsp + 40]
    mov [rsp], rax
.copy:
    mov rdi, [rsp]
    mov rsi, [rsp + 8]
    mov rdx, [rsp + 40]
    mov rcx, [rsp + 24]
    mov r8, [rsp + 32]
    call __wbl_copy_range
    cmp qword [rsp + 32], 0
    jne .publish
    mov rax, [rsp + 40]
    cmp rax, [rsp + 16]
    je .cleanup
.publish:
    mov rdi, [rsp + 40]
    call __wbl_display_mutated
.cleanup:
    cmp qword [rsp + 88], 0
    je .done
    lea rdi, [rsp + 48]
    call __wbl_release_descriptor_current
.done:
    add rsp, 112
    pop r15
    pop r14
    pop r13
    pop r12
    ret
`)
}
