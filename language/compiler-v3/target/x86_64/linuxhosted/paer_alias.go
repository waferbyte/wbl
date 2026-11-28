package linuxhosted

// A returned owner must be detached before another owner's before-image is
// restored into shared physical payload. The descriptor/Display identities stay
// fixed; the retained value receives independently owned backing.
func (g *generator) emitStrictAliasRuntime() {
	g.strictAssembly(`
; Publish the same committed mutation for other owners sharing its backing.
; The caller has checked that the primary owner actually published a mutation.
__wbl_paer_notify_aliases:
    SAVE
    sub rsp, 16
    mov rax, [rbp - 8]
    STRUCTURAL_ALIAS_NOTIFY_GUARD
    mov r13, rdi
    xor r14d, r14d
.owner:
    mov rax, r14
    call __wbl_paer_owner_at
    test rdi, rdi
    jz .done
    cmp rdi, r13
    je .next_owner
    mov r15, rdi
    mov rbx, r13
    mov qword [rsp], 0
.node:
    inc qword [rsp]
    cmp qword [rsp], {chainLimit}
    ja __wbl_fail_96
    mov rsi, [rbx]
    mov rdx, [rbx + 8]
    test rsi, rsi
    jnz .hit
    lea rsi, [rbx + 8]
    mov edx, 8
.hit:
    mov rdi, r15
    call __wbl_paer_range_hits
    test eax, eax
    jnz .notify
    STRUCTURAL_END_OWNER
    mov rbx, [rbx + 24]
    test rbx, rbx
    jnz .node
    jmp .next_owner
.notify:
    mov rdi, r15
    call __wbl_display_mutated
.next_owner:
    inc r14
    jmp .owner
.done:
    add rsp, 16
    RESTORE
    ret

; Is a pool payload still referenced by another live managed owner?
; The release wrapper supplies the one owner being retired. Preserve all other
; registers, including the allocator's slot index and context pointer.
__wbl_paer_block_referenced:
    SAVE
    mov rax, [rbp - 8]
    cmp qword [rax + {unique}], 1
    je .no
    mov r13, rdi
    xor r14d, r14d
.loop:
    mov rax, r14
    call __wbl_paer_owner_at
    test rdi, rdi
    jz .no
    mov rax, [rbp - 8]
    cmp rdi, [rax + {releaseOwner}]
    je .next
    mov rsi, r13
    mov rdx, 4096
    call __wbl_paer_range_hits
    test eax, eax
    jnz .yes
.next:
    inc r14
    jmp .loop
.no:
    xor eax, eax
    jmp .done
.yes:
    mov eax, 1
.done:
    mov [rsp + 104], rax
    RESTORE
    ret

__wbl_paer_detach_value:
    STRUCTURAL_NO_DETACH
    push r12
    push r13
    push r14
    push r15
    sub rsp, 48
    mov r12, rdi
    lea rdi, [rsp]
    mov qword [rdi], 0
    mov qword [rdi + 8], 0
    mov qword [rdi + 16], 0
    mov qword [rdi + 24], 0
    mov qword [rdi + 32], 0
    mov rsi, r12
    call __wbl_paer_clone
    mov rdi, r12
    call __wbl_release_descriptor_current
    mov r14, [r12 + 32]
    mov rax, [rsp]
    mov [r12], rax
    mov rax, [rsp + 8]
    mov [r12 + 8], rax
    mov rax, [rsp + 16]
    mov [r12 + 16], rax
    mov rax, [rsp + 24]
    mov [r12 + 24], rax
    mov r13, [r12 + 24]
    test r13, r13
    jz .publish
    mov [r13 + 16], r12
.links:
    mov [r13 + 32], r14
    mov r13, [r13 + 24]
    test r13, r13
    jnz .links
.publish:
    mov rdi, r12
    call __wbl_display_mutated
    add rsp, 48
    pop r15
    pop r14
    pop r13
    pop r12
    ret

; Called with the exit's exact explicit result addresses before any rollback.
__wbl_paer_detach_conflicts:
    SAVE
    sub rsp, 32
    mov [rsp], rdi
    mov [rsp + 8], rsi
    mov r12, [rbp - 8]
    mov rax, [r12 + {depth}]
    dec rax
    mov rax, [r12 + rax*8 + {marks}]
    mov [rsp + 16], rax
    xor r14d, r14d
.result:
    cmp r14, [rsp]
    jae .done
    mov rax, [rsp + 8]
    mov r13, [rax + r14*8]
    mov r15, [rsp + 16]
.record:
    cmp r15, [r12 + {count}]
    jae .next_result
    mov rax, r15
    shl rax, 6
    lea r11, [r12 + rax + {records}]
    mov rax, [r11]
    xor ecx, ecx
.return_scan:
    cmp rcx, [rsp]
    jae .non_return
    mov rdx, [rsp + 8]
    cmp [rdx + rcx*8], rax
    je .next_record
    inc rcx
    jmp .return_scan
.non_return:
    mov rbx, [r11 + 48]
    mov rax, [r11 + 56]
    mov [rsp + 24], rax
.node:
    cmp rbx, [rsp + 24]
    jae .next_record
    mov r11, [r12 + {jbase}]
    add r11, rbx
    STRUCTURAL_CHANGED_PAYLOAD
    mov rsi, [r11 + 8]
    mov rdx, [r11 + 48]
    test rsi, rsi
    jnz .check
    mov rsi, [r11]
    add rsi, 8
    mov edx, 8
.check:
    mov rdi, r13
    call __wbl_paer_range_hits
    test eax, eax
    jz .advance_node
    ; Allocation failure can occur after publishing a valid before-image but
    ; before its first write. Restoring identical bytes cannot affect a result;
    ; never allocate a needless detach while handling that failure.
    push rdi
    push rsi
    push rcx
    mov r11, [r12 + {jbase}]
    add r11, rbx
    mov rdi, [r11 + 8]
    lea rsi, [r11 + 80]
    mov rcx, [r11 + 48]
    test rdi, rdi
    jnz .compare_payload
    mov rdi, [r11]
    add rdi, 8
    lea rsi, [r11 + 16]
    mov ecx, 8
.compare_payload:
    call __wbl_paer_equal_memory
    pop rcx
    pop rsi
    pop rdi
    test eax, eax
    jz .detach
.advance_node:
    mov r11, [r12 + {jbase}]
    add r11, rbx
    add rbx, [r11 + 48]
    add rbx, 95
    and rbx, -16
    jmp .node
.detach:
    mov rdi, r13
    call __wbl_paer_detach_value
    jmp .next_result
.next_record:
    inc r15
    jmp .record
.next_result:
    inc r14
    jmp .result
.done:
    add rsp, 32
    RESTORE
    ret
`)
}
