package linuxhosted

// Native working storage is never a caller-owned WBL output channel.
func (g *generator) emitConformantUEFIRuntime() {
	g.strictAssembly(`
; rdi=destination, rsi=validated private bytes, rdx=length.
__wbl_native_publish_bytes:
    push r12
    sub rsp, 48
    mov r12, rdi
    mov [rsp], rsi
    mov [rsp + 8], rdx
    mov qword [rsp + 16], 0
    mov qword [rsp + 24], 0
    mov qword [rsp + 32], 0
    test rsi, rsi
    jnz .source
    test rdx, rdx
    jnz __wbl_fail_96
    lea rax, [rel dynamic_empty_anchor]
    mov [rsp], rax
.source:
    mov rsi, rsp
    call __wbl_paer_clone
    mov rdi, r12
    call __wbl_display_mutated
    add rsp, 48
    pop r12
    ret

; External resource ledger: exact allocation base/extent/kind, per context.
__wbl_native_region_add:
    SAVE
    test rdi, rdi
    jz __wbl_fail_96
    push rsi
    test rsi, rsi
    jnz .guard_size
    mov esi, 1
.guard_size:
    call __wbl_paer_guard_private_range
    pop rsi
    mov rax, rdi
    add rax, rsi
    jc __wbl_fail_96
    mov r12, [rbp - 8]
    ; An external allocation cannot cover context, descriptor or managed data.
    mov r13, rdi
    add r13, rsi
    jc __wbl_native_contract_fail
    cmp rdi, r12
    jb .below_context
    lea rax, [r12 + {contextBytes}]
    cmp rdi, rax
    jb __wbl_native_contract_fail
    jmp .owners
.below_context:
    cmp r13, r12
    ja __wbl_native_contract_fail
.owners:
    mov r14, rdi
    mov r15, rsi
    push rdx
    xor ebx, ebx
.check_owner:
    mov rax, rbx
    call __wbl_paer_owner_at
    test rdi, rdi
    jz .checked_owners
    mov rsi, r14
    mov rdx, r15
    call __wbl_paer_owner_hits
    test eax, eax
    jnz __wbl_native_contract_fail
    inc rbx
    jmp .check_owner
.checked_owners:
    pop rdx
    mov rdi, r14
    mov rsi, r15
    xor ebx, ebx
.scan:
    cmp rbx, {regionCapacity}
    jae __wbl_fail_96
    imul rax, rbx, 24
    lea rax, [r12 + rax + {regions}]
    cmp qword [rax], 0
    je .found
    inc rbx
    jmp .scan
.found:
    mov [rax], rdi
    mov [rax + 8], rsi
    mov [rax + 16], rdx
.done:
    RESTORE
    ret

; rdi=start,rsi=extent,edx=required kind or0; eax=kind or0.
__wbl_native_region_find:
    SAVE
    mov r12, [rbp - 8]
    mov r13, rdi
    add r13, rsi
    jc __wbl_fail_96
    xor ebx, ebx
.scan:
    cmp rbx, {regionCapacity}
    jae .no
    imul rax, rbx, 24
    lea rax, [r12 + rax + {regions}]
    mov r14, [rax]
    test r14, r14
    jz .next
    test rdx, rdx
    jz .kind_ok
    cmp [rax + 16], rdx
    jne .next
.kind_ok:
    cmp rdi, r14
    jb .next
    add r14, [rax + 8]
    jc __wbl_fail_96
    cmp r13, r14
    ja .next
    mov rax, [rax + 16]
    jmp .done
.next:
    inc rbx
    jmp .scan
.no:
    xor eax, eax
.done:
    mov [rsp + 104], rax
    RESTORE
    ret

; Exact external allocation lookup: rdi=base,rdx=kind -> rax=size,r9=record.
__wbl_native_region_exact:
    mov r10, [rbp - 8]
    xor r8d, r8d
.scan:
    cmp r8, {regionCapacity}
    jae __wbl_fail_96
    imul rax, r8, 24
    lea r9, [r10 + rax + {regions}]
    cmp [r9], rdi
    jne .next
    cmp [r9 + 16], rdx
    jne .next
    mov rax, [r9 + 8]
    ret
.next:
    inc r8
    jmp .scan
__wbl_native_region_remove:
    SAVE
    mov r12, [rbp - 8]
    xor ebx, ebx
.scan:
    cmp rbx, {regionCapacity}
    jae __wbl_fail_96
    imul rax, rbx, 24
    lea rax, [r12 + rax + {regions}]
    cmp [rax], rdi
    je .found
    inc rbx
    jmp .scan
.found:
    mov qword [rax], 0
    mov qword [rax + 8], 0
    mov qword [rax + 16], 0
    RESTORE
    ret

__wbl_native_copy_out:
    push r12
    push r13
    push r14
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rdi, r13
    mov rsi, r14
    xor edx, edx
    call __wbl_native_region_find
    test eax, eax
    jz __wbl_fail_96
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    call __wbl_native_publish_bytes
    pop r14
    pop r13
    pop r12
    ret

; rdi=result descriptor array, declaration order time,status.
__wbl_uefi_time_result:
    push r14
    push r12
    push r13
    sub rsp, 64
    mov r12, rdi
    call __wbl_uefi_runtime_services
    mov r11, [rax + 24]
    mov qword [rsp + 40], 0
    mov qword [rsp + 48], 0
    lea rcx, [rsp + 40]
    xor edx, edx
    call r11
    mov r13, rax
    mov rdi, [r12]
    lea rsi, [rsp + 40]
    mov edx, 16
    test r13, r13
    jz .publish
    xor edx, edx
.publish:
    call __wbl_native_publish_bytes
    mov rdi, [r12 + 8]
    mov rsi, r13
    call __wbl_set_inline
    add rsp, 64
    pop r13
    pop r12
    pop r14
    ret

; rdi=capacity,rsi=array of six explicit result descriptors.
__wbl_uefi_map_result:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 128
    cmp rdi, {arenaBytes}
    ja __wbl_fail_96
    mov r12, rdi
    mov r13, rsi
    xor r14d, r14d
    test r12, r12
    jz .allocated
    mov edi, 2
    mov rsi, r12
    call __wbl_uefi_allocate_pool
    test rdx, rdx
    jnz __wbl_fail_96
    mov r14, rax
.allocated:
    mov [rsp + 40], r14
    mov [rsp + 48], r12
    mov qword [rsp + 56], 0
    mov qword [rsp + 64], 0
    mov qword [rsp + 72], 0
    lea rdi, [rsp + 40]
    mov rsi, r12
    call __wbl_uefi_get_memory_map_private
    mov [rsp + 80], rax
    mov [rsp + 88], rcx
    mov [rsp + 96], r8
    mov [rsp + 104], r9
    mov [rsp + 112], rdx
    xor r15d, r15d
    test rdx, rdx
    jz .success
    mov rax, 0x8000000000000005
    cmp rdx, rax
    je .empty
    mov qword [rsp + 80], 0
.empty:
    mov qword [rsp + 88], 0
    mov qword [rsp + 96], 0
    mov qword [rsp + 104], 0
    jmp .copy
.success:
    cmp rax, r12
    ja __wbl_fail_96
    mov r15, rax
.copy:
    mov rdi, [r13]
    mov rsi, r14
    mov rdx, r15
    call __wbl_native_publish_bytes
    test r14, r14
    jz .released
    mov rdi, r14
    call __wbl_uefi_free_pool
    test rax, rax
    jnz __wbl_fail_96
.released:
    mov r15, 1
.publish:
    mov rdi, [r13 + r15*8]
    mov rsi, [rsp + r15*8 + 72]
    call __wbl_set_inline
    inc r15
    cmp r15, 6
    jb .publish
    add rsp, 128
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
`)
}

func (g *generator) emitConformantExitBootServices() {
	g.strictAssembly(`
__wbl_uefi_exit_boot_services:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 48
    mov r12, rdi
    mov r13, rsi
    mov rdi, {journalCapacity}
    call __wbl_paer_reserve_journal
    mov rdi, r12
    call __wbl_sizeof
    cmp rax, {arenaBytes}
    ja __wbl_fail_96
    mov r14, rax
    mov r15, [rbp - 8]
    cmp qword [r15 + {native}], 0
    jne __wbl_fail_96
    cmp r14, [r15 + {native} + 16]
    jbe .workspace
    mov edi, 2
    mov rsi, r14
    call __wbl_uefi_allocate_pool
    test rdx, rdx
    jnz __wbl_fail_96
    mov r12, rax
    mov rdi, [r15 + {native} + 8]
    test rdi, rdi
    jz .store_workspace
    call __wbl_uefi_free_pool
    test rax, rax
    jnz __wbl_fail_96
.store_workspace:
    mov [r15 + {native} + 8], r12
    mov [r15 + {native} + 16], r14
.workspace:
    mov rax, [r15 + {native} + 8]
    mov [rsp], rax
    mov [rsp + 8], r14
    mov qword [rsp + 16], 0
    mov qword [rsp + 24], 0
    mov qword [rsp + 32], 0
    xor r14d, r14d
.attempt:
    call __wbl_uefi_boot_services
    mov r12, [rax + 232]
    mov rdi, [rbp - 8]
    add rdi, {moduleImageDescriptor}
    call __wbl_load_word
    mov rcx, rax
    mov rdx, r13
    sub rsp, 32
    call r12
    add rsp, 32
    test rax, rax
    jz .exited
    mov r10, 0x8000000000000002
    cmp rax, r10
    jne .done
    inc r14
    cmp r14, 8
    jae .done
    mov rdi, rsp
    mov rsi, [rsp + 8]
    call __wbl_uefi_get_memory_map_private
    test rdx, rdx
    jnz .map_failed
    mov r13, rcx
    jmp .attempt
.map_failed:
    mov rax, rdx
    jmp .done
.exited:
    mov qword [r15 + {native}], 1
    ; Workspace transfers with boot memory; no FreePool after successful exit.
.done:
    add rsp, 48
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
`)
}
