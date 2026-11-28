package linuxhosted

// Public resource operations establish/release lifetime before a buffer can be
// admitted by Call or CopyOut. Private adapter buffers use the same registry.
func (g *generator) emitNativeResourceWrappers() {
	g.strictAssembly(`
__wbl_native_require_unreferenced:
    SAVE
    mov r13, rdi
    mov r14, rsi
    xor r15d, r15d
.owner:
    mov rax, r15
    call __wbl_paer_owner_at
    test rdi, rdi
    jz .done
    mov rsi, r13
    mov rdx, r14
    call __wbl_paer_range_hits
    test eax, eax
    jnz __wbl_native_contract_fail
    inc r15
    jmp .owner
.done:
    RESTORE
    ret
__wbl_native_release_workspace:
    SAVE
    mov r12, [rbp - 8]
    cmp qword [r12 + {native}], 0
    jne .done
    mov rdi, [r12 + {native} + 8]
    test rdi, rdi
    jz .done
    call __wbl_uefi_free_pool
    test rax, rax
    jnz __wbl_fail_96
    mov qword [r12 + {native} + 8], 0
    mov qword [r12 + {native} + 16], 0
.done:
    RESTORE
    ret
__wbl_native_region_capacity:
    SAVE
    mov r12, [rbp - 8]
    xor ebx, ebx
.loop:
    cmp rbx, {regionCapacity}
    jae __wbl_native_contract_fail
    imul rax, rbx, 24
    cmp qword [r12 + rax + {regions}], 0
    je .done
    inc rbx
    jmp .loop
.done:
    RESTORE
    ret
__wbl_native_require_boot:
    SAVE
    mov rax, [rbp - 8]
    cmp qword [rax + {native}], 0
    jne __wbl_native_contract_fail
    RESTORE
    ret
__wbl_uefi_allocate_pool:
    call __wbl_native_require_boot
    call __wbl_native_region_capacity
    push r12
    mov r12, rsi
    call __wbl_uefi_allocate_pool_raw
    test rdx, rdx
    jnz .done
    push rax
    push rdx
    mov rdi, rax
    mov rsi, r12
    mov edx, 1
    call __wbl_native_region_add
    pop rdx
    pop rax
.done:
    pop r12
    ret
__wbl_uefi_free_pool:
    call __wbl_native_require_boot
    push r12
    mov r12, rdi
    mov edx, 1
    call __wbl_native_region_exact
    mov rdi, r12
    mov rsi, rax
    call __wbl_native_require_unreferenced
    call __wbl_uefi_free_pool_raw
    test rax, rax
    jnz .done
    mov rdi, r12
    call __wbl_native_region_remove
.done:
    pop r12
    ret
__wbl_uefi_allocate_pages:
    call __wbl_native_require_boot
    call __wbl_native_region_capacity
    push r12
    mov r12, rdx
    mov rax, r12
    shr rax, 52
    jnz __wbl_native_contract_fail
    shl r12, 12
    call __wbl_uefi_allocate_pages_raw
    test rdx, rdx
    jnz .done
    push rax
    push rdx
    mov rdi, rax
    mov rsi, r12
    mov edx, 2
    call __wbl_native_region_add
    pop rdx
    pop rax
.done:
    pop r12
    ret
__wbl_uefi_free_pages:
    call __wbl_native_require_boot
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    mov rax, r13
    shr rax, 52
    jnz __wbl_native_contract_fail
    mov edx, 2
    call __wbl_native_region_exact
    mov rdx, r13
    shl rdx, 12
    cmp rdx, rax
    jne __wbl_native_contract_fail
    mov rdi, r12
    mov rsi, rax
    call __wbl_native_require_unreferenced
    mov rsi, r13
    call __wbl_uefi_free_pages_raw
    test rax, rax
    jnz .done
    mov rdi, r12
    call __wbl_native_region_remove
.done:
    pop r13
    pop r12
    ret
`)
}

func (g *generator) emitLegacyUEFIInputAdapters() {
	g.strictAssembly(`
; Historical GetTime returns status only. Its old input buffer is not a result.
__wbl_uefi_get_time:
    push r12
    sub rsp, 64
    call __wbl_uefi_runtime_services
    mov r11, [rax + 24]
    lea rcx, [rsp + 40]
    xor edx, edx
    call r11
    add rsp, 64
    pop r12
    ret
; Legacy map inputs likewise cannot persist. Isolate all firmware writes.
__wbl_uefi_get_memory_map:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 88
    cmp rsi, {arenaBytes}
    ja __wbl_native_contract_fail
    mov r12, rsi
    xor r13d, r13d
    test r12, r12
    jz .allocated
    mov edi, 2
    call __wbl_uefi_allocate_pool
    test rdx, rdx
    jnz __wbl_native_contract_fail
    mov r13, rax
.allocated:
    mov [rsp], r13
    mov [rsp + 8], r12
    mov qword [rsp + 16], 0
    mov qword [rsp + 24], 0
    mov qword [rsp + 32], 0
    mov rdi, rsp
    mov rsi, r12
    call __wbl_uefi_get_memory_map_private
    mov [rsp + 40], rax
    mov [rsp + 48], rdx
    mov [rsp + 56], rcx
    mov [rsp + 64], r8
    mov [rsp + 72], r9
    test r13, r13
    jz .released
    mov rdi, r13
    call __wbl_uefi_free_pool
    test rax, rax
    jnz __wbl_native_contract_fail
.released:
    mov rax, [rsp + 40]
    mov rdx, [rsp + 48]
    mov rcx, [rsp + 56]
    mov r8, [rsp + 64]
    mov r9, [rsp + 72]
    add rsp, 88
    pop r15
    pop r14
    pop r13
    pop r12
    ret
`)
}
