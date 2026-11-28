package linuxhosted

// Named Linux FD services over HOST-01's private syscall transition. Legacy
// platform.linux raw-FD/status-flag APIs retain their existing implementation;
// there is deliberately no adoption/export bridge to these ownership tickets.
func (g *generator) emitNativeFileRuntime() {
	g.emitRegularFileReadAtRuntime()
	g.emitResourceOperation("__wbl_host_file_open", 4, 2, []int{1, 2, 3}, 4224, false, `
    mov rax, [r13 + 8]
    test rax, rax
    jz .invalid
    cmp rax, 4095
    ja .limit
    mov rdi, [r12]
    call __wbl_sizeof
    cmp [r13 + 8], rax
    ja .range
    mov rax, [r13 + 16]
    mov rcx, rax
    and rcx, -3780
    jnz .invalid
    and rax, 3
    cmp rax, 3
    je .invalid
    cmp qword [r13 + 24], 511
    ja .invalid
    mov r14, 0
.path:
    cmp r14, [r13 + 8]
    jae .terminated
    mov rdi, [r12]
    mov rsi, r14
    call __wbl_read_byte
    test al, al
    jz .invalid
    mov [r13 + r14 + 128], al
    inc r14
    jmp .path
.terminated:
    mov byte [r13 + r14 + 128], 0
    call __wbl_host_resource_lock
    call __wbl_host_resource_reserve
    mov r14, rax
    mov r15, rdx
    call __wbl_host_resource_unlock
    test r15, r15
    jnz .reservation_error
    mov rdi, -100
    lea rsi, [r13 + 128]
    mov rdx, [r13 + 16]
    or rdx, 524288
    mov r10, [r13 + 24]
    mov rax, 257
    call __wbl_host_syscall
    cmp rax, -4095
    jae .open_error
    cmp rax, 2147483647
    ja __wbl_fail_96
    mov [r13 + 80], rax
    call __wbl_host_resource_lock
    mov rax, [r13 + 80]
    mov [r14 + 24], rax
    mov rax, [r13 + 16]
    mov [r14 + 32], rax
    mov qword [r14 + 16], 1
    mov rdi, r14
    call __wbl_host_resource_ticket
    mov [r13 + 32], rax
    call __wbl_host_resource_unlock
    jmp .done
.open_error:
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
	g.emitResourceOperation("__wbl_host_standard_stream", 1, 2, []int{0}, 128, false, `
    cmp qword [r13], 2
    ja .range
    call __wbl_host_resource_lock
    call __wbl_host_resource_reserve
    mov r14, rax
    mov r15, rdx
    call __wbl_host_resource_unlock
    test r15, r15
    jnz .reservation_error
    mov rdi, [r13]
    mov rsi, 1030
    mov rdx, 3
    mov rax, 72
    call __wbl_host_syscall
    cmp rax, -4095
    jae .duplicate_error
    cmp rax, 2147483647
    ja __wbl_fail_96
    mov r15, rax
    mov rdi, r15
    mov rsi, 3
    mov rdx, 0
    mov rax, 72
    call __wbl_host_syscall
    cmp rax, -4095
    jae .flags_error
    mov [r13 + 80], rax
    call __wbl_host_resource_lock
    mov [r14 + 24], r15
    mov rax, [r13 + 80]
    mov [r14 + 32], rax
    mov qword [r14 + 16], 1
    mov rdi, r14
    call __wbl_host_resource_ticket
    mov [r13 + 32], rax
    call __wbl_host_resource_unlock
    jmp .done
.flags_error:
    neg rax
    mov [r13 + 48], rax
    mov rdi, r15
    mov rax, 3
    call __wbl_host_syscall
    jmp .recycle
.duplicate_error:
    neg rax
    mov [r13 + 48], rax
.recycle:
    call __wbl_host_resource_lock
    mov rdi, r14
    call __wbl_host_resource_recycle
    call __wbl_host_resource_unlock
    jmp .done
.reservation_error:
    mov rax, r15
    jmp .error
`)
	g.emitResourceOperation("__wbl_host_resource_close", 1, 1, []int{0}, 128, false, `
    call __wbl_host_resource_lock
    mov rdi, [r13]
    mov rsi, 0
    call __wbl_host_resource_lookup
    test rdx, rdx
    jnz .lookup_error
    mov r14, rax
    mov r15, [r14 + 16]
    cmp r15, 1
    jb .wrong_kind
    cmp r15, 6
    ja .wrong_kind
.kind_valid:
    cmp qword [r14 + 48], 0
    jne .busy
    mov qword [r14 + 48], -1
    call __wbl_host_resource_unlock
    mov rdi, [r14 + 24]
    cmp r15, 6
    je .waitset
    cmp r15, 2
    je .unmap
    mov rax, 3
    jmp .release
.unmap:
    mov rsi, [r14 + 40]
    mov rax, 11
.release:
    call __wbl_host_syscall
    jmp .released
.waitset:
    mov rdi, r14
    call __wbl_host_waitset_release
.released:
    mov [r13 + 112], rax
    call __wbl_host_resource_lock
    cmp qword [r13 + 112], -4095
    jb .consumed
    cmp r15, 2
    je .retain
    cmp r15, 6
    jne .consumed
.retain:
    mov qword [r14 + 48], 0
    jmp .unlocked
.consumed:
    mov rdi, r14
    call __wbl_host_resource_recycle
.unlocked:
    call __wbl_host_resource_unlock
    mov rax, [r13 + 112]
    cmp rax, -4095
    jb .done
    neg rax
    jmp .error
.wrong_kind:
    mov rdx, 65541
    jmp .lookup_error
.busy:
    mov rdx, 65543
.lookup_error:
    mov r15, rdx
    call __wbl_host_resource_unlock
    mov rax, r15
    jmp .error
`)
	g.emitResourceOperation("__wbl_host_fd_io", 4, 2, []int{0, 1, 2, 3}, 128, false, `
    call __wbl_host_resource_lock
    mov rdi, [r13]
    call __wbl_host_file_lookup
    test rdx, rdx
    jnz .lookup_error
    mov r14, rax
    mov rdi, [r13 + 8]
    mov rsi, 2
    call __wbl_host_resource_lookup
    test rdx, rdx
    jnz .lookup_error
    mov r15, rax
    cmp qword [r14 + 48], -2
    jae .busy
    cmp qword [r15 + 48], -2
    jae .busy
    mov rax, r14
    call __wbl_host_resource_pin
    test rdx, rdx
    jnz .lookup_error
    mov rax, r15
    call __wbl_host_resource_pin
    test rdx, rdx
    jnz __wbl_fail_96
    call __wbl_host_resource_unlock
    mov rax, [r13 + 16]
    cmp rax, [r15 + 32]
    ja .range_unpin
    mov rdx, [r13 + 24]
    cmp rdx, 0
    jl .overflow_unpin
    mov rcx, [r15 + 32]
    sub rcx, rax
    cmp rdx, rcx
    ja .range_unpin
    mov rcx, [r14 + 32]
    and rcx, 3
    cmp qword [r13 + 56], 0
    jne .write_access
    cmp rcx, 1
    je .access_error
    jmp .transfer
.write_access:
    test rcx, rcx
    jz .access_error
.transfer:
    mov rdi, [r14 + 24]
    mov rsi, [r15 + 24]
    add rsi, [r13 + 16]
    mov rdx, [r13 + 24]
    mov rax, [r13 + 56]
    call __wbl_host_syscall
    mov [r13 + 112], rax
    mov rdi, r14
    call __wbl_host_resource_unpin
    mov rdi, r15
    call __wbl_host_resource_unpin
    mov rax, [r13 + 112]
    cmp rax, -4095
    jae .kernel_error
    cmp rax, [r13 + 24]
    ja __wbl_fail_96
    mov [r13 + 32], rax
    jmp .done
.access_error:
    mov rax, 9
    jmp .error_unpin
.range_unpin:
    mov rax, @range@
    jmp .error_unpin
.overflow_unpin:
    mov rax, @overflow@
.error_unpin:
    mov [r13 + 48], rax
    mov rdi, r14
    call __wbl_host_resource_unpin
    mov rdi, r15
    call __wbl_host_resource_unpin
    jmp .done
.kernel_error:
    neg rax
    jmp .error
.busy:
    mov rdx, 65543
.lookup_error:
    mov [r13 + 48], rdx
    call __wbl_host_resource_unlock
    jmp .done
`)
}
