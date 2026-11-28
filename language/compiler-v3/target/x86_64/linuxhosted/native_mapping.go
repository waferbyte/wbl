package linuxhosted

// Sealed memfd backing and independent MAP_SHARED regions. Seals are established
// before reading the extent, so another process cannot shrink between validation
// and mapping. Regions reuse HOST-02 buffer bounds/copy/pin/unmap operations.
func (g *generator) emitSharedMappingRuntime() {
	g.emitHost03Operation("__wbl_host_shared_memory_create", 1, 2, []int{0}, 256, -1, `
    cmp qword [r13], 0
    je .invalid
    jl .overflow
    call __wbl_host_reserve_slot
    test rdx, rdx
    jnz .reservation_error
    mov r14, rax
    sub rsp, 16
    mov rax, 0x6d68732d6c6277
    mov [rsp], rax
    mov rdi, rsp
    mov rsi, 3
    mov rax, 319
    call __wbl_host_syscall
    add rsp, 16
    cmp rax, -4095
    jae .creation_error
    mov r15, rax
    mov rdi, r15
    mov rsi, [r13]
    mov rax, 77
    call __wbl_host_syscall
    cmp rax, -4095
    jae .close_error
    mov rdi, r15
    mov rsi, 1033
    mov rdx, 6
    mov rax, 72
    call __wbl_host_syscall
    cmp rax, -4095
    jae .close_error
    mov rdi, r14
    mov rsi, 4
    mov rdx, r15
    mov rcx, 2
    mov r8, 0
    call __wbl_host_publish_slot
    mov [r13 + 48], rax
    jmp .done
.close_error:
    neg rax
    mov [r13 + 88], rax
    mov rdi, r15
    mov rax, 3
    call __wbl_host_syscall
    jmp .recycle
.creation_error:
    neg rax
    mov [r13 + 88], rax
.recycle:
    mov rdi, r14
    call __wbl_host_recycle_slot
    jmp .done
.reservation_error:
    mov rax, rdx
    jmp .error
`)
	g.emitHost03Operation("__wbl_host_map_shared", 3, 2, []int{0, 1, 2}, 512, -1, `
    mov rdi, [r13]
    mov rsi, -2
    call __wbl_host_owned_pin
    test rdx, rdx
    jnz .lookup_error
    mov r14, rax
    mov qword [r13 + 104], 0
    cmp qword [r13 + 16], 0
    je .invalid_unpin
    jl .overflow_unpin
    mov rax, [r13 + 8]
    add rax, [r13 + 16]
    jc .overflow_unpin
    cmp rax, 0
    jl .overflow_unpin
    mov [r13 + 112], rax
    call __wbl_host_resource_page_size_query
    dec rax
    test [r13 + 8], rax
    jnz .invalid_unpin
    mov rdx, [r13 + 16]
    add rdx, rax
    jc .overflow_unpin
    not rax
    and rdx, rax
    cmp rdx, 0
    jle .overflow_unpin
    mov [r13 + 120], rdx
    mov rdi, [r14 + 24]
    mov rsi, 1034
    mov rdx, 0
    mov rax, 72
    call __wbl_host_syscall
    cmp rax, -22
    je .unsafe_unpin
    cmp rax, -4095
    jae .kernel_unpin
    and rax, 6
    cmp rax, 6
    jne .unsafe_unpin
    mov rdi, [r14 + 24]
    lea rsi, [r13 + 256]
    mov rax, 5
    call __wbl_host_syscall
    cmp rax, -4095
    jae .kernel_unpin
    mov rax, [r13 + 304]
    cmp rax, 0
    jl .unsafe_unpin
    cmp [r13 + 112], rax
    ja .range_unpin
    call __wbl_host_reserve_slot
    test rdx, rdx
    jnz .reservation_unpin
    mov [r13 + 104], rax
    mov rdi, 0
    mov rsi, [r13 + 120]
    mov rdx, 3
    mov r10, 1
    mov r8, [r14 + 24]
    mov r9, [r13 + 8]
    mov rax, 9
    call __wbl_host_syscall
    cmp rax, -4095
    jae .kernel_recycle
    mov rdi, [r13 + 104]
    mov rsi, 2
    mov rdx, rax
    mov rcx, [r13 + 16]
    mov r8, [r13 + 120]
    call __wbl_host_publish_slot
    mov [r13 + 48], rax
    jmp .unpin
.kernel_recycle:
    neg rax
    mov [r13 + 88], rax
    mov rdi, [r13 + 104]
    call __wbl_host_recycle_slot
    jmp .unpin
.kernel_unpin:
    neg rax
    jmp .unpin_error
.reservation_unpin:
    mov rax, rdx
    jmp .unpin_error
.invalid_unpin:
    mov rax, @invalid@
    jmp .unpin_error
.range_unpin:
    mov rax, @range@
    jmp .unpin_error
.overflow_unpin:
    mov rax, @overflow@
    jmp .unpin_error
.unsafe_unpin:
    mov rax, 65546
.unpin_error:
    mov [r13 + 88], rax
.unpin:
    mov rdi, r14
    call __wbl_host_resource_unpin
    jmp .done
.lookup_error:
    mov rax, rdx
    jmp .error
`)
}
