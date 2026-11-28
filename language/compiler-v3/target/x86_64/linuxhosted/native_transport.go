package linuxhosted

// AF_UNIX stream clients. sockaddr_un is private LP64 Linux storage: family at0,
// path at2, path capacity108. All sockets are nonblocking and close-on-exec.
func (g *generator) emitUnixSocketRuntime() {
	g.emitHost03Operation("__wbl_host_unix_socket_create", 0, 2, nil, 256, -1, `
    call __wbl_host_reserve_slot
    test rdx, rdx
    jnz .reservation_error
    mov r14, rax
    mov rdi, 1
    mov rsi, 526337
    mov rdx, 0
    mov rax, 41
    call __wbl_host_syscall
    cmp rax, -4095
    jae .create_error
    mov rdi, r14
    mov rsi, 3
    mov rdx, rax
    mov rcx, 2050
    mov r8, 0
    call __wbl_host_publish_slot
    mov [r13 + 48], rax
    jmp .done
.create_error:
    neg rax
    mov [r13 + 88], rax
    mov rdi, r14
    call __wbl_host_recycle_slot
    jmp .done
.reservation_error:
    mov rax, rdx
    jmp .error
`)
	g.emitHost03Operation("__wbl_host_unix_socket_connect", 4, 1, []int{0, 2, 3}, 512, -1, `
    mov rdi, [r13]
    mov rsi, 3
    call __wbl_host_owned_pin
    test rdx, rdx
    jnz .lookup_error
    mov r14, rax
    mov rax, @invalid@
    cmp qword [r14 + 40], 0
    jne .unpin_error
    cmp qword [r13 + 24], 1
    ja .unpin_error
    cmp qword [r13 + 16], 0
    je .unpin_error
    cmp qword [r13 + 16], 107
    ja .range_unpin
    mov rdi, [r12 + 8]
    call __wbl_sizeof
    cmp [r13 + 16], rax
    ja .range_unpin
    mov word [r13 + 256], 1
    mov byte [r13 + 258], 0
    mov r15, 0
.name:
    cmp r15, [r13 + 16]
    jae .address_ready
    mov rdi, [r12 + 8]
    mov rsi, r15
    call __wbl_read_byte
    cmp qword [r13 + 24], 1
    je .abstract_byte
    test al, al
    jz .invalid_unpin
    mov [r13 + r15 + 258], al
    jmp .next_byte
.abstract_byte:
    mov [r13 + r15 + 259], al
.next_byte:
    inc r15
    jmp .name
.address_ready:
    cmp qword [r13 + 24], 1
    je .connect
    mov byte [r13 + r15 + 258], 0
.connect:
    mov rdi, [r14 + 24]
    lea rsi, [r13 + 256]
    mov rdx, [r13 + 16]
    add rdx, 3
    mov rax, 42
    call __wbl_host_syscall
    cmp rax, -4095
    jae .connect_error
    mov qword [r14 + 40], 2
    jmp .unpin
.connect_error:
    neg rax
    cmp rax, 115
    je .pending
    cmp rax, 11
    je .pending
    mov qword [r14 + 40], 3
    mov [r14 + 56], rax
    jmp .unpin_error
.pending:
    mov qword [r14 + 40], 1
    jmp .unpin_error
.invalid_unpin:
    mov rax, @invalid@
    jmp .unpin_error
.range_unpin:
    mov rax, @range@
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
	g.emitHost03Operation("__wbl_host_socket_connect_status", 1, 1, []int{0}, 512, -1, `
    mov rdi, [r13]
    mov rsi, 3
    call __wbl_host_owned_pin
    test rdx, rdx
    jnz .lookup_error
    mov r14, rax
    cmp qword [r14 + 40], 2
    je .unpin
    cmp qword [r14 + 40], 3
    je .saved_error
    cmp qword [r14 + 40], 0
    je .unstarted
    mov qword [r13 + 256], 0
    mov qword [r13 + 264], 4
    mov rdi, [r14 + 24]
    mov rsi, 1
    mov rdx, 4
    lea r10, [r13 + 256]
    lea r8, [r13 + 264]
    mov rax, 55
    call __wbl_host_syscall
    cmp rax, -4095
    jae .native_error
    cmp dword [r13 + 264], 4
    jne __wbl_fail_96
    mov eax, [r13 + 256]
    test rax, rax
    jnz .failed
    mov qword [r13 + 264], 110
    mov rdi, [r14 + 24]
    lea rsi, [r13 + 288]
    lea rdx, [r13 + 264]
    mov rax, 52
    call __wbl_host_syscall
    cmp rax, -4095
    jae .peer_error
    mov qword [r14 + 40], 2
    jmp .unpin
.peer_error:
    cmp rax, -107
    jne .native_error
    mov rax, 115
    jmp .unpin_error
.native_error:
    neg rax
.failed:
    mov qword [r14 + 40], 3
    mov [r14 + 56], rax
    jmp .unpin_error
.saved_error:
    mov rax, [r14 + 56]
    jmp .unpin_error
.unstarted:
    mov rax, @invalid@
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
