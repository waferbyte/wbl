package linuxhosted

// Bounded stream sendmsg/recvmsg. LP64 layouts are checked by the header oracle:
// iovec16, msghdr56 (iov16/control32/flags48), cmsghdr16, CMSG alignment8.
// Control scratch always accommodates32 FDs, independently of adoption capacity.
// No native FD number or descriptor address is published as a WBL ticket.
func (g *generator) emitMessageRuntime() {
	for _, receive := range []bool{false, true} {
		name, inputs, outputs, binary := "__wbl_host_send_message", 6, 2, -1
		scalars := []int{0, 1, 2, 3, 5}
		if receive {
			name, inputs, outputs, binary = "__wbl_host_receive_message", 5, 5, 1
			scalars = []int{0, 1, 2, 3, 4}
		}
		body := `
    mov qword [r13 + 104], 0
    mov qword [r13 + 112], 0
    mov qword [r13 + 120], 0
    mov qword [r13 + 128], 0
    mov qword [r13 + 136], 0
    mov rdi, [r13]
    mov rsi, 3
    call __wbl_host_owned_pin
    test rdx, rdx
    jnz .pin_error
    mov [r13 + 104], rax
    mov rdi, [r13 + 8]
    mov rsi, 2
    call __wbl_host_owned_pin
    test rdx, rdx
    jnz .pin_error
    mov [r13 + 112], rax
    mov rcx, [r13 + 16]
    cmp rcx, [rax + 32]
    ja .range_cleanup
    mov rdx, [r13 + 24]
    cmp rdx, 0
    jl .overflow_cleanup
    mov rsi, [rax + 32]
    sub rsi, rcx
    cmp rdx, rsi
    ja .range_cleanup
    add rcx, [rax + 24]
    mov [r13 + 320], rcx
    mov [r13 + 328], rdx
    mov r15, 0
.zero_header:
    mov qword [r13 + r15 + 256], 0
    add r15, 8
    cmp r15, 56
    jb .zero_header
    ; Initialize the complete aligned control extent, including the four bytes
    ; after an odd SCM_RIGHTS descriptor count. Frame reuse must not supply
    ; native reserved/padding bytes. Receive scratch follows the same rule.
    mov r15, 0
.zero_control:
    mov qword [r13 + r15 + 352], 0
    add r15, 8
    cmp r15, 144
    jb .zero_control
    lea rax, [r13 + 320]
    mov [r13 + 272], rax
    mov qword [r13 + 280], 1
`
		if !receive {
			body += `
    cmp qword [r13 + 40], 32
    ja .limit_cleanup
    cmp qword [r13 + 40], 0
    je .send
    cmp qword [r13 + 24], 0
    je .invalid_cleanup
    mov rdi, [r12 + 32]
    call __wbl_sizeof
    mov rcx, [r13 + 40]
    shl rcx, 3
    cmp rcx, rax
    ja .range_cleanup
    mov r15, 0
.fd_list:
    cmp r15, [r13 + 40]
    jae .send_control
    mov rdi, [r12 + 32]
    mov rsi, r15
    shl rsi, 3
    call __wbl_read_word_raw
    mov rdi, rax
    mov rsi, -1
    call __wbl_host_owned_pin
    test rdx, rdx
    jnz .pin_error
    mov [r13 + r15 * 8 + 512], rax
    mov rcx, [rax + 24]
    mov [r13 + r15 * 4 + 368], ecx
    inc r15
    mov [r13 + 120], r15
    jmp .fd_list
.send_control:
    mov rax, [r13 + 40]
    shl rax, 2
    add rax, 16
    mov [r13 + 352], rax
    mov dword [r13 + 360], 1
    mov dword [r13 + 364], 1
    add rax, 7
    and rax, -8
    mov [r13 + 296], rax
    lea rax, [r13 + 352]
    mov [r13 + 288], rax
.send:
    mov rax, [r13 + 104]
    mov rdi, [rax + 24]
    lea rsi, [r13 + 256]
    mov rdx, 16384
    mov rax, 46
    call __wbl_host_syscall
    cmp rax, -4095
    jae .native_error
    cmp rax, [r13 + 24]
    ja __wbl_fail_96
    mov [r13 + 48], rax
    jmp .cleanup
`
		} else {
			body += `
    cmp qword [r13 + 24], 0
    je .invalid_cleanup
    cmp qword [r13 + 32], 32
    ja .limit_cleanup
    mov r15, 0
.zero_output:
    mov qword [r13 + r15 + 1152], 0
    add r15, 8
    cmp r15, 256
    jb .zero_output
    mov rdi, [r12 + 48]
    lea rsi, [r13 + 1152]
    mov rdx, [r13 + 32]
    shl rdx, 3
    call __wbl_host_copy_bytes
    mov r15, 0
.reserve:
    cmp r15, [r13 + 32]
    jae .receive
    call __wbl_host_reserve_slot
    test rdx, rdx
    jnz .pin_error
    mov [r13 + r15 * 8 + 512], rax
    inc r15
    mov [r13 + 128], r15
    jmp .reserve
.receive:
    lea rax, [r13 + 352]
    mov [r13 + 288], rax
    mov qword [r13 + 296], 144
    mov rax, [r13 + 104]
    mov rdi, [rax + 24]
    lea rsi, [r13 + 256]
    mov rdx, 1073741824
    mov rax, 47
    call __wbl_host_syscall
    cmp rax, -4095
    jae .native_error
    cmp rax, [r13 + 24]
    ja __wbl_fail_96
    mov [r13 + 48], rax
    mov eax, [r13 + 304]
    mov rcx, rax
    and rax, 32
    shr rax, 5
    and rcx, 8
    shr rcx, 2
    or rax, rcx
    mov [r13 + 72], rax
    lea rdi, [r13 + 352]
    mov rsi, [r13 + 296]
    lea rdx, [r13 + 768]
    call __wbl_host_parse_rights
    mov [r13 + 136], rax
    test rdx, rdx
    jnz .ancillary_error
    test qword [r13 + 72], 2
    jnz .ancillary_error
    cmp rax, [r13 + 32]
    ja .ancillary_error
    mov r15, 0
.flags:
    cmp r15, [r13 + 136]
    jae .adopt
    mov edi, [r13 + r15 * 4 + 768]
    mov rsi, 3
    mov rdx, 0
    mov rax, 72
    call __wbl_host_syscall
    cmp rax, -4095
    jae .adoption_error
    mov [r13 + r15 * 8 + 896], rax
    inc r15
    jmp .flags
.adopt:
    mov r15, 0
.publish:
    cmp r15, [r13 + 136]
    jae .adopted
    mov rdi, [r13 + r15 * 8 + 512]
    mov rsi, 1
    mov edx, [r13 + r15 * 4 + 768]
    mov rcx, [r13 + r15 * 8 + 896]
    mov r8, 0
    call __wbl_host_publish_slot
    mov qword [r13 + r15 * 8 + 512], 0
    mov rdi, [r12 + 48]
    mov rsi, r15
    shl rsi, 3
    mov rdx, rax
    call __wbl_write_word_raw
    inc r15
    jmp .publish
.adopted:
    mov rax, [r13 + 136]
    mov [r13 + 64], rax
    test rax, rax
    jnz .cleanup
    mov rdi, [r12 + 48]
    mov rsi, 0
    call __wbl_set_inline
    jmp .cleanup
.adoption_error:
    ; Consumed payload cannot be retried; no partially published FD list.
.ancillary_error:
    mov qword [r13 + 88], 65545
    mov r15, 0
.close_received:
    cmp r15, [r13 + 136]
    jae .cleanup
    mov edi, [r13 + r15 * 4 + 768]
    mov rax, 3
    call __wbl_host_syscall
    inc r15
    jmp .close_received
`
		}
		body += `
.native_error:
    neg rax
    jmp .error_cleanup
.pin_error:
    mov rax, rdx
    jmp .error_cleanup
.invalid_cleanup:
    mov rax, @invalid@
    jmp .error_cleanup
.range_cleanup:
    mov rax, @range@
    jmp .error_cleanup
.overflow_cleanup:
    mov rax, @overflow@
    jmp .error_cleanup
.limit_cleanup:
    mov rax, @limit@
.error_cleanup:
    mov [r13 + 88], rax
.cleanup:
    mov r15, 0
.release_list:
`
		if receive {
			body += `
    cmp r15, [r13 + 128]
    jae .release_buffers
    mov rdi, [r13 + r15 * 8 + 512]
    test rdi, rdi
    jz .next_release
    call __wbl_host_recycle_slot
.next_release:
`
		} else {
			body += `
    cmp r15, [r13 + 120]
    jae .release_buffers
    mov rdi, [r13 + r15 * 8 + 512]
    call __wbl_host_resource_unpin
`
		}
		body += `
    inc r15
    jmp .release_list
.release_buffers:
    mov rdi, [r13 + 112]
    test rdi, rdi
    jz .release_socket
    call __wbl_host_resource_unpin
.release_socket:
    mov rdi, [r13 + 104]
    test rdi, rdi
    jz .done
    call __wbl_host_resource_unpin
    jmp .done
`
		g.emitHost03Operation(name, inputs, outputs, scalars, 1536, binary, body)
	}
	g.emitRightsParser()
}

// Kernel-returned control data is still checked. This parser only records FDs
// from bounded SOL_SOCKET/SCM_RIGHTS payloads; it never treats arbitrary padding or
// unknown ancillary payload as descriptors to close. RAX=count, RDX=invalid flag.
// Kernel recvmsg normalizes cmsg framing and closes rights that do not fit scratch.
func (g *generator) emitRightsParser() {
	g.emitFoundationText(`
__wbl_host_parse_rights:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 16
    mov qword [rsp], 0
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, 0
    cmp r13, 144
    ja .malformed
.header:
    cmp r13, 0
    je .done
    cmp r13, 16
    jb .malformed
    mov r8, [r12]
    cmp r8, 16
    jb .malformed
    cmp r8, r13
    ja .malformed
    cmp dword [r12 + 8], 1
    jne .unknown
    cmp dword [r12 + 12], 1
    jne .unknown
    mov r9, r8
    sub r9, 16
    test r9, 3
    jz .integral
    mov qword [rsp], 1
.integral:
    shr r9, 2
    mov r10, 0
.fds:
    cmp r10, r9
    jae .next
    cmp r15, 32
    jae .malformed
    mov eax, [r12 + r10 * 4 + 16]
    cmp eax, 0
    jl .malformed
    mov [r14 + r15 * 4], eax
    inc r15
    inc r10
    jmp .fds
.unknown:
    mov qword [rsp], 1
.next:
    add r8, 7
    and r8, -8
    cmp r8, r13
    jae .done
    add r12, r8
    sub r13, r8
    jmp .header
.malformed:
    mov qword [rsp], 1
.done:
    mov rax, r15
    mov rdx, [rsp]
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    ret
`)
}
