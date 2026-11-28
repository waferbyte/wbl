package linuxhosted

// Persistent bounded waitsets reuse HOST-02 tickets/pins. Private mapped layout:
// header64 (capacity,count,readyCount,poll pointer32,snapshot pointer40), followed
// by registrations32 (ticket,cookie,interests,pinned record), pollfd8, snapshot16.
// No metadata lock spans a kernel transition. Exclusive owner execution prevents
// concurrent mutation; registration pins protect native identities until remove.
func (g *generator) emitWaitRuntime() {
	g.emitWakeRuntime()
	g.emitWaitSetMutationRuntime()
	g.emitWaitSetWaitRuntime()
	g.emitWaitSetReleaseRuntime()
}
func (g *generator) emitWakeRuntime() {
	g.emitHost03Operation("__wbl_host_wake_create", 0, 2, nil, 256, -1, `
    call __wbl_host_reserve_slot
    test rdx, rdx
    jnz .reservation_error
    mov r14, rax
    mov rdi, 0
    mov rsi, 526336
    mov rax, 290
    call __wbl_host_syscall
    cmp rax, -4095
    jae .create_error
    mov rdi, r14
    mov rsi, 5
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
	g.emitHost03Operation("__wbl_host_wake_signal", 1, 1, []int{0}, 256, -1, `
    call __wbl_host_resource_lock
    mov rdi, [r13]
    mov rsi, 5
    call __wbl_host_resource_lookup_shared
    test rdx, rdx
    jnz .lookup_error
    mov r14, rax
    call __wbl_host_resource_pin
    test rdx, rdx
    jnz .lookup_error
    call __wbl_host_resource_unlock
    mov qword [r13 + 104], 1
    mov rdi, [r14 + 24]
    lea rsi, [r13 + 104]
    mov rdx, 8
    mov rax, 1
    call __wbl_host_syscall
    cmp rax, -11
    je .unpin
    cmp rax, -4095
    jae .native_error
    cmp rax, 8
    jne __wbl_fail_96
    jmp .unpin
.native_error:
    neg rax
    mov [r13 + 88], rax
.unpin:
    mov rdi, r14
    call __wbl_host_resource_unpin
    jmp .done
.lookup_error:
    mov [r13 + 88], rdx
    call __wbl_host_resource_unlock
    jmp .done
`)
}
func (g *generator) emitWaitSetMutationRuntime() {
	g.emitHost03Operation("__wbl_host_waitset_create", 1, 2, []int{0}, 256, -1, `
    cmp qword [r13], 1
    jb .range
    cmp qword [r13], 1024
    ja .limit
    mov rax, [r13]
    imul rax, 56
    add rax, 64
    mov [r13 + 104], rax
    call __wbl_host_resource_page_size_query
    dec rax
    mov rdx, [r13 + 104]
    add rdx, rax
    not rax
    and rdx, rax
    mov [r13 + 112], rdx
    call __wbl_host_reserve_slot
    test rdx, rdx
    jnz .reservation_error
    mov r14, rax
    mov rdi, 0
    mov rsi, [r13 + 112]
    mov rdx, 3
    mov r10, 34
    mov r8, -1
    mov r9, 0
    mov rax, 9
    call __wbl_host_syscall
    cmp rax, -4095
    jae .map_error
    mov r15, rax
    mov rcx, [r13]
    mov [r15], rcx
    shl rcx, 5
    lea rdx, [r15 + rcx + 64]
    mov [r15 + 32], rdx
    mov rcx, [r13]
    shl rcx, 3
    add rdx, rcx
    mov [r15 + 40], rdx
    mov rdi, r14
    mov rsi, 6
    mov rdx, r15
    mov rcx, [r13]
    mov r8, [r13 + 112]
    call __wbl_host_publish_slot
    mov [r13 + 48], rax
    jmp .done
.map_error:
    neg rax
    mov [r13 + 88], rax
    mov rdi, r14
    call __wbl_host_recycle_slot
    jmp .done
.reservation_error:
    mov rax, rdx
    jmp .error
`)
	g.emitHost03Operation("__wbl_host_waitset_add", 4, 1, []int{0, 1, 2, 3}, 256, -1, `
    mov rdi, [r13]
    mov rsi, 6
    call __wbl_host_owned_pin
    test rdx, rdx
    jnz .pin_error
    mov r14, rax
    mov r15, [r14 + 24]
    call __wbl_host_resource_lock
    mov rdi, [r13 + 8]
    call __wbl_host_fd_lookup
    test rdx, rdx
    jnz .locked_error
    mov [r13 + 104], rax
    cmp qword [r13 + 16], 1
    jb .invalid_locked
    cmp qword [r13 + 16], 3
    ja .invalid_locked
    mov rcx, 0
.scan:
    cmp rcx, [r15 + 8]
    jae .capacity
    mov rdx, rcx
    shl rdx, 5
    mov r8, [r13 + 8]
    cmp [r15 + rdx + 64], r8
    je .invalid_locked
    inc rcx
    jmp .scan
.capacity:
    cmp rcx, [r15]
    jae .limit_locked
    mov rax, [r13 + 104]
    call __wbl_host_resource_pin
    test rdx, rdx
    jnz .locked_error
    mov qword [r15 + 16], 0
    mov rcx, [r15 + 8]
    shl rcx, 5
    lea rdx, [r15 + rcx + 64]
    mov rax, [r13 + 8]
    mov [rdx], rax
    mov rax, [r13 + 24]
    mov [rdx + 8], rax
    mov rax, [r13 + 16]
    mov [rdx + 16], rax
    mov rax, [r13 + 104]
    mov [rdx + 24], rax
    inc qword [r15 + 8]
    call __wbl_host_resource_unlock
    jmp .unpin
.invalid_locked:
    mov rdx, @invalid@
    jmp .locked_error
.limit_locked:
    mov rdx, @limit@
.locked_error:
    mov [r13 + 88], rdx
    call __wbl_host_resource_unlock
.unpin:
    mov rdi, r14
    call __wbl_host_resource_unpin
    jmp .done
.pin_error:
    mov rax, rdx
    jmp .error
`)
	g.emitHost03Operation("__wbl_host_waitset_remove", 2, 1, []int{0, 1}, 256, -1, `
    mov rdi, [r13]
    mov rsi, 6
    call __wbl_host_owned_pin
    test rdx, rdx
    jnz .pin_error
    mov r14, rax
    mov r15, [r14 + 24]
    call __wbl_host_resource_lock
    mov rdi, [r13 + 8]
    call __wbl_host_fd_lookup
    test rdx, rdx
    jnz .locked_error
    mov rcx, 0
.scan:
    cmp rcx, [r15 + 8]
    jae .absent
    mov rdx, rcx
    shl rdx, 5
    mov r8, [r13 + 8]
    cmp [r15 + rdx + 64], r8
    je .found
    inc rcx
    jmp .scan
.found:
    mov qword [r15 + 16], 0
    lea rdx, [r15 + rdx + 64]
    mov r8, [rdx + 24]
    cmp qword [r8 + 48], 0
    je __wbl_fail_96
    dec qword [r8 + 48]
    dec qword [r15 + 8]
.compact:
    cmp rcx, [r15 + 8]
    jae .removed
    mov r8, [rdx + 32]
    mov [rdx], r8
    mov r8, [rdx + 40]
    mov [rdx + 8], r8
    mov r8, [rdx + 48]
    mov [rdx + 16], r8
    mov r8, [rdx + 56]
    mov [rdx + 24], r8
    add rdx, 32
    inc rcx
    jmp .compact
.removed:
    call __wbl_host_resource_unlock
    jmp .unpin
.absent:
    mov rdx, 65539
.locked_error:
    mov [r13 + 88], rdx
    call __wbl_host_resource_unlock
.unpin:
    mov rdi, r14
    call __wbl_host_resource_unpin
    jmp .done
.pin_error:
    mov rax, rdx
    jmp .error
`)
	g.emitHost03Operation("__wbl_host_waitset_event_at", 2, 3, []int{0, 1}, 256, -1, `
    mov rdi, [r13]
    mov rsi, 6
    call __wbl_host_owned_pin
    test rdx, rdx
    jnz .pin_error
    mov r14, rax
    mov r15, [r14 + 24]
    mov rax, [r13 + 8]
    test rax, rax
    jz .range_unpin
    cmp rax, [r15 + 16]
    ja .range_unpin
    dec rax
    shl rax, 4
    add rax, [r15 + 40]
    mov rcx, [rax]
    mov [r13 + 48], rcx
    mov rcx, [rax + 8]
    mov [r13 + 56], rcx
    jmp .unpin
.range_unpin:
    mov qword [r13 + 88], @range@
.unpin:
    mov rdi, r14
    call __wbl_host_resource_unpin
    jmp .done
.pin_error:
    mov rax, rdx
    jmp .error
`)
}
func (g *generator) emitWaitSetWaitRuntime() {
	g.emitHost03Operation("__wbl_host_waitset_wait", 4, 2, []int{0, 1, 2, 3}, 512, -1, `
    mov rdi, [r13]
    mov rsi, 6
    call __wbl_host_owned_pin
    test rdx, rdx
    jnz .pin_error
    mov r14, rax
    mov r15, [r14 + 24]
    mov qword [r15 + 16], 0
    cmp qword [r13 + 8], 1
    ja .invalid_unpin
    cmp qword [r13 + 24], 1
    jb .range_unpin
    mov rax, [r13 + 24]
    cmp rax, [r15]
    ja .range_unpin
    mov qword [r13 + 104], 0
    call __wbl_host_resource_lock
.build:
    mov rcx, [r13 + 104]
    cmp rcx, [r15 + 8]
    jae .built
    shl rcx, 5
    mov rdi, [r15 + rcx + 64]
    call __wbl_host_fd_lookup
    test rdx, rdx
    jnz .locked_error
    mov rcx, [r13 + 104]
    shl rcx, 5
    cmp [r15 + rcx + 88], rax
    jne __wbl_fail_96
    mov rdx, [r15 + rcx + 80]
    mov rcx, rdx
    and rcx, 1
    and rdx, 2
    shl rdx, 1
    or rcx, rdx
    shl rcx, 32
    mov eax, [rax + 24]
    or rax, rcx
    mov rdx, [r15 + 32]
    mov rcx, [r13 + 104]
    mov [rdx + rcx * 8], rax
    inc qword [r13 + 104]
    jmp .build
.built:
    call __wbl_host_resource_unlock
.wait:
    mov rdx, 0
    cmp qword [r13 + 8], 0
    je .ppoll
    call __wbl_host_monotonic_word
    test rdx, rdx
    jnz .clock_error
    mov rcx, [r13 + 16]
    cmp rcx, rax
    ja .remaining
    mov rcx, rax
.remaining:
    sub rcx, rax
    mov rax, rcx
    mov rdx, 0
    mov rcx, 1000000000
    div rcx
    mov [r13 + 256], rax
    mov [r13 + 264], rdx
    lea rdx, [r13 + 256]
.ppoll:
    mov rdi, [r15 + 32]
    mov rsi, [r15 + 8]
    mov r10, 0
    mov r8, 8
    mov rax, 271
    call __wbl_host_syscall
    cmp rax, -4095
    jae .native_error
    test rax, rax
    jnz .scan_invalid
    cmp qword [r13 + 8], 0
    je .wait
    call __wbl_host_monotonic_word
    test rdx, rdx
    jnz .clock_error
    cmp rax, [r13 + 16]
    jb .wait
    jmp .unpin
.scan_invalid:
    mov rcx, 0
    mov r8, [r15 + 32]
.invalid_scan:
    cmp rcx, [r15 + 8]
    jae .select
    test word [r8 + rcx * 8 + 6], 32
    jnz .bad_fd
    inc rcx
    jmp .invalid_scan
.select:
    mov qword [r13 + 104], 0
    mov qword [r13 + 112], 0
.next:
    mov rcx, [r13 + 104]
    cmp rcx, [r15 + 8]
    jae .selected
    mov r8, [r15 + 32]
    movzx eax, word [r8 + rcx * 8 + 6]
    mov rdx, rax
    and rdx, 1
    mov r8, rax
    and r8, 4
    shr r8, 1
    or rdx, r8
    mov r8, rax
    and r8, 8
    shr r8, 1
    or rdx, r8
    and rax, 16
    shr rax, 1
    or rdx, rax
    test rdx, rdx
    jz .next_registration
    mov [r13 + 120], rdx
    shl rcx, 5
    lea r8, [r15 + rcx + 64]
    mov [r13 + 128], r8
    mov rax, [r8 + 24]
    cmp qword [rax + 16], 5
    jne .event
    test rdx, 1
    jz .event
    mov rdi, [rax + 24]
    lea rsi, [r13 + 272]
    mov rdx, 8
    mov rax, 0
    call __wbl_host_syscall
    cmp rax, -11
    je .woken
    cmp rax, -4095
    jae .native_error
    cmp rax, 8
    jne __wbl_fail_96
.woken:
    or qword [r13 + 120], 16
.event:
    mov r8, [r13 + 128]
    mov rcx, [r13 + 112]
    shl rcx, 4
    add rcx, [r15 + 40]
    mov rax, [r8 + 8]
    mov [rcx], rax
    mov rax, [r13 + 120]
    mov [rcx + 8], rax
    inc qword [r13 + 112]
    mov rax, [r13 + 112]
    cmp rax, [r13 + 24]
    jae .selected
.next_registration:
    inc qword [r13 + 104]
    jmp .next
.selected:
    mov rax, [r13 + 112]
    mov [r15 + 16], rax
    mov [r13 + 48], rax
    jmp .unpin
.bad_fd:
    mov rax, 9
    jmp .unpin_error
.native_error:
    neg rax
    jmp .unpin_error
.clock_error:
    mov rax, rdx
    jmp .unpin_error
.invalid_unpin:
    mov rax, @invalid@
    jmp .unpin_error
.range_unpin:
    mov rax, @range@
    jmp .unpin_error
.locked_error:
    mov [r13 + 88], rdx
    call __wbl_host_resource_unlock
    jmp .unpin
.unpin_error:
    mov [r13 + 88], rax
.unpin:
    mov rdi, r14
    call __wbl_host_resource_unpin
    jmp .done
.pin_error:
    mov rax, rdx
    jmp .error
`)
	// Private scalar clock result for deadline conversion; same clock and checked
	// unsigned conversion as the qualified public query, without heap allocation.
	g.emitFoundationText(`
__wbl_host_monotonic_word:
    sub rsp, 16
    mov rdi, 1
    mov rsi, rsp
    mov rax, 228
    call __wbl_host_syscall
    cmp rax, -4095
    jae .kernel
    mov rax, [rsp + 8]
    cmp rax, 1000000000
    jae .invalid
    mov rax, [rsp]
    cmp rax, 0
    jl .invalid
    mov rcx, 1000000000
    mul rcx
    test rdx, rdx
    jnz .overflow
    add rax, [rsp + 8]
    jc .overflow
    mov rdx, 0
    jmp .done
.kernel:
    neg rax
    mov rdx, rax
    jmp .done
.invalid:
    mov rdx, @invalid@
    jmp .done
.overflow:
    mov rdx, @overflow@
.done:
    add rsp, 16
    ret
`)
}
func (g *generator) emitWaitSetReleaseRuntime() {
	// ResourceClose marks the waitset closing first. Copy pins to bounded stack
	// storage before unmapping; successful cleanup must not inspect unmapped data.
	// Failed munmap retains all registrations and the live ticket for retry.
	g.emitFoundationText(`
__wbl_host_waitset_release:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8192
    mov r12, rdi
    mov r13, rsp
    mov r14, [r12 + 24]
    mov r15, [r14 + 8]
    cmp r15, 1024
    ja __wbl_fail_96
    mov rcx, 0
.copy:
    cmp rcx, r15
    jae .unmap
    mov rdx, rcx
    shl rdx, 5
    mov rax, [r14 + rdx + 88]
    mov [r13 + rcx * 8], rax
    inc rcx
    jmp .copy
.unmap:
    mov rdi, r14
    mov rsi, [r12 + 40]
    mov rax, 11
    call __wbl_host_syscall
    cmp rax, -4095
    jae .done
    call __wbl_host_resource_lock
    mov rcx, 0
.unpin:
    cmp rcx, r15
    jae .released
    mov rdx, [r13 + rcx * 8]
    cmp qword [rdx + 48], 0
    je __wbl_fail_96
    cmp qword [rdx + 48], -1
    je __wbl_fail_96
    dec qword [rdx + 48]
    inc rcx
    jmp .unpin
.released:
    call __wbl_host_resource_unlock
    mov rax, 0
.done:
    add rsp, 8192
    pop r15
    pop r14
    pop r13
    pop r12
    ret
`)
}
