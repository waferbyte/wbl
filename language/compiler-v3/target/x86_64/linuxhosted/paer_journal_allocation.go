package linuxhosted

// The journal remains one bounded logical offset space. Growth happens before
// publishing a record/pin; restoration never grows it or retains stale pointers.
func (g *generator) emitJournalAllocationRuntime() {
	g.emitReturnReservationRuntime()
	g.strictAssembly(`
__wbl_paer_reserve_journal:
    SAVE
    mov r12, [rbp - 8]
    cmp rdi, [r12 + {jcapacity}]
    jbe .done
    cmp rdi, {journalCapacity}
    ja __wbl_fail_96
`)
	if g.profile == profileFreestanding {
		g.strictAssembly(`
    lea rax, [r12 + {staticJournal}]
    mov [r12 + {jbase}], rax
    mov qword [r12 + {jcapacity}], {journalCapacity}
`)
	} else {
		g.strictAssembly(`
    cmp rdi, {smallJournal}
    ja .dynamic
    lea rax, [r12 + {staticJournal}]
    mov [r12 + {jbase}], rax
    mov qword [r12 + {jcapacity}], {smallJournal}
    jmp .done
.dynamic:
    mov r14, 65536
.size:
    cmp r14, rdi
    jae .allocate
    shl r14, 1
    jmp .size
.allocate:
`)
		if g.isUEFI() {
			g.strictAssembly(`
    cmp qword [r12 + {native}], 0
    jne __wbl_fail_96
    mov edi, 2
    mov rsi, r14
    call __wbl_uefi_allocate_pool_raw
    test rdx, rdx
    jnz __wbl_fail_96
    mov r15, rax
`)
		} else {
			g.strictAssembly(`
    mov eax, 9
    xor edi, edi
    mov rsi, r14
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    cmp rax, -4095
    jae __wbl_fail_96
    mov r15, rax
`)
		}
		g.strictAssembly(`
    mov rdi, r15
    mov rsi, [r12 + {jbase}]
    mov rcx, [r12 + {cursor}]
    call __wbl_paer_copy_memory
    mov rdi, [r12 + {jbase}]
    test rdi, rdi
    jz .store
    lea rax, [r12 + {staticJournal}]
    cmp rdi, rax
    je .store
`)
		if g.isUEFI() {
			g.strictAssembly(`
    call __wbl_uefi_free_pool_raw
    test rax, rax
    jnz __wbl_fail_96
`)
		} else {
			g.strictAssembly(`
    mov rsi, [r12 + {jcapacity}]
    mov eax, 11
    syscall
    test rax, rax
    jnz __wbl_fail_96
`)
		}
		g.strictAssembly(`
.store:
    mov [r12 + {jbase}], r15
    mov [r12 + {jcapacity}], r14
`)
	}
	g.strictAssembly(`
.done:
    RESTORE
    ret

__wbl_paer_release_journal:
    SAVE
    mov r12, [rbp - 8]
    mov rdi, [r12 + {jbase}]
    test rdi, rdi
    jz .done
`)
	if g.profile == profileFreestanding {
		// Caller-owned tail remains reusable; no external resource exists.
	} else if g.isUEFI() {
		g.strictAssembly(`
    ; Before ExitBootServices, cached reserve can be released normally. After
    ; exit it remains part of handed-off boot memory and must stay reusable.
    cmp qword [r12 + {native}], 0
    jne .done
    lea rax, [r12 + {staticJournal}]
    cmp rdi, rax
    je .clear
    call __wbl_uefi_free_pool_raw
    test rax, rax
    jnz __wbl_fail_96
.clear:
    mov qword [r12 + {jbase}], 0
    mov qword [r12 + {jcapacity}], 0
`)
	} else {
		g.strictAssembly(`
    lea rax, [r12 + {staticJournal}]
    cmp rdi, rax
    je .clear
    mov rsi, [r12 + {jcapacity}]
    mov eax, 11
    syscall
    test rax, rax
    jnz __wbl_fail_96
.clear:
    mov qword [r12 + {jbase}], 0
    mov qword [r12 + {jcapacity}], 0
`)
	}
	g.strictAssembly(`
.done:
    RESTORE
    ret
`)
}
