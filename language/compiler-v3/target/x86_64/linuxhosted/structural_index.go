package linuxhosted

// A transient edge index shares storage with deferred Display notices. Only
// descriptor addresses and edge ordinals enter it; payloads are never indexed.
func (g *generator) emitStructuralIndex() {
	g.structuralAssembly(`
__wbl_structural_clear_index:
    SAVE
    mov r12,[rbp-8]
    mov rcx,[r12+{sbase}+152]
    cmp rcx,8192
    ja __wbl_fail_96
.slot:
    test rcx,rcx
    jz .done
    dec rcx
    mov rax,[r12+rcx*8+{smerge}]
    cmp rax,16384
    jae __wbl_fail_96
    shl rax,4
    mov qword [r12+rax+{sindex}],0
    mov qword [r12+rax+{sindex}+8],0
    jmp .slot
.done:
    mov qword [r12+{sbase}+152],0
    RESTORE
    ret

; rdi=endpoint, rsi=edge ordinal, rdx=side (0=right,1=left).
__wbl_structural_index_insert:
    SAVE
    mov r12,[rbp-8]
    test rdi,rdi
    jz __wbl_fail_96
    mov rax,rdi
    shr rax,3
    mov rcx,rdi
    shr rcx,17
    xor rax,rcx
    xor rax,rdx
    and eax,16383
    mov r8,rsi
    shl r8,1
    add r8,2
    or r8,rdx
    mov ecx,16384
.probe:
    mov r9,rax
    shl r9,4
    lea r9,[r12+r9+{sindex}]
    cmp qword [r9],0
    je .insert
    cmp [r9],rdi
    jne .next
    mov r10,[r9+8]
    and r10d,1
    cmp r10,rdx
    je __wbl_fail_96
.next:
    inc rax
    and eax,16383
    dec rcx
    jnz .probe
    jmp __wbl_fail_96
.insert:
    mov rcx,[r12+{sbase}+152]
    cmp rcx,8192
    jae __wbl_fail_96
    mov [r12+rcx*8+{smerge}],rax
    inc qword [r12+{sbase}+152]
    mov [r9],rdi
    mov [r9+8],r8
    RESTORE
    ret

__wbl_structural_build_index:
    SAVE
    mov r12,[rbp-8]
    call __wbl_structural_clear_index
    xor r13d,r13d
.edge:
    cmp r13,[r12+{sbase}]
    jae .done
    cmp r13,{scap}
    jae __wbl_fail_96
    imul r14,r13,24
    lea r14,[r12+r14+{sedges}]
    mov rdi,[r14+8]
    mov rsi,r13
    xor edx,edx
    call __wbl_structural_index_insert
    mov rdi,[r14+16]
    mov rsi,r13
    mov edx,1
    call __wbl_structural_index_insert
    inc r13
    jmp .edge
.done:
    RESTORE
    ret

; rdi=endpoint, rdx=side -> rax=ledger row or zero.
__wbl_structural_index_lookup:
    SAVE
    mov r12,[rbp-8]
    mov rax,rdi
    shr rax,3
    mov rcx,rdi
    shr rcx,17
    xor rax,rcx
    xor rax,rdx
    and eax,16383
    mov ecx,16384
.probe:
    mov r9,rax
    shl r9,4
    lea r9,[r12+r9+{sindex}]
    cmp qword [r9],0
    je .missing
    cmp [r9],rdi
    jne .next
    mov r8,[r9+8]
    mov r10,r8
    and r10d,1
    cmp r10,rdx
    jne .next
    shr r8,1
    dec r8
    cmp r8,[r12+{sbase}]
    jae __wbl_fail_96
    imul rax,r8,24
    lea rax,[r12+rax+{sedges}]
    jmp .done
.next:
    inc rax
    and eax,16383
    dec rcx
    jnz .probe
.missing:
    xor eax,eax
.done:
    mov [rsp+104],rax
    RESTORE
    ret
`)
}
