package linuxhosted

func (g *generator) emitViewProtection() {
	if !g.usesViews() {
		return
	}
	g.viewAssembly(`
; Fault unwinding retains semantic before-images but must drop interrupted
; read/preflight leases before restoring sources and metadata.
__wbl_view_fault_reset:
    SAVE
    mov r12,[rbp-8]
    mov qword [r12+{vbase}],0
    mov qword [r12+{vbase}+8],0
    mov qword [r12+{vbase}+24],0
    mov qword [r12+{vbase}+32],0
    mov qword [r12+{vbase}+64],0
    RESTORE
    ret
; A view read may not be invalidated by an overlapping write consumer. An
; ordinary explicit assignment already snapshots its RHS before destination
; replacement. Low-level copies must first materialize an independent source.
__wbl_view_assignment_preflight:
    SAVE
    call __wbl_view_require_writable
    mov r13,rdi
    mov rdi,rsi
    call __wbl_view_find
    test rax,rax
    jz .done
    mov r12,[rbp-8]
    inc qword [r12+{vbase}+40]
    jz __wbl_fail_96
    mov qword [r12+{vbase}+64],1
    mov rsi,r13
    call __wbl_view_depends
    mov qword [r12+{vbase}+64],0
    test rax,rax
    jnz __wbl_fail_96
.done:
    RESTORE
    ret
; Validate physical source topology with a descriptor-only bounded walk. Its
; ordinary byte interpretation remains authoritative; no payload is classified.
__wbl_view_source_size:
    SAVE
    mov r13,rdi
    mov r14,rdi
    mov r15,{chainLimit}
    xor r10d,r10d
.next:
    mov rdi,r14
    call __wbl_module_alias_check
    mov rax,[r14+8]
    cmp qword [r14],0
    jne .extent
    mov eax,8
.extent:
    add r10,rax
    jc __wbl_fail_96
    mov rax,[r14+24]
    test rax,rax
    jz .valid
    cmp [rax+16],r14
    jne __wbl_fail_96
    mov r14,rax
    dec r15
    jnz .next
    jmp __wbl_fail_96
.valid:
    mov [rsp+104],r10
    RESTORE
    ret
; A physical composition is never allowed to mutate a view descriptor.
__wbl_view_physical_operands:
    SAVE
    call __wbl_view_require_physical
    mov r13,rsi
    mov r14,rdx
    xor r15d,r15d
.next:
    cmp r15,r14
    jae .done
    mov rdi,[r13+r15*8]
    call __wbl_view_require_physical
    inc r15
    jmp .next
.done:
    RESTORE
    ret
; Raw native barriers may not write view metadata or a read-only head. Existing
; owned-memory barriers still authenticate every ordinary payload range.
__wbl_view_raw_guard:
    SAVE
    test rsi,rsi
    jz .done
    mov r12,[rbp-8]
    cmp qword [r12+{vbase}+8],0
    jne __wbl_fail_96
    mov r13,rdi
    mov r14,rdi
    add r14,rsi
    jc __wbl_fail_96
    ; Every tagged metadata block, including directory data, advances this
    ; monotonic bound. PAER pins/revival cannot put metadata above the bound.
    mov rbx,[r12+{vbase}+48]
    cmp rbx,{blockCount}
    ja __wbl_fail_96
    xor r15d,r15d
.next:
    cmp r15,rbx
    jae .done
    cmp qword [r12+r15*8+{used}],0
    je .skip
    cmp qword [r12+r15*8+{vtags}],0
    je .skip
    mov rax,r15
    shl rax,12
    lea rax,[r12+rax+{payloads}]
    lea rdx,[rax+4096]
    cmp r13,rdx
    jae .head
    cmp r14,rax
    ja __wbl_fail_96
.head:
    lea rdx,[r15+1]
    cmp [r12+r15*8+{vtags}],rdx
    jne .skip
    mov rdi,[rax]
    call __wbl_view_resolve
    mov rdx,[rax]
    lea rcx,[r12+{payloads}]
    sub rdx,rcx
    shr rdx,12
    cmp rdx,r15
    jne .skip
    lea rdx,[rax+40]
    cmp r13,rdx
    jae .skip
    cmp r14,rax
    ja __wbl_fail_96
.skip:
    inc r15
    jmp .next
.done:
    RESTORE
    ret
; rdi=source,rsi=changed identity ->rax=depends. Only metadata and descriptor
; topology are inspected. A per-search epoch bounds repeated DAG visits.
__wbl_view_depends:
    SAVE
    mov r12,[rbp-8]
    mov r13,rsi
    xor r8d,r8d
    cmp rdi,r13
    je .yes
    call __wbl_view_find
    test rax,rax
    jz .physical
    mov r14,rax
    mov r8,rax
    mov rax,[r12+{vbase}+40]
    cmp [r14+48],rax
    je .cached
    mov [r14+48],rax
    mov qword [r14+56],0
    xor r15d,r15d
.next:
    cmp r15,[r14+16]
    jae .no
    mov rdi,r14
    mov rsi,r15
    call __wbl_view_entry
    mov rdi,[rax]
    call __wbl_view_resolve
    mov rdi,rax
    mov rsi,r13
    call __wbl_view_depends
    test rax,rax
    jnz .yes
    inc r15
    jmp .next
.physical:
    mov r15,{chainLimit}
.chain:
    cmp rdi,r13
    je .yes
    cmp qword [r12+{vbase}+64],0
    je .next_node
    mov r14,rdi
    mov rsi,[r14]
    mov rdx,[r14+8]
    test rsi,rsi
    jnz .check_overlap
    lea rsi,[r14+8]
    mov edx,8
.check_overlap:
    mov rdi,r13
    push r8
    call __wbl_paer_owner_hits
    pop r8
    test eax,eax
    jnz .yes
    mov rdi,r14
.next_node:
    mov rdi,[rdi+24]
    test rdi,rdi
    jz .no
    dec r15
    jnz .chain
    jmp __wbl_fail_96
.cached:
    mov rax,[r14+56]
    mov [rsp+104],rax
    jmp .done
.yes:
    test r8,r8
    jz .yes_result
    mov qword [r8+56],1
.yes_result:
    mov qword [rsp+104],1
    jmp .done
.no:
    mov qword [rsp+104],0
.done:
    RESTORE
    ret
; One source publication advances each dependent head once. Sources' Display
; records and descriptors are never changed by this observer propagation.
__wbl_view_notify:
    ; Private/native result descriptors are not retainable source identities.
    ; Physical continuation nodes do retain their module owner's Display record.
    pushfq
    push rax
    push rdx
    mov rdx,[rbp-8]
    cmp qword [rdx+{vbase}+48],0
    je .irrelevant
    mov rax,[rdi+32]
    sub rax,[rdx+{instanceRegistry}]
    cmp rax,{viewRegistryBytes}
    jae .irrelevant
    mov rax,[rdi+32]
    test qword [rax+32],64
    jz .irrelevant
    pop rdx
    pop rax
    popfq
    jmp __wbl_view_notify_sources
.irrelevant:
    pop rdx
    pop rax
    popfq
    ret
__wbl_view_notify_sources:
    SAVE
    mov r12,[rbp-8]
    cmp qword [r12+{vbase}+32],0
    jne .done
    mov qword [r12+{vbase}+32],1
    mov r13,rdi
    inc qword [r12+{vbase}+40]
    jz __wbl_fail_96
    xor r15d,r15d
.next:
    cmp r15,[r12+{vbase}+48]
    jae .finish
    lea rax,[r15+1]
    cmp [r12+r15*8+{vtags}],rax
    jne .skip
    cmp qword [r12+r15*8+{used}],1
    jne .skip
    mov rax,r15
    shl rax,12
    lea rax,[r12+rax+{payloads}]
    mov r14,rax
    mov rdi,[rax]
    call __wbl_view_resolve
    cmp [rax],r14
    jne .skip
    cmp rax,r13
    je .skip
    mov r14,rax
    mov rdi,r14
    mov rsi,r13
    call __wbl_view_depends
    test rax,rax
    jz .skip
    mov rdi,r14
    call __wbl_display_mutated_physical
.skip:
    inc r15
    jmp .next
.finish:
    mov qword [r12+{vbase}+32],0
.done:
    RESTORE
    ret
`)
}
