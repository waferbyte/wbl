package linuxhosted

// Structural before-images share the existing bounded, lazily allocated PAER
// journal. They contain edge ownership and zero-byte head descriptors only;
// never an operand payload. Ordinary payload writes retain their full existing
// journal. Snapshot marks are per activation, not source-name scope.
func (g *generator) emitStructuralFrames() {
	g.structuralAssembly(`
; rdi=owner, rsi=frame index -> rax=result membership. Preflight has already
; rejected unknown legacy result sets before invoking this helper.
__wbl_structural_is_result:
    SAVE
    mov r12,[rbp-8]
    mov rcx,[r12+rsi*8+{rcounts}]
    mov rdx,[r12+rsi*8+{rpointers}]
    cmp rcx,-1
    je __wbl_fail_96
    xor eax,eax
.member:
    test rcx,rcx
    jz .done
    dec rcx
    cmp [rdx+rcx*8],rdi
    jne .member
    mov eax,1
.done:
    mov [rsp+104],rax
    RESTORE
    ret

; The eventual merge of retained results with restored non-results must fit
; BEFORE any link changes, including at every enclosing PAER boundary.
__wbl_structural_merge_capacity:
    SAVE
    mov r12,[rbp-8]
    mov r13,[r12+{sbase}+16]
    mov r15,[r12+{depth}]
.frame:
    test r15,r15
    jz .done
    dec r15
    mov rdi,r13
    mov rsi,r15
    call __wbl_structural_is_result
    test eax,eax
    jz .done
    mov r14,[r12+{sbase}+40]
    xor ebx,ebx
.current:
    cmp rbx,[r12+{sbase}]
    jae .old_begin
    imul rax,rbx,24
    mov rdi,[r12+rax+{sedges}]
    cmp rdi,r13
    je .next_current
    mov rsi,r15
    call __wbl_structural_is_result
    add r14,rax
.next_current:
    inc rbx
    jmp .current
.old_begin:
    imul rax,r15,24
    mov rdx,[r12+rax+{sframes}]
    test rdx,rdx
    jz .check
    dec rdx
    add rdx,[r12+{jbase}]
    xor ebx,ebx
.old:
    cmp rbx,[rdx]
    jae .check
    imul rax,rbx,24
    mov rdi,[rdx+rax+16]
    mov rsi,r15
    call __wbl_structural_is_result
    test eax,eax
    jnz .next_old
    inc r14
.next_old:
    inc rbx
    jmp .old
.check:
    cmp r14,{scap}
    ja __wbl_fail_96
.next_frame:
    jmp .frame
.done:
    RESTORE
    ret

__wbl_structural_enter:
    SAVE
    mov r12,[rbp-8]
    mov r14,[r12+{depth}]
    dec r14
    imul r14,r14,24
    lea r14,[r12+r14+{sframes}]
    ; Sentinel: a failed frame snapshot never owns the pre-existing topology.
    mov qword [r14],-1
    mov qword [r14+8],0
    mov qword [r14+16],0
    cmp qword [r12+{sbase}],0
    jne .gather
    mov qword [r14],0
    jmp .done
.gather:
    ; Gather distinct binding heads in descriptor-only scratch.
    xor ebx,ebx
    xor r15d,r15d
.edge:
    cmp r15,[r12+{sbase}]
    jae .measure
    imul rax,r15,24
    mov rdx,[r12+rax+{sedges}]
    xor ecx,ecx
.head_scan:
    cmp rcx,rbx
    jae .head_add
    cmp [r12+rcx*8+{splan}],rdx
    je .edge_next
    inc rcx
    jmp .head_scan
.head_add:
    mov [r12+rbx*8+{splan}],rdx
    inc rbx
.edge_next:
    inc r15
    jmp .edge
.measure:
    mov r13,[r12+{cursor}]
    mov r15,[r12+{sbase}]
    imul r15,r15,24
    mov rax,rbx
    shl rax,6
    add r15,rax
    add r15,16
    add r15,r13
    add r15,15
    and r15,-16
    cmp r15,{journalCapacity}
    ja __wbl_fail_96
    mov rdi,r15
    call __wbl_paer_reserve_journal
    mov rax,r13
    inc rax
    push rax
    push r14
    add r13,[r12+{jbase}]
    mov rax,[r12+{sbase}]
    mov [r13],rax
    mov [r13+8],rbx
    lea rdi,[r13+16]
    lea rsi,[r12+{sedges}]
    imul rcx,rax,24
    call __wbl_paer_copy_memory
    mov rax,[r12+{sbase}]
    imul rax,rax,24
    lea r14,[r13+rax+16]
    xor r13d,r13d
.head:
    cmp r13,rbx
    jae .publish
    mov rsi,[r12+r13*8+{splan}]
    lea rax,[rel structural_empty_anchor]
    cmp [rsi],rax
    jne __wbl_fail_96
    cmp qword [rsi+8],0
    jne __wbl_fail_96
    mov [r14],rsi
    lea rdi,[r14+8]
    mov ecx,40
    call __wbl_paer_copy_memory
    mov rax,[r14+40]
    mov rax,[rax+32]
    and eax,256
    mov [r14+48],rax
    mov qword [r14+56],0
    add r14,64
    inc r13
    jmp .head
.publish:
    pop r14
    pop rax
    mov [r14],rax
    mov [r12+{cursor}],r15
    cmp r15,[r12+{peak}]
    jbe .done
    mov [r12+{peak}],r15
.done:
    RESTORE
    ret

__wbl_structural_begin_exit:
    SAVE
    mov r12,[rbp-8]
    call __wbl_structural_clear_index
    mov [r12+{sbase}+104],rdi
    mov [r12+{sbase}+112],rsi
    mov qword [r12+{sbase}+72],0
    mov qword [r12+{sbase}+48],0
    mov rax,[r12+{depth}]
    dec rax
    imul rax,rax,24
    cmp qword [r12+rax+{sframes}],-1
    je .done
    cmp qword [r12+rax+{sframes}],0
    jne .active
    cmp qword [r12+{sbase}],0
    je .done
.active:
    call __wbl_structural_next_epoch
    mov qword [r12+{sbase}+8],1
    mov qword [r12+{sbase}+72],1
.done:
    RESTORE
    ret

__wbl_structural_restore_notice:
    push rax
    mov rax,[rbp-8]
    cmp qword [rax+{sbase}+72],0
    pop rax
    jne __wbl_structural_notice
    jmp __wbl_display_mutated

; Exact explicit result membership supplied by PAER exit. Descriptor identity,
; rather than a source spelling or guessed payload meaning, owns the decision.
__wbl_structural_exit_result:
    SAVE
    mov r12,[rbp-8]
    mov rcx,[r12+{sbase}+104]
    mov rdx,[r12+{sbase}+112]
    xor eax,eax
.next:
    test rcx,rcx
    jz .done
    dec rcx
    cmp [rdx+rcx*8],rdi
    jne .next
    mov eax,1
.done:
    mov [rsp+104],rax
    RESTORE
    ret

__wbl_structural_finish_exit:
    SAVE
    mov r12,[rbp-8]
    cmp qword [r12+{sbase}+72],0
    je .done
    mov rax,[r12+{depth}]
    dec rax
    imul rax,rax,24
    mov r13,[r12+rax+{sframes}]
    test r13,r13
    jz .snapshot_ready
    dec r13
    add r13,[r12+{jbase}]
.snapshot_ready:
    xor r14d,r14d
    xor r15d,r15d
.current:
    cmp r14,[r12+{sbase}]
    jae .old_begin
    imul rbx,r14,24
    lea rbx,[r12+rbx+{sedges}]
    mov rdi,[rbx]
    call __wbl_structural_exit_result
    test eax,eax
    jnz .keep_current
    ; Leave an identical old edge intact: no temporary disconnect or spurious
    ; restoration event is required for an unchanged relationship.
    test r13,r13
    jz .remove
    xor ecx,ecx
.same_old:
    cmp rcx,[r13]
    jae .remove
    imul rax,rcx,24
    lea rdx,[r13+rax+16]
    mov rax,[rbx]
    cmp [rdx],rax
    jne .old_next
    mov rax,[rbx+8]
    cmp [rdx+8],rax
    jne .old_next
    mov rax,[rbx+16]
    cmp [rdx+16],rax
    je .current_next
.old_next:
    inc rcx
    jmp .same_old
.remove:
    mov rdi,[rbx+8]
    mov rax,[rbx+16]
    cmp [rdi+24],rax
    jne .remove_right
    mov qword [rdi+24],0
    call __wbl_structural_notice
.remove_right:
    mov rdi,[rbx+16]
    mov rax,[rbx+8]
    cmp [rdi+16],rax
    jne .remove_head_notice
    mov qword [rdi+16],0
    call __wbl_structural_notice
.remove_head_notice:
    mov rdi,[rbx]
    call __wbl_structural_notice
    jmp .current_next
.keep_current:
    cmp r15,{scap}
    jae __wbl_fail_96
    imul rax,r15,24
    lea rdi,[r12+rax+{smerge}]
    mov rsi,rbx
    mov ecx,24
    call __wbl_paer_copy_memory
    inc r15
.current_next:
    inc r14
    jmp .current
.old_begin:
    test r13,r13
    jz .merge
    xor r14d,r14d
.old:
    cmp r14,[r13]
    jae .heads_begin
    imul rbx,r14,24
    lea rbx,[r13+rbx+16]
    mov rdi,[rbx]
    call __wbl_structural_exit_result
    test eax,eax
    jnz .next_old
    cmp r15,{scap}
    jae __wbl_fail_96
    imul rax,r15,24
    lea rdi,[r12+rax+{smerge}]
    mov rsi,rbx
    mov ecx,24
    call __wbl_paer_copy_memory
    inc r15
    mov rdi,[rbx+8]
    mov rax,[rbx+16]
    cmp [rdi+24],rax
    je .old_right
    cmp qword [rdi+24],0
    jne __wbl_fail_96
    mov [rdi+24],rax
    call __wbl_structural_notice
    mov rdi,[rbx]
    call __wbl_structural_notice
.old_right:
    mov rdi,[rbx+16]
    mov rax,[rbx+8]
    cmp [rdi+16],rax
    je .next_old
    cmp qword [rdi+16],0
    jne __wbl_fail_96
    mov [rdi+16],rax
    call __wbl_structural_notice
.next_old:
    inc r14
    jmp .old
.heads_begin:
    mov rax,[r13]
    imul rax,rax,24
    lea rbx,[r13+rax+16]
    xor r14d,r14d
.head:
    cmp r14,[r13+8]
    jae .merge
    mov rdi,[rbx]
    call __wbl_structural_exit_result
    test eax,eax
    jnz .next_head
    ; Restore the zero-byte head itself; operand payloads are absent here.
    mov rdi,[rbx]
    lea rsi,[rbx+8]
    mov ecx,40
    call __wbl_paer_equal_memory
    test eax,eax
    jnz .head_policy
    mov rdi,[rbx]
    call __wbl_structural_notice
    mov rdi,[rbx]
    lea rsi,[rbx+8]
    mov ecx,40
    call __wbl_paer_copy_memory
.head_policy:
    mov rax,[rbx+40]
    mov rdx,[rax+32]
    and edx,256
    cmp rdx,[rbx+48]
    je .next_head
    and qword [rax+32],-257
    mov rdx,[rbx+48]
    or [rax+32],rdx
    mov rdi,[rbx]
    call __wbl_structural_notice
.next_head:
    add rbx,64
    inc r14
    jmp .head
.merge:
    mov [r12+{sbase}],r15
    lea rdi,[r12+{sedges}]
    lea rsi,[r12+{smerge}]
    imul rcx,r15,24
    call __wbl_paer_copy_memory
    ; Expand suffix observers only after the full reciprocal topology is back.
    ; Deferred queue entries added by this walk are deduplicated.
    mov qword [r12+{sbase}+72],0
    xor r14d,r14d
.prefix_notice:
    cmp r14,[r12+{sbase}+48]
    jae .publish
    mov rdi,[r12+r14*8+{snotices}]
    call __wbl_structural_notice_prefix
    inc r14
    jmp .prefix_notice
.publish:
    call __wbl_structural_publish
    mov qword [r12+{sbase}+72],0
.done:
    RESTORE
    ret
`)
}
