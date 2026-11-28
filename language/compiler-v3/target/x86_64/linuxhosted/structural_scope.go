package linuxhosted

// Snapshot enrollment is read-only. These barriers authorize actual writes;
// confusing the two rejects ordinary alias replacement at the caller boundary.
func (g *generator) emitStructuralScope() {
	g.structuralAssembly(`
 ; An external payload must not borrow mutable descriptor/Display metadata.
; Such a borrow would let a later ordinary replacement overwrite an operand's
; state without a qualified data-lifetime/observation contract. Inline nodes
; keep their own Size payload; independent external data aliases are permitted.
; Only address geometry is inspected. No payload content is read.
__wbl_structural_payload_metadata_guard:
    SAVE
    mov r12,[rbp-8]
    mov r13,rdi
    mov r14,rsi
    test r14,r14
    jz .done
    add r14,r13
    jc __wbl_fail_96
    lea rax,[r12+{managedDescs}]
    lea rcx,[r12+{managedPayloads}]
    call .overlap
    xor r15d,r15d
.owner:
    mov rax,r15
    call __wbl_paer_owner_at
    test rdi,rdi
    jz .done
    mov rax,rdi
    lea rcx,[rax+40]
    call .overlap
    mov rax,[rdi+32]
    test rax,rax
    jz .next
    lea rcx,[rax+56]
    call .overlap
.next:
    inc r15
    jmp .owner
.overlap:
    cmp r13,rcx
    jae .no
    cmp rax,r14
    jb __wbl_fail_96
.no:
    ret
.done:
    RESTORE
    ret

__wbl_structural_target_check:
    SAVE
    call __wbl_structural_node
    mov rax,[rdi+32]
    test qword [rax+32],2
    jnz __wbl_fail_96
    cmp qword [rdi+16],0
    jne __wbl_fail_96
    RESTORE
    ret

 ; Whole-value replacement writes descriptor fields as well as owned storage.
; Record those bounded writes before dissolution. Follow only this owner's
; allocator continuations, never the borrowed foreign physical operands.
__wbl_structural_replace_write:
    SAVE
    mov r12,[rbp-8]
    cmp qword [r12+{restoring}],0
    jne .done
    mov r13,rdi
    mov r14,[rdi+32]
    xor r15d,r15d
.node:
    inc r15
    cmp r15,{chainLimit}
    ja __wbl_fail_96
    mov rdi,r13
    mov esi,32
    cmp qword [r12+{sbase}+8],0
    jne .validated
    call __wbl_structural_scope_range
.validated:
    call __wbl_structural_note_range
    mov r13,[r13+24]
    test r13,r13
    jz .done
    cmp [r13+32],r14
    je .node
.done:
    RESTORE
    ret

__wbl_structural_note_inline:
    SAVE
    add rdi,8
    mov esi,8
    call __wbl_structural_note_range
    RESTORE
    ret

__wbl_structural_owned_write:
    SAVE
    test rdi,rdi
    jz .done
    cmp qword [rdi+32],0
    je .done
    mov r13,rdi
    call __wbl_sizeof
    mov rdx,rax
    xor esi,esi
    mov rdi,r13
    call __wbl_structural_guard_logical_write
.done:
    RESTORE
    ret

; rdi=physical address,rsi=count. All affected physical variable values must
; agree on result membership. At a common non-result boundary they are restored;
; ordinary result aliases outside the physical structure may use existing COW.
__wbl_structural_scope_range:
    SAVE
    sub rsp,80
    mov r12,[rbp-8]
    mov r13,rdi
    mov r14,rsi
    test r14,r14
    jz .done
    mov rax,r13
    add rax,r14
    jc __wbl_fail_96
    cmp qword [r12+{depth}],0
    je .done
    mov qword [rsp+8],0
.root:
    mov rax,[rsp+8]
    cmp rax,[r12+{sbase}+64]
    jae .done
    mov rbx,[r12+rax*8+{sheads}]
    mov rax,[r12+{depth}]
    mov [rsp],rax
.frame:
    cmp qword [rsp],0
    je .next_root
    dec qword [rsp]
    mov qword [rsp+16],0
    mov qword [rsp+48],0
    mov r15,rbx
.node:
    inc qword [rsp+48]
    cmp qword [rsp+48],{chainLimit}
    ja __wbl_fail_96
    mov rdi,r15
    call __wbl_structural_node
    cmp rax,r15
    jne .next_node
    mov rdi,rax
    mov rsi,r13
    mov rdx,r14
    call __wbl_paer_range_hits
    test eax,eax
    jz .next_node
    mov rsi,[rsp]
    call __wbl_structural_is_result
    test eax,eax
    jz .non_result
    or qword [rsp+16],2
    jmp .next_node
.non_result:
    or qword [rsp+16],1
.next_node:
    mov r15,[r15+24]
    test r15,r15
    jnz .node
    cmp qword [rsp+16],3
    je __wbl_fail_96
    cmp qword [rsp+16],2
    jne .next_root
    ; Retained physical nodes cannot be copy-detached. Every overlapping
    ; non-result current alias or pending before-image must be excluded.
    mov qword [rsp+56],0
.alias:
    mov rax,[rsp+56]
    call __wbl_paer_owner_at
    test rdi,rdi
    jz .records_begin
    mov rsi,r13
    mov rdx,r14
    call __wbl_paer_range_hits
    test eax,eax
    jz .alias_next
    mov rsi,[rsp]
    call __wbl_structural_is_result
    test eax,eax
    jz __wbl_fail_96
.alias_next:
    inc qword [rsp+56]
    jmp .alias
.records_begin:
    mov rax,[rsp]
    mov rax,[r12+rax*8+{marks}]
    mov [rsp+64],rax
.record:
    mov rax,[rsp]
    inc rax
    cmp rax,[r12+{depth}]
    jb .outer_end
    mov rcx,[r12+{count}]
    jmp .end_ready
.outer_end:
    mov rcx,[r12+rax*8+{marks}]
.end_ready:
    mov rax,[rsp+64]
    cmp rax,rcx
    jae .frame
    shl rax,6
    lea r15,[r12+rax+{records}]
    mov rdi,[r15]
    mov rsi,[rsp]
    call __wbl_structural_is_result
    test eax,eax
    jnz .record_next
    mov rax,[r15+48]
    mov [rsp+72],rax
.saved_node:
    mov rax,[rsp+72]
    cmp rax,[r15+56]
    jae .record_next
    mov r11,[r12+{jbase}]
    add r11,rax
    mov rax,[r11]
    mov ecx,40
    call .overlap
    mov rax,[r11+8]
    mov rcx,[r11+48]
    test rax,rax
    jnz .saved_range
    mov rax,[r11]
    add rax,8
    mov ecx,8
.saved_range:
    call .overlap
    mov rax,[r11+48]
    add rax,[rsp+72]
    add rax,95
    and rax,-16
    mov [rsp+72],rax
    jmp .saved_node
.overlap:
    test rcx,rcx
    jz .no
    add rcx,rax
    jc __wbl_fail_96
    cmp r13,rcx
    jae .no
    mov rdx,r13
    add rdx,r14
    cmp rax,rdx
    jb __wbl_fail_96
.no:
    ret
.record_next:
    inc qword [rsp+64]
    jmp .record
.next_root:
    inc qword [rsp+8]
    jmp .root
.done:
    add rsp,80
    RESTORE
    ret

; Metadata-only write history in the existing journal's reserved word. This
; lets linking reject unresolved dirty aliases without reading payload contents.
; Snapshot creation itself never marks a region dirty.
__wbl_structural_note_range:
    SAVE
    mov r12,[rbp-8]
    mov r13,rdi
    mov r14,rsi
    test r14,r14
    jz .done
    add r14,r13
    jc __wbl_fail_96
    xor r15d,r15d
.record:
    cmp r15,[r12+{count}]
    jae .done
    mov rax,r15
    shl rax,6
    lea rbx,[r12+rax+{records}]
    mov r10,[rbx+48]
.node:
    cmp r10,[rbx+56]
    jae .next
    mov r11,[r12+{jbase}]
    add r11,r10
    mov rax,[r11+8]
    mov rcx,[r11+48]
    test rax,rax
    jnz .payload
    mov rax,[r11]
    add rax,8
    mov ecx,8
.payload:
    call .hits
    test eax,eax
    jz .metadata
    or qword [r11+72],1
.metadata:
    mov rax,[r11]
    mov ecx,40
    call .hits
    test eax,eax
    jz .advance
    or qword [r11+72],2
.advance:
    add r10,[r11+48]
    add r10,95
    and r10,-16
    jmp .node
.hits:
    test rcx,rcx
    jz .no
    add rcx,rax
    jc __wbl_fail_96
    cmp r13,rcx
    jae .no
    cmp rax,r14
    jae .no
    mov eax,1
    ret
.no:
    xor eax,eax
    ret
.next:
    inc r15
    jmp .record
.done:
    RESTORE
    ret

; rdi=descriptor,rsi=offset,rdx=count. Called only after full validation.
__wbl_structural_note_logical:
    SAVE
    mov r13,rdi
    mov r14,rsi
    mov r15,rdx
.span:
    test r15,r15
    jz .done
    mov rdi,r13
    mov rsi,r14
    call __wbl_span_at
    mov r13,rbx
    mov r14,rsi
    cmp rcx,r15
    jbe .count
    mov rcx,r15
.count:
    mov rdi,rax
    mov rsi,rcx
    call __wbl_structural_note_range
    add r14,rcx
    sub r15,rcx
    jmp .span
.done:
    RESTORE
    ret

; rdi=journal node -> rax=whether restoring its old payload changes bytes.
; This is ordinary PAER restoration work, never linking/type interpretation.
__wbl_structural_payload_changed:
    SAVE
    mov r13,rdi
    mov rdi,[r13+8]
    mov rcx,[r13+48]
    test rdi,rdi
    jnz .external
    mov rdi,[r13]
    add rdi,8
    lea rsi,[r13+16]
    mov ecx,8
    jmp .compare
.external:
    lea rsi,[r13+80]
.compare:
    call __wbl_paer_equal_memory
    xor eax,1
    mov [rsp+104],rax
    RESTORE
    ret
`)
}
