package linuxhosted

func (g *generator) emitStructuralMutation() {
	g.structuralAssembly(`
; Per-operation descriptor identity set. Epoch stamps avoid clearing the table
; for ordinary calls. Only metadata is touched; wrap clears stamps explicitly.
__wbl_structural_visit:
    SAVE
    mov r12,[rbp-8]
    mov rax,rdi
    shr rax,3
    mov rcx,rdi
    shr rcx,17
    xor rax,rcx
    and eax,16383
    mov r8,[r12+{sbase}+144]
    mov ecx,16384
.probe:
    mov rdx,rax
    shl rdx,4
    lea rdx,[r12+rdx+{svisited}]
    cmp [rdx+8],r8
    jne .empty
    cmp [rdx],rdi
    je __wbl_fail_96
    inc rax
    and eax,16383
    dec rcx
    jnz .probe
    jmp __wbl_fail_96
.empty:
    mov [rdx],rdi
    mov [rdx+8],r8
    RESTORE
    ret

__wbl_structural_next_epoch:
    SAVE
    mov r12,[rbp-8]
    inc qword [r12+{sbase}+144]
    jnz .done
    lea rdi,[r12+{svisited}+8]
    mov ecx,16384
.clear:
    mov qword [rdi],0
    add rdi,16
    dec rcx
    jnz .clear
    mov qword [r12+{sbase}+144],1
.done:
    RESTORE
    ret

; Notification keys are Display addresses; completed-prefix keys are descriptor
; addresses. These are distinct managed objects. Epochs separate phases.
; 0=new,1=known,2=full (bounded exact queue fallback).
__wbl_structural_mark:
    SAVE
    mov r12,[rbp-8]
    mov rax,rdi
    shr rax,3
    mov rcx,rdi
    shr rcx,17
    xor rax,rcx
    and eax,16383
    mov r8,[r12+{sbase}+144]
    mov ecx,16384
.probe:
    mov rdx,rax
    shl rdx,4
    lea rdx,[r12+rdx+{svisited}]
    cmp [rdx+8],r8
    jne .new
    cmp [rdx],rdi
    je .known
    inc rax
    and eax,16383
    dec rcx
    jnz .probe
    mov eax,2
    jmp .done
.new:
    mov [rdx],rdi
    mov [rdx+8],r8
    xor eax,eax
    jmp .done
.known:
    mov eax,1
.done:
    mov [rsp+104],rax
    RESTORE
    ret

; Existing allocator-owned continuations share their owner's Display identity.
; Cross-owner edges require the explicit physical-binding ownership ledger.
__wbl_structural_edge_owned:
    SAVE
    mov rax,[rdi+32]
    cmp [rsi+32],rax
    je .done
    xor edx,edx
    call __wbl_structural_index_lookup
    test rax,rax
    jz __wbl_fail_96
    cmp [rax+16],rsi
    jne __wbl_fail_96
.done:
    RESTORE
    ret

; Replacing an ordinary destination may release only its own storage, never
; an unregistered foreign relationship. Active binding heads use the ledger.
__wbl_structural_destination_owned:
    SAVE
    mov r13,rdi
    mov r14,[r13+32]
    xor r15d,r15d
.node:
    inc r15
    cmp r15,{chainLimit}
    ja __wbl_fail_96
    mov rdi,r13
    call __wbl_structural_node
    mov rdi,[r13]
    mov rsi,[r13+8]
    test rdi,rdi
    jnz .private
    lea rdi,[r13+8]
    mov esi,8
.private:
    call __wbl_paer_guard_private_range
    cmp [r13+32],r14
    jne __wbl_fail_96
    mov rax,[r13+24]
    test rax,rax
    jz .done
    cmp qword [r13],0
    je __wbl_fail_96
    mov rdi,rax
    call __wbl_structural_node
    mov rax,[r13+24]
    cmp [rax+16],r13
    jne __wbl_fail_96
    mov r13,rax
    jmp .node
.done:
    RESTORE
    ret

; A prospective link-field write must not alias any independently owned payload.
; Inspect only address ranges. The replaceable destination's old value is exempt;
; operands cannot be the destination and their overlap was separately rejected.
; rdi=metadata address,rsi=length,r8=replaceable owner (or 0),
; r9=owner whose structural change may escape a call.
__wbl_structural_field_alias_guard:
    SAVE
    mov r12,[rbp-8]
    call __wbl_structural_saved_field_guard
    cmp qword [r12+{sbase}+128],1
    je .done
    mov r13,rdi
    mov r14,rsi
    xor r15d,r15d
.owner:
    mov rax,r15
    call __wbl_paer_owner_at
    test rdi,rdi
    jz .done
    ; The existing range helper clobbers r8-r10. Keep the excluded owner in
    ; SAVE's original-r8 slot across the complete census traversal.
    cmp rdi,[rsp+56]
    je .next
    mov rsi,r13
    mov rdx,r14
    call __wbl_paer_range_hits
    test eax,eax
    jnz __wbl_fail_96
.next:
    inc r15
    jmp .owner
.done:
    RESTORE
    ret
__wbl_structural_check_fields:
    SAVE
    mov r12,[rbp-8]
    mov r13,[r12+{sbase}+16]
    mov r8,r13
    mov r9,r13
    mov rdi,r13
    mov esi,32
    call __wbl_structural_field_alias_guard
    mov rdi,[r13+32]
    test qword [rdi+32],256
    jnz .new_edges
    add rdi,32
    mov esi,8
    call __wbl_structural_field_alias_guard
.new_edges:
    xor r14d,r14d
.new:
    cmp r14,[r12+{sbase}+40]
    jae .old_edges
    imul r15,r14,24
    lea r15,[r12+r15+{splan}]
    call .fields
    inc r14
    jmp .new
.old_edges:
    xor r14d,r14d
.old:
    cmp r14,[r12+{sbase}]
    jae .done
    imul r15,r14,24
    lea r15,[r12+r15+{sedges}]
    cmp [r15],r13
    jne .old_next
    call .fields
.old_next:
    inc r14
    jmp .old
.fields:
    mov rdi,[r15+8]
    add rdi,24
    mov esi,8
    call __wbl_structural_field_alias_guard
    mov rdi,[r15+16]
    add rdi,16
    mov esi,8
    call __wbl_structural_field_alias_guard
    ret
.done:
    RESTORE
    ret

; A non-result before-image must not later overwrite a retained link field.
; Range comparisons include the saved descriptor and its saved payload range.
__wbl_structural_saved_field_guard:
    SAVE
    mov r12,[rbp-8]
    mov r13,rdi
    mov r14,rsi
    add r14,r13
    jc __wbl_fail_96
    mov r15,r9
    mov rbx,[r12+{depth}]
.frame:
    test rbx,rbx
    jz .done
    dec rbx
    mov rdi,r15
    mov rsi,rbx
    call __wbl_structural_is_result
    test eax,eax
    jz .done
    mov r8,[r12+rbx*8+{marks}]
.record:
    lea rax,[rbx+1]
    cmp rax,[r12+{depth}]
    jb .outer
    mov rcx,[r12+{count}]
    jmp .end
.outer:
    mov rcx,[r12+rax*8+{marks}]
.end:
    cmp r8,rcx
    jae .frame
    mov r11,r8
    shl r11,6
    lea r11,[r12+r11+{records}]
    mov rdi,[r11]
    mov rsi,rbx
    call __wbl_structural_is_result
    test eax,eax
    jnz .next_record
    mov r10,[r11+48]
.node:
    cmp r10,[r11+56]
    jae .next_record
    mov r9,[r12+{jbase}]
    add r9,r10
    mov rax,[r9]
    lea rcx,[rax+40]
    call .overlap
    mov rax,[r9+8]
    mov rcx,[r9+48]
    test rax,rax
    jnz .payload
    mov rax,[r9]
    add rax,8
    mov ecx,8
.payload:
    add rcx,rax
    jc __wbl_fail_96
    call .overlap
    add r10,[r9+48]
    add r10,95
    and r10,-16
    jmp .node
.overlap:
    cmp r13,rcx
    jae .no
    cmp rax,r14
    jb __wbl_fail_96
.no:
    ret
.next_record:
    inc r8
    jmp .record
.done:
    RESTORE
    ret

; Pending before-images matter as well as current aliases. Never let generic
; PAER copy-detach a retained structural result to resolve an older overlap.
; rdi=new head, rsi=operand node. Relevant frames end at the first common
; non-result boundary, where this relationship is restored instead of escaping.
__wbl_structural_saved_alias_closure:
    SAVE
    mov r12,[rbp-8]
    mov r13,rdi
    mov r14,rsi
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
    mov rbx,[r12+r15*8+{marks}]
.record:
    mov rax,r15
    inc rax
    cmp rax,[r12+{depth}]
    jb .outer_end
    mov rcx,[r12+{count}]
    jmp .end_ready
.outer_end:
    mov rcx,[r12+rax*8+{marks}]
.end_ready:
    cmp rbx,rcx
    jae .frame
    mov rax,rbx
    shl rax,6
    lea r11,[r12+rax+{records}]
    mov rdi,[r11]
    mov rsi,r15
    call __wbl_structural_is_result
    test eax,eax
    jnz .next_record
    mov r10,[r11+48]
.node:
    cmp r10,[r11+56]
    jae .next_record
    mov r9,[r12+{jbase}]
    add r9,r10
    cmp [r9],r14
    je __wbl_fail_96
    ; Descriptor restoration always matters. A disjoint descriptor's unchanged
    ; old payload does not force copy-detachment of a retained physical value.
    test qword [r9+72],1
    jz .advance
    mov rsi,[r9+8]
    mov rdx,[r9+48]
    test rsi,rsi
    jnz .old_range
    mov rsi,[r9]
    add rsi,8
    mov edx,8
.old_range:
    mov rax,[r14]
    mov rcx,[r14+8]
    test rax,rax
    jnz .new_range
    lea rax,[r14+8]
    mov ecx,8
.new_range:
    add rcx,rax
    jc __wbl_fail_96
    cmp rsi,rcx
    jae .advance
    add rsi,rdx
    jc __wbl_fail_96
    cmp rax,rsi
    jb __wbl_fail_96
.advance:
    add r10,[r9+48]
    add r10,95
    and r10,-16
    jmp .node
.next_record:
    inc rbx
    jmp .record
.done:
    RESTORE
    ret

; Notify suffix-view owners to the left of a changed Right Link. During PAER
; restoration the topology can temporarily mix before/after images: defer this
; walk until the final reciprocal graph has been restored.
__wbl_structural_notice_prefix:
    SAVE
    mov r12,[rbp-8]
    mov r13,rdi
    cmp qword [r12+{sbase}+72],0
    jne .one
    xor r14d,r14d
.next:
    test r13,r13
    jz .done
    inc r14
    cmp r14,{chainLimit}
    ja __wbl_fail_96
    mov rdi,r13
    call __wbl_structural_mark
    cmp eax,1
    je .done
    call __wbl_structural_notice
    mov r13,[r13+16]
    jmp .next
.one:
    call __wbl_structural_notice
.done:
    RESTORE
    ret

; Compare return membership of every owner in the current linked component,
; including physical aliases. This is a structural/ownership check only.
__wbl_structural_validate_write:
    SAVE
    mov r12,[rbp-8]
    cmp qword [r12+{sbase}],0
    je .done
    cmp qword [r12+{sbase}+8],0
    je .ordinary
    cmp qword [r12+88],0
    jne __wbl_fail_96
    jmp .done
.ordinary:
    mov r13,rdi
    cmp qword [r13+32],0
    je .done
    ; Whole-value replacement changes identity metadata and dissolves physical
    ; bindings. It does not write the old payload through independent aliases.
    ; Bounded in-place writers validate their actual spans separately.
    mov r14,r13
    xor r15d,r15d
.left:
    inc r15
    cmp r15,{chainLimit}
    ja __wbl_fail_96
    mov rax,[r14+16]
    test rax,rax
    jz .root
    mov r14,rax
    jmp .left
.root:
    lea rax,[rel structural_empty_anchor]
    cmp [r14],rax
    jne .done
    xor r15d,r15d
.node:
    inc r15
    cmp r15,{chainLimit}
    ja __wbl_fail_96
    mov rdi,r14
    call __wbl_structural_node
    mov rdi,r13
    mov rsi,rax
    call __wbl_structural_same_returns
    mov r14,[r14+24]
    test r14,r14
    jnz .node
.done:
    RESTORE
    ret

; An indirect alias can change a linked value without belonging to its physical
; chain. Apply the same PAER closure to that writer BEFORE ordinary journaling
; could later copy-detach a retained head to resolve the conflict.
__wbl_structural_alias_write_guard:
    SAVE
    sub rsp,16
    mov r12,[rbp-8]
    mov r13,rdi
    xor r14d,r14d
.root:
    cmp r14,[r12+{sbase}+64]
    jae .done
    mov r15,[r12+r14*8+{sheads}]
    mov rbx,r15
    mov qword [rsp],0
.node:
    inc qword [rsp]
    cmp qword [rsp],{chainLimit}
    ja __wbl_fail_96
    mov rsi,[rbx]
    test rsi,rsi
    jnz .external
    lea rsi,[rbx+8]
    mov edx,8
    jmp .hit
.external:
    mov rdx,[rbx+8]
.hit:
    mov rdi,r13
    call __wbl_paer_range_hits
    test eax,eax
    jnz .component
    mov rbx,[rbx+24]
    test rbx,rbx
    jnz .node
    jmp .next
.component:
    mov rdi,r13
    mov rsi,r15
    call __wbl_structural_validate_component
.next:
    inc r14
    jmp .root
.done:
    add rsp,16
    RESTORE
    ret

; rdi=writer identity, rsi=physical root. Read only descriptor topology and
; ownership/range metadata; never inspect an operand's payload contents.
__wbl_structural_validate_component:
    SAVE
    mov r13,rdi
    mov r14,rsi
    xor r15d,r15d
.node:
    inc r15
    cmp r15,{chainLimit}
    ja __wbl_fail_96
    mov rdi,r14
    call __wbl_structural_node
    mov rdi,r13
    mov rsi,rax
    call __wbl_structural_same_returns
    mov rdi,r13
    mov rsi,r14
    call __wbl_structural_saved_alias_closure
    mov r14,[r14+24]
    test r14,r14
    jnz .node
.done:
    RESTORE
    ret

; A currently active head owns no payload. Its complete local state and edges
; are in the frame metadata snapshot (or its creation's ordinary before-image).
; Payload aliases are enlisted separately by the existing owned-write barrier.
__wbl_structural_metadata_only:
    SAVE
    mov r12,[rbp-8]
    xor eax,eax
    lea rcx,[rel structural_empty_anchor]
    cmp [rdi],rcx
    jne .done
    cmp qword [rdi+8],0
    jne .done
    xor ecx,ecx
.edge:
    cmp rcx,[r12+{sbase}]
    jae .done
    imul rdx,rcx,24
    cmp [r12+rdx+{sedges}],rdi
    je .yes
    inc rcx
    jmp .edge
.yes:
    mov eax,1
.done:
    mov [rsp+104],rax
    RESTORE
    ret

; rdi=reference owner, rsi=node. Payload addresses/extents are compared, not
; payload contents. Outside aliases cannot trigger copy-detachment of a returned
; structural group behind the developer's back.
__wbl_structural_alias_closure:
    SAVE
    mov r12,[rbp-8]
    cmp qword [r12+{sbase}+128],1
    je .done
    mov r13,rdi
    mov r15,rsi
    xor r14d,r14d
.owner:
    mov rax,r14
    call __wbl_paer_owner_at
    test rdi,rdi
    jz .done
    mov rbx,rdi
    mov rsi,[r15]
    mov rdx,[r15+8]
    test rsi,rsi
    jnz .range
    lea rsi,[r15+8]
    mov edx,8
.range:
    call __wbl_paer_range_hits
    test eax,eax
    jz .next
    mov rdi,r13
    mov rsi,rbx
    call __wbl_structural_same_returns
.next:
    inc r14
    jmp .owner
.done:
    RESTORE
    ret

; Restore events belong to each affected variable, including a child owner
; restored through another owner's linked before-image. Do not roll history back.
__wbl_structural_node_restore_notice:
    SAVE
    mov r12,[rbp-8]
    cmp qword [r12+{sbase}+72],0
    je .done
    mov r13,rdi
    mov rdi,[r13]
    lea rsi,[r13+8]
    mov ecx,40
    call __wbl_paer_equal_memory
    test eax,eax
    jz .changed
    mov rax,[r13+40]
    test rax,rax
    jz .payload
    mov rax,[rax+32]
    and eax,256
    cmp rax,[r13+64]
    jne .changed
.payload:
    mov rcx,[r13+48]
    test rcx,rcx
    jz .done
    mov rdi,[r13+8]
    lea rsi,[r13+80]
    call __wbl_paer_equal_memory
    test eax,eax
    jnz .done
.changed:
    mov rdi,r13
    call __wbl_structural_payload_changed
    test eax,eax
    jz .owner_notice
    cmp qword [r12+{sbase}+128],1
    je .owner_notice
    xor r14d,r14d
.alias:
    mov rax,r14
    call __wbl_paer_owner_at
    test rdi,rdi
    jz .owner_notice
    mov r15,rdi
    mov rsi,[r13+8]
    mov rdx,[r13+48]
    test rsi,rsi
    jnz .alias_range
    mov rsi,[r13]
    add rsi,8
    mov edx,8
.alias_range:
    call __wbl_paer_range_hits
    test eax,eax
    jz .alias_next
    mov rdi,r15
    call __wbl_structural_notice
.alias_next:
    inc r14
    jmp .alias
.owner_notice:
    mov rax,[r13+40]
    test rax,rax
    jz .done
    mov rdi,[rax]
    call __wbl_structural_notice
.done:
    RESTORE
    ret

; Whole-value replacement removes bindings borrowing the replaced variable and
; their ancestor bindings. Owned operand payloads/continuation chains and
; unaffected nested bindings remain intact. No caller-visible payload is copied.
__wbl_structural_dissolve:
    SAVE
    mov r12,[rbp-8]
    cmp qword [r12+{sbase}],0
    je .done
    cmp qword [r12+{sbase}+8],0
    je .start
    cmp qword [r12+{sbase}+72],0
    je .done
.start:
    call __wbl_structural_clear_index
    mov r13,rdi
    cmp qword [r13+32],0
    je .done
    mov rdi,[r13+32]
    mov r13,[rdi]
    xor r15d,r15d
    mov qword [r12+{sbase}+120],0
.scan_owner:
    xor r14d,r14d
.seed:
    cmp r14,[r12+{sbase}]
    jae .propagate
    imul rbx,r14,24
    lea rbx,[r12+rbx+{sedges}]
    cmp [rbx],r13
    je .add
    mov rax,[rbx+8]
    mov rax,[rax+32]
    cmp [rax],r13
    je .add
    mov rax,[rbx+16]
    mov rax,[rax+32]
    cmp [rax],r13
    jne .seed_next
.add:
    mov rdx,[rbx]
    xor ecx,ecx
.add_scan:
    cmp rcx,r15
    jae .append
    cmp [r12+rcx*8+{splan}],rdx
    je .seed_next
    inc rcx
    jmp .add_scan
.append:
    cmp r15,{scap}
    jae __wbl_fail_96
    mov [r12+r15*8+{splan}],rdx
    inc r15
.seed_next:
    inc r14
    jmp .seed
.propagate:
    mov rax,[r12+{sbase}+120]
    cmp rax,r15
    jae .validate
    mov r13,[r12+rax*8+{splan}]
    inc qword [r12+{sbase}+120]
    jmp .scan_owner
.validate:
    test r15,r15
    jz .done
    ; Validation already performed at first touch; cleanup can also enter here.
    cmp qword [r12+{restoring}],0
    jne .remove_begin
    mov rdi,[rsp+64]
    call __wbl_structural_validate_write
.remove_begin:
    cmp qword [r12+{restoring}],0
    jne .remove_ready
    xor r14d,r14d
.field_head:
    cmp r14,r15
    jae .remove_ready
    mov r9,[r12+r14*8+{splan}]
    xor ebx,ebx
.field_edge:
    cmp rbx,[r12+{sbase}]
    jae .field_next
    imul r13,rbx,24
    lea r13,[r12+r13+{sedges}]
    cmp [r13],r9
    jne .field_skip
    xor r8d,r8d
    mov rdi,[r13+8]
    add rdi,24
    mov esi,8
    call __wbl_structural_field_alias_guard
    mov rdi,[r13+16]
    add rdi,16
    mov esi,8
    call __wbl_structural_field_alias_guard
.field_skip:
    inc rbx
    jmp .field_edge
.field_next:
    inc r14
    jmp .field_head
.remove_ready:
    cmp qword [r12+{sbase}+72],0
    jne .restoring
    mov qword [r12+{sbase}+8],1
    mov qword [r12+{sbase}+48],0
    call __wbl_structural_next_epoch
.restoring:
    xor r14d,r14d
.remove:
    cmp r14,r15
    jae .publish
    mov rdi,[r12+r14*8+{splan}]
    call __wbl_structural_remove_head
    inc r14
    jmp .remove
.publish:
    cmp qword [r12+{sbase}+72],0
    jne .done
    call __wbl_structural_publish
.done:
    RESTORE
    ret

; Explicit destruction of a private expression head after its last use.
__wbl_structural_drop_value:
    SAVE
    call __wbl_release_descriptor_current
    call __wbl_extent_clear
    RESTORE
    ret

; An active zero-byte head is already present in the frame metadata snapshot.
; An ordinary destination needs the existing full backup of ITS old value.
__wbl_structural_prepare_head:
    SAVE
    mov r12,[rbp-8]
    xor ecx,ecx
.edge:
    cmp rcx,[r12+{sbase}]
    jae .ordinary
    imul rax,rcx,24
    cmp [r12+rax+{sedges}],rdi
    je .done
    inc rcx
    jmp .edge
.ordinary:
    call __wbl_paer_touch
.done:
    RESTORE
    ret

; Cache maximal physical roots only: nested heads share the same chain. The
; deferred queue is complete before this runs; changing its transient mark
; epoch cannot invalidate already queued Display entries.
__wbl_structural_cache_roots:
    SAVE
    mov r12,[rbp-8]
    call __wbl_structural_next_epoch
    mov qword [r12+{sbase}+64],0
    xor r13d,r13d
.edge:
    cmp r13,[r12+{sbase}]
    jae .done
    imul rax,r13,24
    mov rdi,[r12+rax+{sedges}]
    cmp qword [rdi+16],0
    jne .next
    call __wbl_structural_mark
    cmp eax,1
    je .next
    mov rax,[r12+{sbase}+64]
    cmp rax,{scap}
    jae __wbl_fail_96
    mov [r12+rax*8+{sheads}],rdi
    inc qword [r12+{sbase}+64]
.next:
    inc r13
    jmp .edge
.done:
    RESTORE
    ret

; Direct memory writes may update inline payload bits, never a live structural
; descriptor's address/extent/links/Display. Structured operations own unlinking.
__wbl_structural_raw_guard:
    SAVE
    mov r12,[rbp-8]
    cmp qword [r12+{sbase}],0
    je .done
    test rsi,rsi
    jz .done
    mov r13,rdi
    mov r14,rsi
    add r14,r13
    jc __wbl_fail_96
    lea rax,[r12+{managedPayloads}]
    cmp r13,rax
    jb .scan
    lea rax,[r12+{managedEnd}]
    cmp r14,rax
    jbe .done
.scan:
    xor r15d,r15d
.binding:
    cmp r15,[r12+{sbase}+64]
    jae .done
    mov rbx,[r12+r15*8+{sheads}]
    xor r10d,r10d
.node:
    test rbx,rbx
    jz .next
    inc r10
    cmp r10,{chainLimit}
    ja __wbl_fail_96
    lea rax,[rbx+40]
    cmp r13,rax
    jae .advance
    cmp r14,rbx
    jbe .advance
    cmp qword [rbx],0
    jne __wbl_fail_96
    lea rax,[rbx+8]
    cmp r13,rax
    jb __wbl_fail_96
    add rax,8
    cmp r14,rax
    ja __wbl_fail_96
.advance:
    mov rbx,[rbx+24]
    jmp .node
.next:
    inc r15
    jmp .binding
.done:
    RESTORE
    ret

; Validate EVERY destination span before a structured copy/zero/word operation
; starts. A payload alias is not permission to overwrite structural metadata.
; rdi=descriptor, rsi=logical offset, rdx=length. No payload reads or writes.
__wbl_structural_guard_logical_write:
    SAVE
    mov r12,[rbp-8]
    test rdx,rdx
    jz .done
    cmp qword [r12+{sbase}],0
    je .done
    mov r13,rdi
    mov r14,rsi
    mov r15,rdx
    call __wbl_sizeof
    sub rax,r14
    jc __wbl_fail_96
    cmp r15,rax
    ja __wbl_fail_96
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
    call __wbl_structural_raw_guard
    call __wbl_structural_scope_range
    add r14,rcx
    sub r15,rcx
    jmp .span
.done:
    mov rdi,[rsp+64]
    mov rsi,[rsp+72]
    mov rdx,[rsp+80]
    call __wbl_structural_note_logical
    RESTORE
    ret
`)
}
