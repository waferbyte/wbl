package linuxhosted

// Reserve pool CAPACITY, not payload copies, before entering a frame that may
// have to detach explicit returned aliases. Ordinary allocations cannot consume
// that contingency. Successful exit releases its own budget before detach;
// enclosing-frame budgets remain protected. Private legacy entry conservatively
// budgets the already registered owners because its return set is supplied late.
func (g *generator) emitReturnReservationRuntime() {
	g.strictAssembly(`
__wbl_paer_refresh_return_reserves:
    SAVE
    mov r12,[rbp-8]
    xor r14d,r14d
.frames:
    cmp r14,[r12+{depth}]
    jae .done
    cmp qword [r12+r14*8+{rcounts}],0
    je .next_frame
    mov rdi,r14
    call __wbl_paer_budget_frame
.next_frame:
    inc r14
    jmp .frames
.done:
    RESTORE
    ret

; rdi=frame index, with its explicit or private legacy return contract staged.
__wbl_paer_budget_frame:
    SAVE
    mov r12,[rbp-8]
    mov r11,rdi
    mov r13,[r12+r11*8+{rcounts}]
    mov r14,[r12+r11*8+{rpointers}]
    xor r15d,r15d
    xor ebx,ebx
.owner:
    cmp r13,-1
    je .legacy
    cmp rbx,r13
    jae .commit
    mov rdi,[r14+rbx*8]
    jmp .value
.legacy:
    mov rax,rbx
    call __wbl_paer_owner_at
    test rdi,rdi
    jz .commit
.value:
    cmp qword [rdi],0
    je .next
    ; A zero-local-byte view/structural head does not require a payload detach.
    ; Physical structural endpoint closure is checked by its own contract.
    cmp qword [rdi+8],0
    je .next
    mov rsi,r11
    call __wbl_paer_return_may_detach
    test eax,eax
    jz .next
    mov r8,rdi
    xor r9d,r9d
    xor r10d,r10d
.node:
    inc r10
    cmp r10,{chainLimit}
    ja __wbl_fail_96
    cmp qword [r8],0
    je .inline
    add r9,[r8+8]
    jc __wbl_fail_96
    jmp .advance
.inline:
    add r9,8
    jc __wbl_fail_96
.advance:
    mov r8,[r8+24]
    test r8,r8
    jnz .node
    add r9,4095
    jc __wbl_fail_96
    shr r9,12
    add r15,r9
    jc __wbl_fail_96
.next:
    inc rbx
    jmp .owner
.commit:
    mov rax,r15
    sub rax,[r12+r11*8+{returnReserveFrames}]
    jbe .done
    mov rdx,rax
    add rax,[r12+{returnReserve}]
    jc __wbl_fail_96
    add rax,[r12+{live}]
    jc __wbl_fail_96
    cmp rax,{blockCount}
    ja __wbl_fail_96
    mov [r12+r11*8+{returnReserveFrames}],r15
    add [r12+{returnReserve}],rdx
.done:
    RESTORE
    ret

; rdi=result descriptor,rsi=frame. Only a distinct non-result before-image can
; require a detachment. Geometry only: no source payload is read or copied.
__wbl_paer_return_may_detach:
    SAVE
    sub rsp,16
    mov r12,[rbp-8]
    mov [rsp+8],rsi
    mov r13,rdi
    mov r14,[r12+rsi*8+{marks}]
.record:
    cmp r14,[r12+{count}]
    jae .no
    mov rax,r14
    shl rax,6
    lea r11,[r12+rax+{records}]
    mov rax,[r11]
    cmp rax,r13
    je .next_record
    mov rdx,[rsp+8]
    mov rcx,[r12+rdx*8+{rcounts}]
    cmp rcx,-1
    je .nodes
    mov rdx,[r12+rdx*8+{rpointers}]
.member:
    test rcx,rcx
    jz .nodes
    dec rcx
    cmp [rdx+rcx*8],rax
    je .next_record
    jmp .member
.nodes:
    mov rbx,[r11+48]
    mov rax,[r11+56]
    mov [rsp],rax
.node:
    cmp rbx,[rsp]
    jae .next_record
    mov r11,[r12+{jbase}]
    add r11,rbx
    mov rsi,[r11+8]
    mov rdx,[r11+48]
    test rsi,rsi
    jnz .hits
    mov rsi,[r11]
    add rsi,8
    mov edx,8
.hits:
    mov rdi,r13
    call __wbl_paer_range_hits
    test eax,eax
    jnz .yes
    mov r11,[r12+{jbase}]
    add r11,rbx
    add rbx,[r11+48]
    add rbx,95
    and rbx,-16
    jmp .node
.next_record:
    inc r14
    jmp .record
.no:
    xor eax,eax
    jmp .done
.yes:
    mov eax,1
.done:
    add rsp,16
    mov [rsp+104],rax
    RESTORE
    ret
`)
}
