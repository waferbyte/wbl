package linuxhosted

import (
	"strconv"
	"strings"
	core "waferbyte/wbl/compiler-v3/ir"
)

// Sidecar allocation roles, not payload types or descriptor flags. Reference
// entries contain current-context Display Registry ordinals, never payload or
// source-descriptor addresses. The allocator remains the existing owned pool.
const (
	viewContextBytes      = 128 + MemoryBlockCount*8
	viewInlineReferences  = 240
	viewMaximumReferences = 16384
)

func (g *generator) usesViews() bool {
	if g.program == nil {
		return false
	}
	if g.viewChecked {
		return g.viewEnabled
	}
	g.viewChecked = true
	for _, m := range g.program.Modules {
		for _, b := range moduleBlocks(m) {
			for _, op := range b.Operations {
				if op.Kind == "ViewBind" {
					g.viewEnabled = true
					return true
				}
			}
		}
	}
	for _, f := range g.program.Functions {
		for _, b := range f.Blocks {
			for _, op := range b.Operations {
				if op.Kind == "ViewBind" {
					g.viewEnabled = true
					return true
				}
			}
		}
	}
	return false
}
func (g *generator) viewBase() int {
	if g.usesStructural() {
		return g.structuralBase() + structuralContextBytes
	}
	if g.profile == profileFreestanding {
		return ContextSmallJournalOffset + PAERJournalBytes
	}
	return ExecutionContextBytes
}
func (g *generator) viewAssembly(s string) {
	for k, v := range map[string]int{"vbase": g.viewBase(), "vtags": g.viewBase() + 128, "maxViewRefs": viewMaximumReferences, "inlineViewRefs": viewInlineReferences, "viewRegistryBytes": g.instance.registryCount * 56} {
		s = strings.ReplaceAll(s, "{"+k+"}", strconv.Itoa(v))
	}
	g.strictAssembly(s)
}
func (g *generator) emitViewBind(op *core.Operation) {
	g.emitNativeStackArrayReservation(len(op.Args) * 8)
	g.line("    sub rsp, %d", len(op.Args)*8)
	for n, ref := range op.Args {
		g.emitDescriptorAddress(ref)
		g.line("    mov [rsp + %d], rax", n*8)
	}
	g.emitDescriptorAddress(op.Target)
	g.line("    mov rdi, rax")
	g.line("    mov rsi, rsp")
	g.line("    mov rdx, %d", len(op.Args))
	g.line("    call __wbl_view_bind")
	g.line("    add rsp, %d", len(op.Args)*8)
}
func (g *generator) emitViewRuntime() {
	if !g.usesViews() {
		return
	}
	g.viewAssembly(`
; Existing allocator ABI returns descriptor/payload separately. Preserve all
; surrounding binding state; initialize the internal owned block completely.
__wbl_view_alloc:
    SAVE
    call __wbl_alloc_block
    mov [rax],rdx
    mov qword [rax+8],4096
    mov [rsp+104],rax
    mov [rsp+80],rdx
    RESTORE
    ret
; rdi=root -> rax=stable current-instance registry ordinal+1. Private/native
; activation storage has no retainable module identity and is rejected.
__wbl_view_identity:
    SAVE
    mov r12,[rbp-8]
    mov rax,[rdi+32]
    mov rdx,[r12+{instanceRegistry}]
    cmp rax,rdx
    jb __wbl_fail_96
    sub rax,rdx
    mov rcx,[rel wbl_display_registry_count]
    imul rcx,rcx,56
    cmp rax,rcx
    jae __wbl_fail_96
    xor edx,edx
    mov ecx,56
    div rcx
    test rdx,rdx
    jnz __wbl_fail_96
    mov rdx,[rdi+32]
    test qword [rdx+32],64
    jz __wbl_fail_96
    cmp [rdx],rdi
    jne __wbl_fail_96
    inc rax
    mov [rsp+104],rax
    RESTORE
    ret
; Logical identities resolve through the current registry on every access.
__wbl_view_resolve:
    test rdi,rdi
    jz __wbl_fail_96
    cmp rdi,[rel wbl_display_registry_count]
    ja __wbl_fail_96
    mov rax,rdi
    dec rax
    imul rax,rax,56
    mov rdx,[rbp-8]
    add rax,[rdx+{instanceRegistry}]
    mov rax,[rax]
    ret
; rdi=descriptor -> rax=control block or0. An exact pool slot's private role
; and owner ID authenticate the binding. No pointer bits or Display field stolen.
__wbl_view_find:
    SAVE
    call __wbl_module_alias_check
    mov r12,[rbp-8]
    mov rax,[rdi]
    lea rdx,[r12+{payloads}]
    sub rax,rdx
    cmp rax,{arenaBytes}
    jae .none
    test rax,4095
    jnz .none
    shr rax,12
    mov rdx,[r12+rax*8+{vtags}]
    lea rcx,[rax+1]
    cmp rdx,rcx
    jne .none
    cmp qword [r12+rax*8+{used}],1
    jne .none
    mov r13,[rdi]
    call __wbl_view_identity
    cmp [r13],rax
    jne __wbl_fail_96
    mov rdx,[r12+104]
    cmp [r13+8],rdx
    jne __wbl_fail_96
    cmp qword [rdi+8],0
    jne __wbl_fail_96
    cmp qword [rdi+16],0
    jne __wbl_fail_96
    cmp qword [rdi+24],0
    jne __wbl_fail_96
    cmp qword [r13+16],{maxViewRefs}
    ja __wbl_fail_96
    xor eax,eax
    cmp qword [r13+16],{inlineViewRefs}
    jbe .directory_checked
    mov rax,[r13+16]
    add rax,255
    shr rax,8
.directory_checked:
    cmp [r13+24],rax
    jne __wbl_fail_96
    mov rax,r13
    jmp .done
.none:
    xor eax,eax
.done:
    mov [rsp+104],rax
    RESTORE
    ret
; rdi=control,rsi=index ->rax=metadata entry(ID,prefix). O(1) directory lookup.
__wbl_view_entry:
    push r10
    cmp rsi,[rdi+16]
    jae __wbl_fail_96
    cmp qword [rdi+16],{inlineViewRefs}
    ja .indirect
    mov rax,rsi
    shl rax,4
    lea rax,[rdi+rax+256]
    pop r10
    ret
.indirect:
    mov rax,rsi
    shr rax,8
    mov rax,[rdi+rax*8+256]
    test rax,rax
    jz __wbl_fail_96
    dec rax
    cmp rax,{blockCount}
    jae __wbl_fail_96
    mov rdx,[rbp-8]
    cmp qword [rdx+rax*8+{used}],0
    je __wbl_fail_96
    lea rcx,[rdx+{payloads}]
    mov r10,rdi
    sub r10,rcx
    shr r10,12
    inc r10
    cmp [rdx+rax*8+{vtags}],r10
    jne __wbl_fail_96
    shl rax,12
    lea rax,[rdx+rax+{payloads}]
    mov rdx,rsi
    and edx,255
    shl rdx,4
    add rax,rdx
    pop r10
    ret
; Descriptor-only cycle preflight. Existing validated view graphs are acyclic;
; the proposal must not reach its target. Repeats are not cycles.
; rdi=source,rsi=target ID. rbx=bounded metadata depth.
__wbl_view_cycle:
    SAVE
    inc rbx
    cmp rbx,256
    ja __wbl_fail_96
    mov r13,rsi
    call __wbl_view_identity
    cmp rax,r13
    je __wbl_fail_96
    call __wbl_view_find
    test rax,rax
    jz .done
    mov r14,rax
    mov rax,[r12+{vbase}+40]
    cmp [r14+48],rax
    je .done
    mov [r14+48],rax
    xor r15d,r15d
.next:
    cmp r15,[r14+16]
    jae .done
    mov rdi,r14
    mov rsi,r15
    call __wbl_view_entry
    mov rdi,[rax]
    call __wbl_view_resolve
    mov rdi,rax
    mov rsi,r13
    call __wbl_view_cycle
    inc r15
    jmp .next
.done:
    RESTORE
    ret

__wbl_view_bind:
    SAVE
    mov r12,[rbp-8]
    cmp qword [r12+{vbase}+8],0
    jne __wbl_fail_96
    cmp rdx,{maxViewRefs}
    ja __wbl_fail_96
    mov r13,rdi
    mov r14,rsi
    mov r15,rdx
    cmp qword [r13+16],0
    jne __wbl_fail_96
    cmp qword [r13+24],0
    jne __wbl_fail_96
    mov rax,[r13+32]
    test qword [rax+32],2
    jnz __wbl_fail_96
    call __wbl_view_identity
    push rax
    inc qword [r12+{vbase}+40]
    jz __wbl_fail_96
    xor r10d,r10d
.preflight:
    cmp r10,r15
    jae .capacity
    mov rdi,[r14+r10*8]
    mov rsi,[rsp]
    mov ebx,1
    call __wbl_view_cycle
    inc r10
    jmp .preflight
.capacity:
    mov r10,1
    cmp r15,{inlineViewRefs}
    jbe .count_free
    mov r10,r15
    add r10,255
    shr r10,8
    inc r10
.count_free:
    mov edx,{blockCount}
    sub rdx,[r12+{live}]
    cmp rdx,r10
    jb __wbl_fail_96
    mov rdi,r13
    call __wbl_paer_owned_snapshot
    call __wbl_view_alloc
    mov r11,rdx
    mov rdi,r11
    lea rdx,[r12+{payloads}]
    sub rdi,rdx
    shr rdi,12
    inc rdi
    mov [r12+rdi*8+{vtags}-8],rdi
    cmp [r12+{vbase}+48],rdi
    jae .high_water_ready
    mov [r12+{vbase}+48],rdi
.high_water_ready:
    mov rdx,[rsp]
    mov [r11],rdx
    mov rdx,[r12+104]
    mov [r11+8],rdx
    mov qword [r11+48],0
    mov qword [r11+56],0
    mov qword [r11+64],0
    mov [r11+16],r15
    mov qword [r11+24],0
    mov qword [r11+32],0
    mov qword [r11+40],0
    mov rdx,[r13+32]
    mov [rax+32],rdx
    mov r9,rdi
    mov r8,r11
    cmp r10,1
    je .fill
    dec r10
    mov [r8+24],r10
    xor r11d,r11d
.allocate_data:
    cmp r11,r10
    jae .fill
    call __wbl_view_alloc
    mov rdi,rdx
    lea rdx,[r12+{payloads}]
    sub rdi,rdx
    shr rdi,12
    mov [r12+rdi*8+{vtags}],r9
    inc rdi
    cmp [r12+{vbase}+48],rdi
    jae .data_high_water_ready
    mov [r12+{vbase}+48],rdi
.data_high_water_ready:
    mov [r8+r11*8+256],rdi
    mov rdx,[r13+32]
    mov [rax+32],rdx
    inc r11
    jmp .allocate_data
.fill:
    xor r10d,r10d
.fill_next:
    cmp r10,r15
    jae .commit
    mov rdi,[r14+r10*8]
    call __wbl_view_identity
    push rax
    mov rdi,r8
    mov rsi,r10
    call __wbl_view_entry
    pop rdx
    mov [rax],rdx
    mov qword [rax+8],0
    inc r10
    jmp .fill_next
.commit:
    mov [r12+{vbase}],r13
    mov rdi,r13
    push r8
    call __wbl_release_descriptor_current
    pop r8
    mov qword [r12+{vbase}],0
    mov [r13],r8
    mov qword [r13+8],0
    mov qword [r13+16],0
    mov qword [r13+24],0
    mov rax,[r13+32]
    or qword [rax+32],256
    mov rdi,r13
    call __wbl_display_mutated
    add rsp,8
    RESTORE
    ret

; Internal release never owns source storage: only the reference metadata pool
; blocks are retired/freed. Existing pins preserve any PAER before-image.
__wbl_view_release:
    SAVE
    mov r12,[rbp-8]
    call __wbl_view_find
    test rax,rax
    jz .done
    mov r13,rax
    mov r14,rdi
    mov qword [r14],0
    mov qword [r14+8],0
    xor r15d,r15d
.data:
    cmp r15,[r13+24]
    jae .control
    mov rdi,[r13+r15*8+256]
    dec rdi
    shl rdi,12
    lea rdi,[r12+rdi+{payloads}]
    call __wbl_free_payload_if_pool
    inc r15
    jmp .data
.control:
    mov rdi,r13
    call __wbl_free_payload_if_pool
    mov qword [r14],0
    mov qword [r14+8],0
.done:
    RESTORE
    ret

; rdi=saved Start,rsi=pin delta,rdx=restore. Immutable metadata, not payload.
__wbl_view_pin:
    SAVE
    mov r12,[rbp-8]
    lea rax,[r12+{payloads}]
    mov r13,rdi
    sub rax,rdi
    neg rax
    cmp rax,{arenaBytes}
    jae .done
    test rax,4095
    jnz .done
    shr rax,12
    lea rcx,[rax+1]
    cmp [r12+rax*8+{vtags}],rcx
    jne .done
    mov r14,rsi
    mov r15,rdx
    xor r10d,r10d
.data:
    cmp r10,[r13+24]
    jae .control
    mov rdi,[r13+r10*8+256]
    dec rdi
    shl rdi,12
    lea rdi,[r12+rdi+{payloads}]
    mov rsi,r14
    mov rdx,r15
    mov ecx,1
    call __wbl_paer_pin
    inc r10
    jmp .data
.control:
    mov rdi,r13
    mov rsi,r14
    mov rdx,r15
    mov ecx,1
    call __wbl_paer_pin
.done:
    RESTORE
    ret

__wbl_view_read_enter:
    SAVE
    mov r12,[rbp-8]
    cmp qword [r12+{vbase}+8],0
    jne .nested
    inc qword [r12+{vbase}+16]
    jz __wbl_fail_96
.nested:
    inc qword [r12+{vbase}+8]
    RESTORE
    ret
__wbl_view_read_leave:
    SAVE
    mov r12,[rbp-8]
    cmp qword [r12+{vbase}+8],0
    je __wbl_fail_96
    dec qword [r12+{vbase}+8]
    RESTORE
    ret

; Cached prefixes are derived metadata scoped to a read operation, never a
; source payload snapshot. Each logical reference is resolved in this context.
__wbl_view_total:
    SAVE
    mov r12,[rbp-8]
    inc qword [r12+{vbase}+24]
    cmp qword [r12+{vbase}+24],256
    ja __wbl_fail_96
    mov r13,rdi
    call __wbl_view_find
    test rax,rax
    jz .physical
    mov r14,rax
    mov rax,[r12+{vbase}+16]
    cmp [r14+32],rax
    jne .calculate
    mov rax,[r14+40]
    jmp .done
.calculate:
    xor r15d,r15d
    xor r10d,r10d
    xor r8d,r8d
    xor r9d,r9d
.next:
    cmp r15,[r14+16]
    jae .calculated
    mov rdi,r14
    mov rsi,r15
    call __wbl_view_entry
    push rax
    mov rdi,[rax]
    test rdi,rdi
    jz __wbl_fail_96
    cmp rdi,r8
    je .repeat_source
    mov r8,rdi
    call __wbl_view_resolve
    mov rdi,rax
    call __wbl_view_total
    mov r9,rax
.repeat_source:
    add r10,r9
    jc __wbl_fail_96
    pop rax
    mov [rax+8],r10
    inc r15
    jmp .next
.calculated:
    mov rax,[r12+{vbase}+16]
    mov [r14+32],rax
    mov [r14+40],r10
    mov rax,r10
    jmp .done
.physical:
    mov rdi,r13
    call __wbl_view_source_size
.done:
    dec qword [r12+{vbase}+24]
    mov [rsp+104],rax
    RESTORE
    ret

; rdi=head,rsi=global offset ->rax=address,rcx=span. A cursor is valid only
; for this exclusive read epoch. It may hold borrowed leaf addresses during
; that lease, never across a live mutation or as a permanent reference identity.
; Private recursive outputs r11=leaf,r10=local offset,r9=source remaining bytes.
__wbl_view_span:
    SAVE
    mov r12,[rbp-8]
    mov r13,rdi
    mov r14,rsi
    call __wbl_view_total
    mov r15,rax
    cmp r14,rax
    jae __wbl_fail_96
    call __wbl_view_find
    test rax,rax
    jz .physical
    mov r15,rax
    mov rax,[r12+{vbase}+16]
    cmp [r15+64],rax
    jne .select_reference
    cmp [r15+72],r14
    jne .select_reference
    cmp qword [r15+96],0
    je .select_reference
    mov rdi,[r15+80]
    mov rsi,[r15+88]
    call __wbl_span_at_physical
    mov r11,rbx
    mov r10,rsi
    mov r9,[r15+96]
    jmp .cache
.select_reference:
    xor r8d,r8d
    mov r9,[r15+16]
.search:
    cmp r8,r9
    jae .selected
    lea r10,[r8+r9]
    shr r10,1
    mov rdi,r15
    mov rsi,r10
    call __wbl_view_entry
    cmp r14,[rax+8]
    jb .left
    lea r8,[r10+1]
    jmp .search
.left:
    mov r9,r10
    jmp .search
.selected:
    mov rdi,r15
    mov rsi,r8
    call __wbl_view_entry
    mov rax,[rax]
    push rax
    test r8,r8
    jz .offset_ready
    dec r8
    mov rdi,r15
    mov rsi,r8
    call __wbl_view_entry
    sub r14,[rax+8]
.offset_ready:
    pop rdi
    call __wbl_view_resolve
    mov rdi,rax
    mov rsi,r14
    call __wbl_view_span
.cache:
    cmp rcx,r9
    jbe .bounded
    mov rcx,r9
.bounded:
    mov rdx,[r12+{vbase}+16]
    mov [r15+64],rdx
    mov rdx,[rsp+72]
    add rdx,rcx
    jc __wbl_fail_96
    mov [r15+72],rdx
    mov [r15+80],r11
    mov rdx,r10
    add rdx,rcx
    mov [r15+88],rdx
    mov rdx,r9
    sub rdx,rcx
    mov [r15+96],rdx
    jmp .done
.physical:
    mov r9,r15
    sub r9,r14
    mov rdi,r13
    mov rsi,r14
    call __wbl_span_at_physical
    mov r11,rbx
    mov r10,rsi
.done:
    mov [rsp+104],rax
    mov [rsp+88],rcx
    mov [rsp+32],r11
    mov [rsp+40],r10
    mov [rsp+48],r9
    RESTORE
    ret

__wbl_view_require_writable:
    pushfq
    push rax
    mov rax,[rbp-8]
    cmp qword [rax+{restoring}],0
    jne .done
    cmp qword [rax+{vbase}+8],0
    jne __wbl_fail_96
    cmp qword [rax+{vbase}+32],0
    jne __wbl_fail_96
    cmp [rax+{vbase}],rdi
    je .done
    call __wbl_module_alias_check
    cmp qword [rdi],0
    je .done
    call __wbl_view_find
    test rax,rax
    jnz __wbl_fail_96
.done:
    pop rax
    popfq
    ret
__wbl_view_require_physical:
    SAVE
    call __wbl_view_find
    test rax,rax
    jnz __wbl_fail_96
    RESTORE
    ret
`)
}
