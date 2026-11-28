package linuxhosted

import (
	"fmt"
)

// emitConformantNativeCall emits the authenticated method catalog, not a source
// semantic allowlist. Every admitted managed pointer has bounded call storage.
func (g *generator) emitConformantNativeCall() {
	g.emitNativeAliasViews()
	c := g.nativeEffects
	g.strictAssembly(`
__wbl_native_contract_fail:
    mov rax, [rbp - 8]
    mov qword [rax + {native} + 24], 1
    jmp __wbl_fail_96

; Resolve a managed physical pointer to its logical owner and offset.
; rdi=address,rsi=required logical length. rax=owner or0,rdx=offset.
__wbl_native_owner_view:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 80
    mov r12, rdi
    mov r13, rsi
    mov qword [rsp], 0
    mov qword [rsp + 8], 0
    xor r14d, r14d
.owner:
    mov rax, r14
    call __wbl_paer_owner_at
    test rdi, rdi
    jz .done
    mov r15, rdi
    mov [rsp + 24], rdi
    mov qword [rsp + 16], 0
    mov qword [rsp + 32], 0
.node:
    inc qword [rsp + 16]
    cmp qword [rsp + 16], {chainLimit}
    ja __wbl_native_contract_fail
    mov rdi, [rsp + 24]
    mov rax, [rdi]
    mov rcx, [rdi + 8]
    test rax, rax
    jnz .range
    lea rax, [rdi + 8]
    mov ecx, 8
.range:
    cmp r12, rax
    jb .next_node
    mov rdx, r12
    sub rdx, rax
    cmp rdx, rcx
    jae .next_node
    add rdx, [rsp + 32]
    jc __wbl_native_contract_fail
    mov [rsp + 40], rdx
    mov rdi, r15
    call __wbl_sizeof
    mov rdx, [rsp + 40]
    cmp rdx, rax
    ja __wbl_native_contract_fail
    sub rax, rdx
    ; Every matching owner must bound the view. A raw address does not tell
    ; which of two aliases with conflicting extents the caller intended.
    cmp r13, rax
    ja __wbl_native_contract_fail
    cmp qword [rsp], 0
    jne .certify_alias
    mov [rsp], r15
    mov [rsp + 8], rdx
    jmp .next_node
.certify_alias:
    ; Certify physical mapping, not just equal initial bytes: aliases may
    ; have distinct link descriptors but must represent the same native view.
    mov qword [rsp + 48], 0
.alias_span:
    mov rax, [rsp + 48]
    cmp rax, r13
    jae .next_node
    mov rdi, [rsp]
    mov rsi, [rsp + 8]
    add rsi, rax
    call __wbl_span_at
    mov [rsp + 56], rax
    mov [rsp + 64], rcx
    mov rdi, r15
    mov rsi, [rsp + 40]
    add rsi, [rsp + 48]
    call __wbl_span_at
    cmp rax, [rsp + 56]
    jne __wbl_native_contract_fail
    mov rax, [rsp + 64]
    cmp rax, rcx
    jbe .alias_remaining
    mov rax, rcx
.alias_remaining:
    mov rdx, r13
    sub rdx, [rsp + 48]
    cmp rax, rdx
    jbe .alias_advance
    mov rax, rdx
.alias_advance:
    add [rsp + 48], rax
    jmp .alias_span
.next_node:
    mov rdi, [rsp + 24]
    cmp qword [rdi], 0
    je .next_owner
    mov rax, [rdi + 8]
    add [rsp + 32], rax
    jc __wbl_native_contract_fail
    mov rdi, [rdi + 24]
    test rdi, rdi
    jz .next_owner
    mov [rsp + 24], rdi
    jmp .node
.next_owner:
    inc r14
    jmp .owner
.done:
    mov rax, [rsp]
    mov rdx, [rsp + 8]
    add rsp, 80
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; rdi=raw address,rsi=count,rdx=512-byte work area. Return native pointer.
; Inputs/outputs are always copied to private storage when managed. External
; buffers require a live registered region and retain their existing identity.
__wbl_native_stage_view:
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    cmp r13, 512
    ja __wbl_native_contract_fail
    call __wbl_native_owner_view
    test rax, rax
    jz .external
    mov r15, rax
    mov r12, rdx
    xor ebx, ebx
.copy:
    cmp rbx, r13
    jae .staged
    push rbx
    mov rdi, r15
    lea rsi, [r12 + rbx]
    call __wbl_read_byte
    pop rbx
    mov [r14 + rbx], al
    inc rbx
    jmp .copy
.staged:
    mov rax, r14
    jmp .done
.external:
    mov rdi, r12
    mov rsi, r13
    xor edx, edx
    call __wbl_native_region_find
    test eax, eax
    jz __wbl_native_contract_fail
    mov rax, r12
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    ret

; Bounded UTF-16 scan uses logical reads, never unvalidated pointer probing.
__wbl_native_string_size:
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov esi, 2
    call __wbl_native_owner_view
    mov r13, rax
    mov r14, rdx
    xor r15d, r15d
.loop:
    cmp r15, 512
    jae __wbl_native_contract_fail
    test r13, r13
    jz .external
    mov rdi, r13
    call __wbl_sizeof
    lea rdx, [r14 + r15 + 2]
    cmp rdx, rax
    ja __wbl_native_contract_fail
    mov rdi, r13
    lea rsi, [r14 + r15]
    call __wbl_read_byte
    movzx ebx, al
    push rbx
    mov rdi, r13
    lea rsi, [r14 + r15 + 1]
    call __wbl_read_byte
    pop rbx
    or al, bl
    jmp .check
.external:
    mov rdi, r12
    lea rsi, [r15 + 2]
    xor edx, edx
    call __wbl_native_region_find
    test eax, eax
    jz __wbl_native_contract_fail
    movzx eax, word [r12 + r15]
    test eax, eax
    jz .check
    mov eax, 1
.check:
    add r15, 2
    test al, al
    jnz .loop
    mov rax, r15
    pop r15
    pop r14
    pop r13
    pop r12
    ret

__wbl_uefi_call:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8512
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, rsp
    cmp r14, 16
    ja __wbl_native_contract_fail
    mov rdi, r13
    call __wbl_sizeof
    mov rcx, r14
    shl rcx, 3
    cmp rax, rcx
    jb __wbl_native_contract_fail
    xor ebx, ebx
.load:
    cmp rbx, r14
    jae .resolve
    push rbx
    mov rdi, r13
    mov rsi, rbx
    shl rsi, 3
    call __wbl_uefi_read_word
    pop rbx
    mov [r15 + rbx*8 + 160], rax
    mov [r15 + rbx*8 + 32], rax
    inc rbx
    jmp .load
.resolve:
`)
	for i, m := range c.Methods {
		next := fmt.Sprintf(".native_next_%d", i)
		// After boot exit, even reading an old boot/protocol table is outside
		// its lifetime. Skip it before resolving a live runtime-service call.
		if m.Phase == "boot" {
			g.strictAssembly("    mov rax, [rbp - 8]\n    cmp qword [rax + {native}], 0")
			g.line("    jne %s", next)
		}
		g.emitInstanceAddress("rdi", "desc_uefi_system_table")
		g.line("    call __wbl_load_word")
		g.line("    mov rax, [rax + %d]", m.TableOffset)
		g.line("    test rax, rax")
		g.line("    jz %s", next)
		g.line("    mov r13, rax")
		g.line("    cmp [rax + %d], r12", m.MethodOffset)
		g.line("    jne %s", next)
		g.line("    cmp r14, %d", len(m.Parameters))
		g.line("    jne __wbl_native_contract_fail")
		if m.Phase == "boot" {
			g.strictAssembly("    mov rax, [rbp - 8]\n    cmp qword [rax + {native}], 0\n    jne __wbl_native_contract_fail")
		}
		for j, p := range m.Parameters {
			switch p.Kind {
			case "interface":
				g.line("    cmp [r15 + %d], r13", 32+j*8)
				g.line("    jne __wbl_native_contract_fail")
			case "pointer":
				g.line("    mov rdi, [r15 + %d]", 32+j*8)
				skip := fmt.Sprintf(".native_null_%d_%d", i, j)
				if p.Nullable {
					g.line("    test rdi, rdi")
					g.line("    jz %s", skip)
				}
				if p.Terminated16 {
					g.line("    call __wbl_native_string_size")
					g.line("    mov rsi, rax")
					g.line("    mov rdi, [r15 + %d]", 32+j*8)
				} else {
					g.line("    mov rsi, %d", p.Bytes)
				}
				g.line("    lea rdx, [r15 + %d]", 320+j*512)
				g.line("    call __wbl_native_stage_view")
				g.line("    mov [r15 + %d], rax", 32+j*8)
				if p.Nullable {
					g.line("%s:", skip)
				}
			}
		}
		// Multiple managed pointer views must not lose their native alias relation.
		// The supported fixed GetTime outputs are merged in a checked common view.
		if m.Name == "GetTime" {
			g.line("    mov rdi, r15")
			g.line("    call __wbl_native_merge_time_views")
		}
		g.line("    jmp .invoke")
		g.line("%s:", next)
	}
	g.strictAssembly(`
    jmp __wbl_native_contract_fail
.invoke:
    ; Both register and stack slots are bounded by the authenticated count.
    mov rcx, [r15 + 32]
    mov rdx, [r15 + 40]
    mov r8, [r15 + 48]
    mov r9, [r15 + 56]
    mov rbx, rsp
    and rsp, -16
    sub rsp, 160
    mov rdi, 4
.stack:
    cmp rdi, r14
    jae .call
    mov rax, [r15 + rdi*8 + 32]
    mov [rsp + rdi*8], rax
    inc rdi
    jmp .stack
.call:
    call r12
    mov rsp, rbx
    add rsp, 8512
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
`)
}

// Both GetTime pointers have fixed bounded views. Merge overlapping managed
// views into one working representation; external aliases keep native identity.
func (g *generator) emitNativeAliasViews() {
	g.strictAssembly(`
__wbl_native_merge_time_views:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32
    mov r12, rdi
    cmp qword [r12 + 168], 0
    je .done
    mov rdi, [r12 + 160]
    mov esi, 16
    call __wbl_native_owner_view
    mov r13, rax
    mov r14, rdx
    mov rdi, [r12 + 168]
    mov esi, 16
    call __wbl_native_owner_view
    test r13, r13
    jz .external_first
    test rax, rax
    jz .done
    cmp rax, r13
    jne .physical
    ; Same logical owner, including linked-node boundaries.
    mov r15, rdx
    mov rbx, r14
    sub rbx, r15
    jns .positive
    neg rbx
.positive:
    cmp rbx, 16
    jae .done
    mov [rsp], r14
    mov [rsp + 8], r15
    cmp r14, r15
    jbe .ordered
    mov r14, r15
.ordered:
    add rbx, 16
    xor r15d, r15d
.copy_logical:
    cmp r15, rbx
    jae .mapped_logical
    mov rdi, r13
    lea rsi, [r14 + r15]
    push rbx
    call __wbl_read_byte
    pop rbx
    mov [r12 + r15 + 320], al
    inc r15
    jmp .copy_logical
.mapped_logical:
    mov rax, [rsp]
    sub rax, r14
    lea rax, [r12 + rax + 320]
    mov [r12 + 32], rax
    mov rax, [rsp + 8]
    sub rax, r14
    lea rax, [r12 + rax + 320]
    mov [r12 + 40], rax
    jmp .done
.physical:
    mov [rsp + 8], rax
    mov [rsp + 16], rdx
    mov rdi, r13
    mov rsi, [r12 + 168]
    mov edx, 16
    call __wbl_paer_range_hits
    test eax, eax
    jz .done
    ; A linked/reordered cross-owner overlap needs an explicit external view.
    mov rdi, r13
    mov rsi, r14
    call __wbl_span_at
    cmp rcx, 16
    jb __wbl_native_contract_fail
    mov rdi, [rsp + 8]
    mov rsi, [rsp + 16]
    call __wbl_span_at
    cmp rcx, 16
    jb __wbl_native_contract_fail
    mov r13, [r12 + 160]
    mov r14, [r12 + 168]
    mov r15, r13
    sub r15, r14
    jns .distance
    neg r15
.distance:
    cmp r15, 16
    jae __wbl_native_contract_fail
    mov rsi, r13
    cmp rsi, r14
    jbe .physical_ordered
    mov rsi, r14
.physical_ordered:
    mov [rsp], rsi
    lea rdi, [r12 + 320]
    lea rcx, [r15 + 16]
    call __wbl_paer_copy_memory
    mov rax, r13
    sub rax, [rsp]
    lea rax, [r12 + rax + 320]
    mov [r12 + 32], rax
    mov rax, r14
    sub rax, [rsp]
    lea rax, [r12 + rax + 320]
    mov [r12 + 40], rax
    jmp .done
.external_first:
    ; A registered external region cannot simultaneously be a managed owner.
    test rax, rax
    jnz .done
.done:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
`)
}
