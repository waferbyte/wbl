package linuxhosted

import (
	"strconv"
	"strings"

	core "waferbyte/wbl/compiler-v3/ir"
)

// This ledger describes ownership of reciprocal descriptor edges, not payload
// values or types. Storage is per execution context and is absent from artifacts
// that do not use the structural operator. The descriptor ABI remains five words.
const (
	structuralEdgeCapacity   = 4096
	structuralEdgeBytes      = 24 // binding head, left endpoint, right endpoint
	structuralHeaderBytes    = 160
	structuralEdgesOffset    = structuralHeaderBytes
	structuralPlanOffset     = structuralEdgesOffset + structuralEdgeCapacity*structuralEdgeBytes
	structuralMergeOffset    = structuralPlanOffset + structuralEdgeCapacity*structuralEdgeBytes
	structuralNoticesOffset  = structuralMergeOffset + structuralEdgeCapacity*structuralEdgeBytes
	structuralNoticeCapacity = PAERRecordCapacity + 3*structuralEdgeCapacity
	structuralIndexCapacity  = 16384
	// Indexing and notification are disjoint phases and share this arena.
	structuralScratchBytes    = structuralIndexCapacity * 16
	structuralFramesOffset    = structuralNoticesOffset + structuralScratchBytes
	structuralFrameBytes      = 24 // journal snapshot offset+1, native frame base, frame extent
	structuralVisitedOffset   = structuralFramesOffset + PAERFrameCapacity*structuralFrameBytes
	structuralVisitedCapacity = 16384
	structuralHeadsOffset     = structuralVisitedOffset + structuralVisitedCapacity*16
	structuralContextBytes    = structuralHeadsOffset + structuralEdgeCapacity*8
)

func (g *generator) usesStructural() bool {
	if g.program == nil {
		return false
	}
	if g.structuralChecked {
		return g.structuralEnabled
	}
	g.structuralChecked = true
	for _, m := range g.program.Modules {
		for _, b := range moduleBlocks(m) {
			for _, op := range b.Operations {
				if op.Kind == "StructuralBind" {
					g.structuralEnabled = true
					return true
				}
			}
		}
	}
	for _, f := range g.program.Functions {
		for _, b := range f.Blocks {
			for _, op := range b.Operations {
				if op.Kind == "StructuralBind" {
					g.structuralEnabled = true
					return true
				}
			}
		}
	}
	return false
}

func (g *generator) emitStructuralCatalog() {
	var offsets []int
	for _, o := range g.instance.objects {
		if o.bytes == 40 && (strings.HasPrefix(o.label, "desc_") || strings.HasPrefix(o.label, "value_")) {
			offsets = append(offsets, g.baseContextBytes()+o.offset)
		}
	}
	g.line("wbl_structural_descriptor_count: dq %d", len(offsets))
	g.line("wbl_structural_descriptor_offsets:")
	for _, off := range offsets {
		g.line("    dq %d", off)
	}
}

func (g *generator) structuralBase() int {
	if g.profile == profileFreestanding {
		return ContextSmallJournalOffset + PAERJournalBytes
	}
	return ExecutionContextBytes
}

func (g *generator) structuralAssembly(asm string) {
	base := g.structuralBase()
	for key, value := range map[string]int{
		"sbase": base, "sedges": base + structuralEdgesOffset, "splan": base + structuralPlanOffset,
		"smerge": base + structuralMergeOffset, "snotices": base + structuralNoticesOffset,
		"sframes": base + structuralFramesOffset, "scap": structuralEdgeCapacity, "sncap": structuralNoticeCapacity,
		"svisited": base + structuralVisitedOffset,
		"sindex":   base + structuralNoticesOffset,
		"sheads":   base + structuralHeadsOffset,
	} {
		asm = strings.ReplaceAll(asm, "{"+key+"}", strconv.Itoa(value))
	}
	g.strictAssembly(asm)
}

func (g *generator) emitStructuralBind(op *core.Operation) {
	g.emitNativeStackArrayReservation(len(op.Args) * 8)
	g.line("    sub rsp, %d", len(op.Args)*8)
	for i, arg := range op.Args {
		g.emitDescriptorAddress(arg)
		g.line("    mov [rsp + %d], rax", i*8)
	}
	if op.Target != nil {
		g.emitDescriptorAddress(op.Target)
	} else {
		g.emitValueAddress(op.Result)
	}
	g.line("    mov rdi, rax")
	g.line("    mov rsi, rsp")
	g.line("    mov rdx, %d", len(op.Args))
	g.line("    call __wbl_structural_bind")
	g.line("    add rsp, %d", len(op.Args)*8)
}

func (g *generator) isStructuralValue(ref *core.Reference) bool {
	if ref == nil || ref.Kind != "value" || !g.usesStructural() {
		return false
	}
	if g.structuralValues == nil {
		g.structuralValues = map[string]bool{}
		add := func(blocks []*core.Block) {
			for _, b := range blocks {
				for _, op := range b.Operations {
					if op.Kind == "StructuralBind" && op.Result != "" {
						g.structuralValues[op.Result] = true
					}
				}
			}
		}
		for _, m := range g.program.Modules {
			add(moduleBlocks(m))
		}
		for _, f := range g.program.Functions {
			add(f.Blocks)
		}
	}
	return g.structuralValues[ref.ID]
}

func (g *generator) emitStructuralValueDrop(ref *core.Reference) {
	if !g.isStructuralValue(ref) {
		return
	}
	g.line("    push rax")
	g.emitValueAddress(ref.ID)
	g.line("    mov rdi, rax")
	g.line("    call __wbl_structural_drop_value")
	g.line("    pop rax")
}

func (g *generator) emitStructuralArgumentsDrop(args []*core.Reference) {
	for _, arg := range args {
		g.emitStructuralValueDrop(arg)
	}
}

func (g *generator) emitStructuralRuntime() {
	if !g.usesStructural() {
		return
	}
	g.structuralAssembly(`
; No operand data is read/copied here. Start/Size are representation metadata;
; inline Size is never interpreted as an external block length by this operation.
; rdi=head, rsi=array of operand descriptor addresses, rdx=count.
__wbl_structural_bind:
    VIEW_PHYSICAL_OPERANDS
    SAVE
    mov r12,[rbp - 8]
    cmp qword [r12+{sbase}+8],0
    jne __wbl_fail_96
    cmp qword [r12+{sbase}+136],0
    jne .proof_ready
    mov rax,[r12+{unique}]
    and eax,1
    mov [r12+{sbase}+128],rax
    mov qword [r12+{sbase}+136],1
.proof_ready:
    call __wbl_structural_next_epoch
    cmp rdx,2
    jb __wbl_fail_96
    cmp rdx,{scap}
    ja __wbl_fail_96
    mov [r12+{sbase}+16],rdi
    mov [r12+{sbase}+24],rsi
    mov [r12+{sbase}+32],rdx
    mov qword [r12+{sbase}+40],0
    call __wbl_structural_build_index
    ; The complete preflight precedes all graph writes.
    call __wbl_structural_preflight
    call __wbl_structural_commit
    RESTORE
    ret
`)
	g.emitStructuralPlanning()
	g.emitStructuralFrames()
	g.emitStructuralMutation()
	g.emitStructuralIndex()
	g.emitStructuralScope()
}

func (g *generator) emitStructuralPlanning() {
	g.structuralAssembly(`
; Return membership must agree at every boundary the change can escape.
; A common non-result boundary restores it and ends propagation. Unknown legacy
; result sets cannot authorize a persistent structural relationship.
; rdi,rsi are owned root descriptors. No payload access.
__wbl_structural_same_returns:
    SAVE
    mov r12,[rbp-8]
    mov r13,rdi
    mov r14,rsi
    mov r15,[r12+{depth}]
    test r15,r15
    jz .done
    ; A private expression head is dropped before its defining activation exits.
    ; Its immutable compiler-role name does not describe operand contents. Only
    ; younger call boundaries can outlive its last use and require result closure.
    xor r10d,r10d
    lea r11,[rel structural_expression_name]
    mov rax,[r13+32]
    test rax,rax
    jz .second_role
    cmp [rax+24],r11
    jne .second_role
    mov rdi,r13
    call __wbl_structural_rank
    mov r10,rax
.second_role:
    mov rax,[r14+32]
    test rax,rax
    jz .frame
    cmp [rax+24],r11
    jne .frame
    mov rdi,r14
    call __wbl_structural_rank
    cmp r10,rax
    jae .frame
    mov r10,rax
.frame:
    test r15,r15
    jz .done
    dec r15
    cmp r15,r10
    jb .done
    mov rcx,[r12+r15*8+{rcounts}]
    cmp rcx,-1
    je __wbl_fail_96
    mov rdx,[r12+r15*8+{rpointers}]
    xor r8d,r8d
    xor r9d,r9d
.member:
    test rcx,rcx
    jz .compare
    dec rcx
    cmp [rdx+rcx*8],r13
    jne .second
    mov r8d,1
.second:
    cmp [rdx+rcx*8],r14
    jne .member
    mov r9d,1
    jmp .member
.compare:
    cmp r8,r9
    jne __wbl_fail_96
    test r8,r8
    jz .done
    jmp .frame
.done:
    RESTORE
    ret

; Virtual neighbors omit ONLY connections owned by the head being rebound.
; The original graph remains untouched throughout preflight.
__wbl_structural_virtual_right:
    SAVE
    mov r12,[rbp-8]
    xor edx,edx
    call __wbl_structural_index_lookup
    test rax,rax
    jz .actual
    mov rdx,[r12+{sbase}+16]
    cmp [rax],rdx
    jne .actual
    mov rdx,[rax+16]
    cmp [rdi+24],rdx
    jne __wbl_fail_96
    xor eax,eax
    jmp .done
.actual:
    mov rax,[rdi+24]
.done:
    mov [rsp+104],rax
    RESTORE
    ret
__wbl_structural_virtual_left:
    SAVE
    mov r12,[rbp-8]
    mov edx,1
    call __wbl_structural_index_lookup
    test rax,rax
    jz .actual
    mov rdx,[r12+{sbase}+16]
    cmp [rax],rdx
    jne .actual
    mov rdx,[rax+8]
    cmp [rdi+16],rdx
    jne __wbl_fail_96
    xor eax,eax
    jmp .done
.actual:
    mov rax,[rdi+16]
.done:
    mov [rsp+104],rax
    RESTORE
    ret

; Caller-supplied source roots must be in this context's authenticated registry
; or an active generated frame. Resolve and validate lifetime before reading
; any mutable descriptor. Pool/static continuation nodes are checked separately.
; rdi=root -> rax=activation rank (0=context lifetime).
__wbl_structural_rank:
    SAVE
    mov r12,[rbp-8]
    test rdi,rdi
    jz __wbl_fail_96
    mov rax,[rdi+32]
    mov rdx,[r12+{instanceRegistry}]
    cmp rax,rdx
    jb .frames
    sub rax,rdx
    mov rcx,[rel wbl_display_registry_count]
    imul rcx,rcx,56
    cmp rax,rcx
    jae .frames
    xor edx,edx
    mov ecx,56
    div rcx
    test rdx,rdx
    jnz __wbl_fail_96
    mov rax,[rdi+32]
    cmp [rax],rdi
    jne __wbl_fail_96
    xor eax,eax
    jmp .done
.frames:
    xor r14d,r14d
.frame:
    cmp r14,[r12+{depth}]
    jae __wbl_fail_96
    imul rax,r14,24
    lea rax,[r12+rax+{sframes}]
    mov rdx,[rax+8]
    test rdx,rdx
    jz .frame_next
    mov rcx,rdx
    sub rcx,[rax+16]
    cmp rdi,rcx
    jb .frame_next
    lea rsi,[rdi+40]
    cmp rsi,rdx
    ja .frame_next
    mov rsi,[rdi+32]
    cmp rsi,rcx
    jb __wbl_fail_96
    lea rax,[rsi+56]
    cmp rax,rdx
    ja __wbl_fail_96
    cmp [rsi],rdi
    jne __wbl_fail_96
    lea rax,[r14+1]
    jmp .done
.frame_next:
    inc r14
    jmp .frame
.done:
    mov [rsp+104],rax
    RESTORE
    ret

; rdi=node -> rax=its owned variable root. A node address is validated against
; emitted descriptor locations, live registered roots or live allocator slots
; before descriptor contents (including the Display pointer) are read.
__wbl_structural_node:
    SAVE
    mov r12,[rbp-8]
    mov r13,rdi
    lea rax,[r12+{managedDescs}]
    cmp r13,rax
    jb .static
    lea rdx,[r12+{managedPayloads}]
    cmp r13,rdx
    jae .static
    mov rax,r13
    lea rdx,[r12+{managedDescs}]
    sub rax,rdx
    xor edx,edx
    mov ecx,40
    div rcx
    test rdx,rdx
    jnz __wbl_fail_96
    cmp qword [r12+rax*8+{used}],0
    je __wbl_fail_96
    ; Existing owned allocator continuations retain their paired block.
    mov rdx,rax
    shl rdx,12
    lea rdx,[r12+rdx+{payloads}]
    cmp [r13],rdx
    jne __wbl_fail_96
    cmp qword [r13+8],0
    je __wbl_fail_96
    cmp qword [r13+8],4096
    ja __wbl_fail_96
    jmp .known
.static:
    xor r14d,r14d
    mov r15,[rel wbl_structural_descriptor_count]
    lea r11,[rel wbl_structural_descriptor_offsets]
.static_loop:
    cmp r14,r15
    jae .private
    lea r8,[r14+r15]
    shr r8,1
    mov rax,[r11+r8*8]
    add rax,r12
    cmp r13,rax
    je .known
    jb .lower
    lea r14,[r8+1]
    jmp .static_loop
.lower:
    mov r15,r8
    jmp .static_loop
.private:
    xor r14d,r14d
.private_loop:
    cmp r14,[r12+{ocount}]
    jae __wbl_fail_96
    cmp [r12+r14*8+{owners}],r13
    je .known
    inc r14
    jmp .private_loop
.known:
    mov r15,[r13+32]
    test r15,r15
    jz __wbl_fail_96
    mov rax,r15
    mov rdx,[r12+{instanceRegistry}]
    cmp rax,rdx
    jb .private_owner
    sub rax,rdx
    mov rcx,[rel wbl_display_registry_count]
    imul rcx,rcx,56
    cmp rax,rcx
    jae .private_owner
    xor edx,edx
    mov ecx,56
    div rcx
    test rdx,rdx
    jnz __wbl_fail_96
    mov rdi,[r15]
    cmp [rdi+32],r15
    jne __wbl_fail_96
    call __wbl_structural_rank
    mov rax,rdi
    jmp .done
.private_owner:
    xor r14d,r14d
.owner:
    cmp r14,[r12+{ocount}]
    jae __wbl_fail_96
    mov rdi,[r12+r14*8+{owners}]
    cmp [rdi+32],r15
    je .owner_found
    inc r14
    jmp .owner
.owner_found:
    call __wbl_structural_rank
    mov rax,rdi
.done:
    mov [rsp+104],rax
    RESTORE
    ret

__wbl_structural_preflight:
    SAVE
    mov r12,[rbp-8]
    mov r13,[r12+{sbase}+16]
    mov rdi,r13
    call __wbl_structural_rank
    mov [r12+{sbase}+56],rax
    ; A temporary binding ends at its first non-result call boundary. Its
    ; borrowed operands must outlive that boundary, not necessarily the head's
    ; allocation. A binding that escapes every boundary uses head lifetime.
    mov r14,[r12+{depth}]
.lifetime:
    test r14,r14
    jz .lifetime_ready
    dec r14
    mov rsi,r14
    call __wbl_structural_is_result
    test eax,eax
    jnz .lifetime
    lea rax,[r14+1]
    cmp rax,[r12+{sbase}+56]
    jbe .lifetime_ready
    mov [r12+{sbase}+56],rax
.lifetime_ready:
    mov rax,[r13+32]
    test qword [rax+32],2
    jnz __wbl_fail_96
    cmp qword [r13+16],0
    jne __wbl_fail_96
    mov rdi,r13
    call __wbl_structural_validate_write
    mov qword [r12+{sbase}+80],0
    mov qword [r12+{sbase}+88],0
    mov qword [r12+{sbase}+96],0
    mov qword [r12+{sbase}+120],0
    xor r14d,r14d
.old_edges:
    cmp r14,[r12+{sbase}]
    jae .operands
    imul rax,r14,24
    cmp [r12+rax+{sedges}],r13
    jne .old_next
    mov qword [r12+{sbase}+88],1
    inc qword [r12+{sbase}+96]
    mov rdi,[r12+rax+{sedges}+8]
    call __wbl_structural_node
    mov rsi,rax
    mov rdi,r13
    call __wbl_structural_same_returns
    imul rax,r14,24
    mov rdi,[r12+rax+{sedges}+16]
    call __wbl_structural_node
    mov rsi,rax
    mov rdi,r13
    call __wbl_structural_same_returns
.old_next:
    inc r14
    jmp .old_edges
.operands:
    cmp qword [r12+{sbase}+88],0
    jne .operand_start
    mov rdi,r13
    call __wbl_structural_destination_owned
.operand_start:
    xor r14d,r14d
    mov r15,r13
.operand:
    cmp r14,[r12+{sbase}+32]
    jae .capacity
    mov rax,[r12+{sbase}+24]
    mov rbx,[rax+r14*8]
    mov rdi,rbx
    call __wbl_structural_rank
    cmp rax,[r12+{sbase}+56]
    ja __wbl_fail_96
    mov rdi,rbx
    call __wbl_structural_virtual_left
    test rax,rax
    jnz __wbl_fail_96
    mov rax,[r12+{sbase}+40]
    imul rax,rax,24
    mov [r12+rax+{splan}],r13
    mov [r12+rax+{splan}+8],r15
    mov [r12+rax+{splan}+16],rbx
    inc qword [r12+{sbase}+40]
.node:
    cmp rbx,r13
    je __wbl_fail_96
    mov rcx,[r12+{sbase}+80]
    inc rcx
    cmp rcx,{chainLimit}
    jae __wbl_fail_96
    mov rdi,rbx
    call __wbl_structural_visit
    inc qword [r12+{sbase}+80]
    mov rdi,rbx
    call __wbl_structural_node
    mov rsi,rax
    mov rdi,r13
    call __wbl_structural_same_returns
    ; Payload aliases do not change when link metadata changes. Actual payload
    ; writers check their affected result scope; pending dirty restorations are
    ; checked below without inspecting operand contents.
    mov rdi,r13
    mov rsi,rbx
    call __wbl_structural_saved_alias_closure
    mov rdi,[rbx]
    mov rsi,[rbx+8]
    test rdi,rdi
    jnz .private_range
    lea rdi,[rbx+8]
    mov esi,8
.private_range:
    ; The existing one-way canonical owned-storage proof excludes external
    ; adoption and raw mutation. For linking (no payload writes), provenance
    ; already established by structural_node suffices in that case. Unknown
    ; native aliases invalidate the proof and retain the full range checks.
    cmp qword [r12+{sbase}+128],1
    je .private_checked
    cmp qword [rbx],0
    je .inline_range
    call __wbl_structural_payload_metadata_guard
.inline_range:
    call __wbl_paer_guard_private_range
.private_checked:
    mov rax,8
    cmp qword [rbx],0
    je .extent
    mov rax,[rbx+8]
.extent:
    add [r12+{sbase}+120],rax
    jc __wbl_fail_96
    ; Head replacement must never snapshot an operand's aliased payload.
    cmp qword [r12+{sbase}+88],0
    jne .next_node
    mov rsi,[rbx]
    mov rdx,[rbx+8]
    test rsi,rsi
    jnz .overlap
    lea rsi,[rbx+8]
    mov edx,8
.overlap:
    mov rdi,r13
    call __wbl_paer_range_hits
    test eax,eax
    jnz __wbl_fail_96
.next_node:
    mov rdi,rbx
    call __wbl_structural_virtual_right
    test rax,rax
    jz .tail
    mov r15,rax
    mov rdi,rax
    call __wbl_structural_node
    cmp [r15+16],rbx
    jne __wbl_fail_96
    mov rdi,rbx
    mov rsi,r15
    call __wbl_structural_edge_owned
    mov rbx,r15
    jmp .node
.tail:
    mov r15,rbx
    inc r14
    jmp .operand
.capacity:
    mov rax,[r12+{sbase}]
    sub rax,[r12+{sbase}+96]
    add rax,[r12+{sbase}+40]
    cmp rax,{scap}
    ja __wbl_fail_96
    call __wbl_structural_merge_capacity
    call __wbl_structural_check_fields
    RESTORE
    ret

; Queue one observation per owned variable, even when two of its link fields
; change. Publication is after the complete reciprocal graph is committed.
__wbl_structural_notice:
    SAVE
    mov r12,[rbp-8]
    call __wbl_structural_clear_index
    mov rax,[rdi+32]
    test rax,rax
    jz __wbl_fail_96
    push rdi
    mov rdi,rax
    call __wbl_structural_mark
    mov rdx,rax
    pop rdi
    cmp edx,1
    je .done
    mov rax,[rdi+32]
    mov rdi,[rax]
    mov rcx,[r12+{sbase}+48]
    cmp edx,2
    jne .append
    ; Exact bounded fallback for unusually large alias restoration sets.
    xor ecx,ecx
.scan:
    cmp rcx,[r12+{sbase}+48]
    jae .append
    cmp [r12+rcx*8+{snotices}],rdi
    je .done
    inc rcx
    jmp .scan
.append:
    cmp rcx,{sncap}
    jae __wbl_fail_96
    mov [r12+rcx*8+{snotices}],rdi
    inc qword [r12+{sbase}+48]
.done:
    RESTORE
    ret
__wbl_structural_publish:
    SAVE
    mov r12,[rbp-8]
    call __wbl_structural_cache_roots
    xor r14d,r14d
.next:
    cmp r14,[r12+{sbase}+48]
    jae .done
    mov rdi,[r12+r14*8+{snotices}]
    mov qword [r12+r14*8+{snotices}],0
    call __wbl_display_mutated
    inc r14
    jmp .next
.done:
    mov qword [r12+{sbase}+48],0
    mov qword [r12+{sbase}+8],0
    RESTORE
    ret

; Remove edges owned by one head; preserve every operand's own block chain.
; rdi=head. Caller holds the operation guard and has validated return closure.
__wbl_structural_remove_head:
    SAVE
    mov r12,[rbp-8]
    mov r13,rdi
    xor r14d,r14d
.edge:
    cmp r14,[r12+{sbase}]
    jae .done
    imul r15,r14,24
    add r15,r12
    add r15,{sedges}
    cmp [r15],r13
    jne .next
    mov rdi,[r15+8]
    mov rax,[r15+16]
    cmp [rdi+24],rax
    je .clear_left
    cmp qword [r12+{restoring}],0
    je __wbl_fail_96
    jmp .clear_right
.clear_left:
    mov qword [rdi+24],0
    call __wbl_structural_notice_prefix
.clear_right:
    mov rdi,[r15+16]
    mov rax,[r15+8]
    cmp [rdi+16],rax
    je .clear_right_field
    cmp qword [r12+{restoring}],0
    je __wbl_fail_96
    jmp .removed
.clear_right_field:
    mov qword [rdi+16],0
    call __wbl_structural_notice
.removed:
    mov rdi,r13
    call __wbl_structural_notice
    dec qword [r12+{sbase}]
    mov rax,[r12+{sbase}]
    imul rax,rax,24
    mov rdx,[r12+rax+{sedges}]
    mov [r15],rdx
    mov rdx,[r12+rax+{sedges}+8]
    mov [r15+8],rdx
    mov rdx,[r12+rax+{sedges}+16]
    mov [r15+16],rdx
    jmp .edge
.next:
    inc r14
    jmp .edge
.done:
    RESTORE
    ret

__wbl_structural_commit:
    SAVE
    mov r12,[rbp-8]
    call __wbl_structural_clear_index
    call __wbl_structural_next_epoch
    mov r13,[r12+{sbase}+16]
    mov qword [r12+{sbase}+8],1
    mov qword [r12+{sbase}+48],0
    mov rdi,r13
    cmp qword [r12+{sbase}+88],0
    jne .existing_head
    call __wbl_paer_touch
.existing_head:
    mov rdi,r13
    call __wbl_structural_remove_head
    mov rdi,r13
    call __wbl_release_descriptor_current
    lea rax,[rel structural_empty_anchor]
    mov [r13],rax
    mov qword [r13+8],0
    mov qword [r13+16],0
    mov qword [r13+24],0
    mov rax,[r13+32]
    or qword [rax+32],256
    mov rdi,r13
    call __wbl_structural_notice
    xor r14d,r14d
.edge:
    cmp r14,[r12+{sbase}+40]
    jae .done
    imul r15,r14,24
    lea r15,[r12+r15+{splan}]
    mov rdi,[r15+8]
    mov rsi,[r15+16]
    cmp qword [rdi+24],0
    jne __wbl_fail_96
    cmp qword [rsi+16],0
    jne __wbl_fail_96
    mov [rdi+24],rsi
    mov [rsi+16],rdi
    call __wbl_structural_notice_prefix
    mov rdi,rsi
    call __wbl_structural_notice
    mov rax,[r12+{sbase}]
    imul rax,rax,24
    mov rdx,[r15]
    mov [r12+rax+{sedges}],rdx
    mov rdx,[r15+8]
    mov [r12+rax+{sedges}+8],rdx
    mov rdx,[r15+16]
    mov [r12+rax+{sedges}+16],rdx
    inc qword [r12+{sbase}]
    inc r14
    jmp .edge
.done:
    mov qword [r12+{unique}],0
    call __wbl_structural_publish
    RESTORE
    ret
`)
}
