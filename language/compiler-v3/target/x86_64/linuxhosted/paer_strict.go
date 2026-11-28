package linuxhosted

import (
	"strconv"
	"strings"
)

// strictAssembly expands only private code-generation tokens. It introduces no
// source-language construct or descriptor field. SAVE/RESTORE include flags so
// journal barriers can be inserted immediately before native stores.
func (g *generator) strictAssembly(text string) {
	imageDescriptor := 0
	if g.instance != nil {
		imageDescriptor = g.baseContextBytes() + g.instance.offsets["desc_uefi_image_handle"]
	}
	privateEnd := moduleInstanceHeaderBytes
	if g.instance != nil {
		privateEnd = g.instance.privateEnd
	}
	offsets := map[string]int{
		"resultFrames": ContextResultFramesOffset, "stackBase": ContextNativeStackBaseOffset, "returnReserve": ContextReturnReserveOffset, "returnReserveFrames": ContextReturnReserveFramesOffset,
		"moduleImageDescriptor": imageDescriptor,
		"unique":                ContextUniqueOwnershipOffset, "contextBytes": g.executionContextBytes(), "privateContextBytes": g.baseContextBytes(), "instanceRegistry": ContextModuleRegistryOffset, "instanceHeaderStart": g.baseContextBytes(), "instanceHeaderEnd": g.baseContextBytes() + privateEnd, "jbase": ContextJournalBaseOffset, "jcapacity": ContextJournalCapacityOffset, "staticJournal": ContextSmallJournalOffset, "smallJournal": SmallJournalBytes, "managedDescs": ContextMemBlockDescsOffset, "managedPayloads": ContextMemBlockPayloadsOffset, "managedEnd": LegacyExecutionContextBytes, "native": ContextNativeOffset, "regions": ContextNativeRegionsOffset, "regionCapacity": NativeRegionCapacity,
		"depth": ContextPAERDepthOffset, "records": ContextPAERRecordsOffset,
		"count": ContextPAERRecordCountOffset, "marks": ContextPAERFrameStackOffset,
		"cursor": ContextJournalCursorOffset, "journal": ContextJournalOffset,
		"jframes": ContextJournalFramesOffset, "oframes": ContextOwnerFramesOffset,
		"rcounts": ContextReturnCountsOffset, "rpointers": ContextReturnPointersOffset,
		"owners": ContextOwnersOffset, "ocount": ContextOwnerCountOffset,
		"pins": ContextPinsOffset, "used": ContextMemBlockUsedOffset,
		"payloads": ContextMemBlockPayloadsOffset, "live": ContextAllocatorLiveBlocksOffset,
		"frees": ContextAllocatorFreesOffset, "restoring": ContextRestoringOffset,
		"peak": ContextJournalPeakOffset, "releaseOwner": ContextReleaseOwnerOffset,
		"recordCapacity": PAERRecordCapacity, "frameCapacity": PAERFrameCapacity,
		"ownerCapacity": PAEROwnerCapacity, "journalCapacity": PAERJournalBytes,
		"blockCount": MemoryBlockCount, "chainLimit": MemoryBlockCount + 2, "arenaBytes": MemoryArenaBytes,
	}
	for k, v := range offsets {
		text = strings.ReplaceAll(text, "{"+k+"}", strconv.Itoa(v))
	}
	regs := []string{"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"}
	for _, line := range strings.Split(text, "\n") {
		switch strings.TrimSpace(line) {
		case "VIEW_ASSIGN_PREFLIGHT":
			if g.usesViews() {
				g.line("    call __wbl_view_assignment_preflight")
			}
		case "VIEW_RAW_GUARD":
			if g.usesViews() {
				g.line("    call __wbl_view_raw_guard")
			}
		case "VIEW_PHYSICAL_OPERANDS":
			if g.usesViews() {
				g.line("    call __wbl_view_physical_operands")
			}
		case "VIEW_WRITABLE":
			if g.usesViews() {
				g.line("    call __wbl_view_require_writable")
			}
		case "VIEW_PIN_SAVE", "VIEW_PIN_RESTORE", "VIEW_PIN_RELEASE":
			if g.usesViews() {
				if strings.TrimSpace(line) == "VIEW_PIN_RESTORE" {
					g.line("    mov rdi, [r11 + 8]")
					g.line("    xor esi, esi")
					g.line("    mov edx, 1")
				} else if strings.TrimSpace(line) == "VIEW_PIN_RELEASE" {
					g.line("    mov rdi, [r11 + 8]")
					g.line("    mov rsi, -1")
					g.line("    xor edx, edx")
				} else {
					g.line("    mov rdi, [rbx + 8]")
					g.line("    mov esi, 1")
					g.line("    xor edx, edx")
				}
				g.line("    call __wbl_view_pin")
			}
		case "STRUCTURAL_UNLINKED_UNIQUE":
			if g.usesStructural() {
				g.line("    cmp qword [rax + %d], 1", g.structuralBase()+128)
				g.line("    jne .structural_alias_slow")
				g.line("    cmp qword [r13 + 16], 0")
				g.line("    jne .structural_alias_slow")
				g.line("    lea rdx, [rel structural_empty_anchor]")
				g.line("    cmp [r13], rdx")
				g.line("    jne .done")
				g.line(".structural_alias_slow:")
			}
		case "STRUCTURAL_INVALIDATE_R12":
			if g.usesStructural() {
				g.line("    mov qword [r12 + %d], 0", g.structuralBase()+128)
				g.line("    mov qword [r12 + %d], 1", g.structuralBase()+136)
			}
		case "STRUCTURAL_INVALIDATE_RAX":
			if g.usesStructural() {
				g.line("    mov qword [rax + %d], 0", g.structuralBase()+128)
				g.line("    mov qword [rax + %d], 1", g.structuralBase()+136)
			}
		case "STRUCTURAL_VALIDATE_WRITE":
			if g.usesStructural() {
				g.line("    call __wbl_structural_validate_write")
			}
		case "STRUCTURAL_METADATA_ONLY":
			if g.usesStructural() {
				g.line("    call __wbl_structural_metadata_only")
				g.line("    test eax, eax")
				g.line("    jnz .done")
			}
		case "STRUCTURAL_ALIAS_NOTIFY_GUARD":
			g.line("    cmp qword [rax + %d], 1", ContextUniqueOwnershipOffset)
			if g.usesStructural() {
				g.line("    jne .aliases_live")
				g.line("    cmp qword [rax + %d], 0", g.structuralBase())
				g.line("    je .done")
				g.line(".aliases_live:")
			} else {
				g.line("    je .done")
			}
		case "STRUCTURAL_NATIVE_ALIAS_PUBLICATION":
			if g.usesStructural() {
				g.line("    call __wbl_paer_notify_aliases")
			}
		case "STRUCTURAL_OWNED_WRITE":
			if g.usesStructural() {
				g.line("    call __wbl_structural_owned_write")
			}
		case "STRUCTURAL_NO_DETACH":
			if g.usesStructural() {
				g.line("    cmp qword [rdi + 16], 0")
				g.line("    jne __wbl_fail_96")
				g.line("    push rax")
				g.line("    lea rax, [rel structural_empty_anchor]")
				g.line("    cmp [rdi], rax")
				g.line("    pop rax")
				g.line("    je __wbl_fail_96")
			}
		case "STRUCTURAL_CHANGED_PAYLOAD":
			if g.usesStructural() {
				g.line("    mov rdi, r11")
				g.line("    call __wbl_structural_payload_changed")
				g.line("    test eax, eax")
				g.line("    jz .advance_node")
			}
		case "STRUCTURAL_RAW_GUARD":
			if g.usesStructural() {
				g.line("    call __wbl_structural_raw_guard")
			}
		case "STRUCTURAL_RAW_SCOPE":
			if g.usesStructural() {
				g.line("    call __wbl_structural_scope_range")
			}
		case "STRUCTURAL_RAW_NOTE":
			if g.usesStructural() {
				g.line("    call __wbl_structural_note_range")
			}
		case "STRUCTURAL_MEASURE_INLINE":
			if g.usesStructural() {
				g.line("    je .structural_measure_next")
			} else {
				g.line("    je .measured")
			}
		case "STRUCTURAL_MEASURE_NEXT":
			if g.usesStructural() {
				g.line(".structural_measure_next:")
			}
		case "STRUCTURAL_SAVE_INLINE":
			if g.usesStructural() {
				g.line("    je .structural_save_next")
			} else {
				g.line("    je .saved")
			}
		case "STRUCTURAL_SAVE_NEXT":
			if g.usesStructural() {
				g.line(".structural_save_next:")
			}
		case "STRUCTURAL_NODE_RESTORE_NOTICE":
			if g.usesStructural() {
				g.line("    mov rdi, r11")
				g.line("    call __wbl_structural_node_restore_notice")
			}
		case "STRUCTURAL_END_RANGE":
			if !g.usesStructural() {
				g.line("    cmp qword [r8], 0")
				g.line("    je .no")
			}
		case "STRUCTURAL_END_VALIDATE":
			if !g.usesStructural() {
				g.line("    cmp qword [rbx], 0")
				g.line("    je .owners")
			}
		case "STRUCTURAL_CLONE_CHAIN":
			if g.usesStructural() {
				g.line("    cmp qword [r13 + 24], 0")
				g.line("    jne .external")
			}
		case "STRUCTURAL_END_OWNER":
			if !g.usesStructural() {
				g.line("    cmp qword [rbx], 0")
				g.line("    je .next_owner")
			}
		case "STRUCTURAL_FRAME_ENTER":
			if g.usesStructural() {
				g.line("    call __wbl_structural_enter")
			}
		case "STRUCTURAL_BEGIN_EXIT":
			if g.usesStructural() {
				g.line("    call __wbl_structural_begin_exit")
			}
		case "STRUCTURAL_FINISH_EXIT":
			if g.usesStructural() {
				g.line("    call __wbl_structural_finish_exit")
			}
		case "STRUCTURAL_RESTORE_NOTIFY":
			if g.usesStructural() {
				g.line("    call __wbl_structural_restore_notice")
			} else {
				g.line("    call __wbl_display_mutated")
			}
		case "STRUCTURAL_INLINE_VIEW":
			if g.usesStructural() {
				g.line("    test rsi, rsi")
				g.line("    jnz .structural_node_payload")
				g.line("    lea rsi, [rbx + 8]")
				g.line("    mov r8d, 8")
				g.line(".structural_node_payload:")
			}
		case "SAVE":
			g.line("    pushfq")
			for _, r := range regs {
				g.line("    push %s", r)
			}
		case "RESTORE":
			for i := len(regs) - 1; i >= 0; i-- {
				g.line("    pop %s", regs[i])
			}
			g.line("    popfq")
		default:
			g.line("%s", line)
		}
	}
}

func (g *generator) emitStrictPAERRuntime() {
	g.emitJournalAllocationRuntime()
	g.emitStrictMemoryRuntime()
	g.emitStrictAliasRuntime()
	g.strictAssembly(`
__wbl_paer_copy_memory:
.words:
    cmp rcx, 8
    jb .bytes
    mov rax, [rsi]
    mov [rdi], rax
    add rsi, 8
    add rdi, 8
    sub rcx, 8
    jmp .words
.bytes:
    test rcx, rcx
    jz .done
    mov al, [rsi]
    mov [rdi], al
    inc rsi
    inc rdi
    dec rcx
    jmp .bytes
.done:
    ret
__wbl_paer_equal_memory:
.words:
    cmp rcx, 8
    jb .bytes
    mov rax, [rsi]
    cmp [rdi], rax
    jne .no
    add rsi, 8
    add rdi, 8
    sub rcx, 8
    jmp .words
.bytes:
    test rcx, rcx
    jz .yes
    mov al, [rsi]
    cmp [rdi], al
    jne .no
    inc rsi
    inc rdi
    dec rcx
    jmp .bytes
.yes:
    mov eax, 1
    ret
.no:
    xor eax, eax
    ret

; Old private entry is retained for native test/embedding callers that supply
; the explicit return list at exit. Generated source calls use enter_results.
__wbl_paer_enter:
    mov rdi, -1
    xor esi, esi
    jmp __wbl_paer_enter_results
__wbl_paer_enter_results:
    SAVE
    mov r12, [rbp - 8]
    mov rax, [r12 + {depth}]
    cmp rax, {frameCapacity}
    jae __wbl_fail_96
    mov [r12 + rax*8 + {rcounts}], rdi
    mov [r12 + rax*8 + {rpointers}], rsi
    mov qword [r12 + rax*8 + {returnReserveFrames}], 0
    mov rcx, [r12 + {count}]
    mov [r12 + rax*8 + {marks}], rcx
    mov rcx, [r12 + {cursor}]
    mov [r12 + rax*8 + {jframes}], rcx
    mov rcx, [r12 + {ocount}]
    mov [r12 + rax*8 + {oframes}], rcx
    inc qword [r12 + {depth}]
    cmp qword [r12 + rax*8 + {rcounts}], 0
    je .no_result_frame
    inc qword [r12 + {resultFrames}]
.no_result_frame:
    STRUCTURAL_FRAME_ENTER
    RESTORE
    ret

; rax=index, rdi=owner or0. Global registry records are56bytes. Active
; invocation owners supplement them, without altering Display Registry ABI.
__wbl_paer_owner_at:
    mov rcx, [rel wbl_display_registry_count]
    cmp rax, rcx
    jae .local
    imul rax, rax, 56
    mov rdi, [rbp - 8]
    add rax, [rdi + {instanceRegistry}]
    mov rdi, [rax]
    ret
.local:
    sub rax, rcx
    mov rdx, [rbp - 8]
    cmp rax, [rdx + {ocount}]
    jae .none
    mov rdi, [rdx + rax*8 + {owners}]
    ret
.none:
    xor edi, edi
    ret
__wbl_paer_register_owner:
    test rdi, rdi
    jz .ignored
    cmp qword [rdi + 32], 0
    je .ignored
    jmp __wbl_paer_register_temporary
.ignored:
    ret
__wbl_paer_register_temporary:
    SAVE
    test rdi, rdi
    jz .done
    mov r13, rdi
    ; A valid global Display record is already an entry in the owner census.
    ; Verify range, exact56-byte alignment and its descriptor back-pointer.
    ; This is deduplication, not a preservation or source-identity exception.
    mov rax, [r13 + 32]
    mov rdx, [rbp - 8]
    mov rdx, [rdx + {instanceRegistry}]
    cmp rax, rdx
    jb .locals
    sub rax, rdx
    mov rcx, [rel wbl_display_registry_count]
    imul rcx, rcx, 56
    cmp rax, rcx
    jae .locals
    xor edx, edx
    mov ecx, 56
    div rcx
    test rdx, rdx
    jnz .locals
    mov rax, [r13 + 32]
    cmp [rax], r13
    je .done
.locals:
    mov r12, [rbp - 8]
    xor r14d, r14d
.scan:
    cmp r14, [r12 + {ocount}]
    jae .append
    cmp [r12 + r14*8 + {owners}], r13
    je .done
    inc r14
    jmp .scan
.append:
    ; A newly adopted nonempty/native view invalidates the standalone unique-
    ; ownership proof. Empty compiler locals/temporaries cannot share payload.
    cmp qword [r13], 0
    je .links
    cmp qword [r13 + 8], 0
    jne .adopted
.links:
    cmp qword [r13 + 16], 0
    jne .adopted
    cmp qword [r13 + 24], 0
    je .append_owner
.adopted:
    mov qword [r12 + {unique}], 0
    STRUCTURAL_INVALIDATE_R12
.append_owner:
    mov rax, [r12 + {ocount}]
    cmp rax, {ownerCapacity}
    jae __wbl_fail_96
    mov [r12 + rax*8 + {owners}], r13
    inc qword [r12 + {ocount}]
.done:
    RESTORE
    ret

; Pin/unpin one original pool payload. A pinned retired allocation remains used
; (state2) until its last before-image is released. Restore resurrects state1.
; rdi=payload, rsi=+1/-1, rdx=restoreOriginal(0/1). All registers preserved.
__wbl_paer_pin:
    SAVE
    test rcx, rcx
    jz .done
    mov r12, [rbp - 8]
    lea rax, [r12 + {payloads}]
    cmp rdi, rax
    jb .done
    sub rdi, rax
    cmp rdi, {arenaBytes}
    jae .done
    mov r13, rdi
    add r13, rcx
    jc __wbl_fail_96
    cmp r13, {arenaBytes}
    ja __wbl_fail_96
    dec r13
    shr r13, 12
    shr rdi, 12
.slot:
    test rdx, rdx
    jz .delta
    mov qword [r12 + rdi*8 + {used}], 1
.delta:
    add [r12 + rdi*8 + {pins}], rsi
    cmp qword [r12 + rdi*8 + {pins}], 0
    jl __wbl_fail_96
    cmp qword [r12 + rdi*8 + {pins}], 0
    jne .next
    cmp qword [r12 + rdi*8 + {used}], 2
    jne .next
    mov qword [r12 + rdi*8 + {used}], 0
    inc qword [r12 + {frees}]
    dec qword [r12 + {live}]
.next:
    inc rdi
    cmp rdi, r13
    jbe .slot
.done:
    RESTORE
    ret

; A bounded native write may touch owned data, not the preservation engine
; or observation metadata. Backend internal stores do not enter this API.
__wbl_paer_guard_private_range:
    VIEW_RAW_GUARD
    SAVE
    test rsi, rsi
    jz .done
    mov r12, [rbp - 8]
    mov r13, rdi
    add r13, rsi
    jc __wbl_fail_96
    mov r14, rdi
    mov r15, rsi
    mov rax, [r12 + {jbase}]
    test rax, rax
    jz .context
    mov rcx, rax
    add rcx, [r12 + {jcapacity}]
    cmp r14, rcx
    jae .context
    cmp r13, rax
    ja __wbl_fail_96
.context:
    lea rax, [r12 + {privateContextBytes}]
    cmp r14, rax
    jae .display
    cmp r13, r12
    jbe .display
    lea rax, [r12 + {managedDescs}]
    cmp r14, rax
    jb __wbl_fail_96
    lea rax, [r12 + {managedEnd}]
    cmp r13, rax
    ja __wbl_fail_96
    ; Even the value arena is writable only through a current owned view.
    xor ebx, ebx
.owner:
    mov rax, rbx
    call __wbl_paer_owner_at
    test rdi, rdi
    jz __wbl_fail_96
    mov rsi, r14
    mov rdx, r15
    call __wbl_paer_owner_hits
    test eax, eax
    jnz .display
    inc rbx
    jmp .owner
.display:
    lea rax, [r12 + {instanceHeaderEnd}]
    cmp r14, rax
    jae .registry
    lea rax, [r12 + {instanceHeaderStart}]
    cmp r13, rax
    ja __wbl_fail_96
.registry:
    mov rax, [r12 + {instanceRegistry}]
    mov rcx, [rel wbl_display_registry_count]
    imul rcx, rcx, 56
    add rcx, rax
    cmp r14, rcx
    jae .local_displays
    cmp r13, rax
    ja __wbl_fail_96
.local_displays:
    xor ebx, ebx
.display_owner:
    mov rax, rbx
    call __wbl_paer_owner_at
    test rdi, rdi
    jz .done
    mov rax, [rdi + 32]
    test rax, rax
    jz .display_next
    lea rcx, [rax + 56]
    cmp r14, rcx
    jae .display_next
    cmp r13, rax
    ja __wbl_fail_96
.display_next:
    inc rbx
    jmp .display_owner
.done:
    RESTORE
    ret

__wbl_paer_owned_touch:
    call __wbl_paer_owned_snapshot
    STRUCTURAL_OWNED_WRITE
    ret

; Ordinary replacement enlists before-images without claiming it writes old
; backing. Bounded writers perform their own complete range preflight.
__wbl_paer_owned_snapshot:
    SAVE
    test rdi, rdi
    jz .done
    mov rax, [rdi + 32]
    test rax, rax
    jz .done
    mov rdi, [rax]
    call __wbl_paer_touch_aliases
.done:
    RESTORE
    ret

__wbl_paer_touch:
    SAVE
    ; Snapshot enrollment is read-only; actual writers validate separately.
    mov r12, [rbp - 8]
    cmp qword [r12 + {restoring}], 0
    jne .done
    mov r8, [r12 + {depth}]
    test r8, r8
    jz .done
    STRUCTURAL_METADATA_ONLY
    ; A valid owner first encountered through the established private touch
    ; entry must join the current frame census, just like generated bindings.
    call __wbl_paer_register_owner
    cmp qword [r12 + {unique}], 1
    je .returns_ready
    cmp qword [r12 + {resultFrames}], 0
    je .returns_ready
    ; With no published before-image there is nothing that could overwrite a
    ; returned alias. The post-publication refresh below still budgets every
    ; newly created record before its caller is allowed to mutate storage.
    cmp qword [r12 + {count}], 0
    je .returns_ready
    call __wbl_paer_refresh_return_reserves
.returns_ready:
    dec r8
    ; Only explicit actual results may skip a callee backup. Parent results
    ; were touched before entering this mark, including native GET calls.
    mov rcx, [r12 + r8*8 + {rcounts}]
    cmp rcx, -1
    je .find
    mov rsi, [r12 + r8*8 + {rpointers}]
.return_scan:
    test rcx, rcx
    jz .find
    dec rcx
    cmp [rsi + rcx*8], rdi
    je .done
    jmp .return_scan
.find:
    mov r9, [r12 + r8*8 + {marks}]
    mov r10, [r12 + {count}]
.scan:
    cmp r9, r10
    jae .snapshot
    mov r11, r9
    shl r11, 6
    cmp [r12 + r11 + {records}], rdi
    je .done
    inc r9
    jmp .scan
.snapshot:
    cmp r10, {recordCapacity}
    jae __wbl_fail_96
    mov r13, rdi
    mov r14, rdi
    mov r15, [r12 + {cursor}]
    ; First pass validates topology/space before publishing a mark or pin.
    xor ebx, ebx
    mov r9, r15
.measure:
    inc rbx
    cmp rbx, {chainLimit}
    ja __wbl_fail_96
    add r9, 80
    jc __wbl_fail_96
    cmp qword [r14], 0
    STRUCTURAL_MEASURE_INLINE
    add r9, [r14 + 8]
    jc __wbl_fail_96
    add r9, 15
    and r9, -16
    STRUCTURAL_MEASURE_NEXT
    mov r14, [r14 + 24]
    test r14, r14
    jnz .measure
.measured:
    cmp r9, {journalCapacity}
    ja __wbl_fail_96
    mov rdi, r9
    call __wbl_paer_reserve_journal
    mov r11, r10
    shl r11, 6
    lea r11, [r12 + r11 + {records}]
    mov [r11], r13
    lea rdi, [r11 + 8]
    mov rsi, r13
    mov ecx, 40
    call __wbl_paer_copy_memory
    mov [r11 + 48], r15
    mov [r11 + 56], r9
    mov r14, r13
.save_node:
    mov rbx, [r12 + {jbase}]
    add rbx, r15
    mov [rbx], r14
    lea rdi, [rbx + 8]
    mov rsi, r14
    mov ecx, 40
    call __wbl_paer_copy_memory
    mov qword [rbx + 48], 0
    mov qword [rbx + 56], 0
    mov qword [rbx + 64], 0
    mov qword [rbx + 72], 0
    mov rax, [r14 + 32]
    test rax, rax
    jz .no_generation
    mov rcx, [rax + 32]
    and ecx, 256
    mov [rbx + 64], rcx
    mov rax, [rax + 40]
    mov [rbx + 56], rax
.no_generation:
    VIEW_PIN_SAVE
    add r15, 80
    cmp qword [r14], 0
    STRUCTURAL_SAVE_INLINE
    mov rcx, [r14 + 8]
    mov [rbx + 48], rcx
    mov rsi, [r14]
    mov rdi, [r12 + {jbase}]
    add rdi, r15
    call __wbl_paer_copy_memory
    add r15, [r14 + 8]
    add r15, 15
    and r15, -16
    mov rdi, [r14]
    mov rsi, 1
    xor edx, edx
    mov rcx, [r14 + 8]
    call __wbl_paer_pin
    STRUCTURAL_SAVE_NEXT
    mov r14, [r14 + 24]
    test r14, r14
    jnz .save_node
.saved:
    mov [r12 + {cursor}], r15
    cmp r15, [r12 + {peak}]
    jbe .peak_done
    mov [r12 + {peak}], r15
.peak_done:
    inc qword [r12 + {count}]
    cmp qword [r12 + {unique}], 1
    je .done
    cmp qword [r12 + {resultFrames}], 0
    je .done
    call __wbl_paer_refresh_return_reserves
.done:
    RESTORE
    ret

; rdi owner, rsi address, rdx count -> eax intersects current physical payload.
; Does not follow logical offsets by native pointer addition.
__wbl_paer_range_hits:
    mov r8, rdi
    mov r9, rsi
    add r9, rdx
    jc __wbl_fail_96
    xor r10d, r10d
.next:
    test rdx, rdx
    jz .no
    inc r10
    cmp r10, {chainLimit}
    ja __wbl_fail_96
    mov rax, [r8]
    test rax, rax
    jnz .external
    lea rax, [r8 + 8]
    lea rcx, [rax + 8]
    jmp .compare
.external:
    cmp qword [r8 + 8], 0
    je .advance
    mov rcx, rax
    add rcx, [r8 + 8]
    jc __wbl_fail_96
.compare:
    cmp rax, r9
    jae .advance
    cmp rsi, rcx
    jb .yes
.advance:
    STRUCTURAL_END_RANGE
    mov r8, [r8 + 24]
    test r8, r8
    jnz .next
.no:
    xor eax, eax
    ret
.yes:
    mov eax, 1
    ret

; Include descriptor/link fields as well as payload in indirect-write coverage.
; rdi=owner,rsi=address,rdx=count; returned eax is boolean.
__wbl_paer_owner_hits:
    mov r8, rdi
    mov r9, rsi
    add r9, rdx
    jc __wbl_fail_96
    xor r10d, r10d
.node:
    test rdx, rdx
    jz .no
    inc r10
    cmp r10, {chainLimit}
    ja __wbl_fail_96
    lea rax, [r8 + 40]
    cmp r8, r9
    jae .payload
    cmp rsi, rax
    jb .yes
.payload:
    mov rax, [r8]
    test rax, rax
    jz .advance
    cmp qword [r8 + 8], 0
    je .advance
    mov rcx, rax
    add rcx, [r8 + 8]
    jc __wbl_fail_96
    cmp rax, r9
    jae .advance
    cmp rsi, rcx
    jb .yes
.advance:
    STRUCTURAL_END_RANGE
    mov r8, [r8 + 24]
    test r8, r8
    jnz .node
.no:
    xor eax, eax
    ret
.yes:
    mov eax, 1
    ret

__wbl_paer_raw_notify:
    SAVE
    mov r13, rdi
    mov r14, rsi
    xor r15d, r15d
.loop:
    mov rax, r15
    call __wbl_paer_owner_at
    test rdi, rdi
    jz .done
    mov r11, rdi
    mov rsi, r13
    mov rdx, r14
    call __wbl_paer_owner_hits
    test eax, eax
    jz .next
    mov rdi, r11
    call __wbl_display_mutated
.next:
    inc r15
    jmp .loop
.done:
    RESTORE
    ret

; Native raw destinations and descriptor aliases use the same owner census.
; rdi=raw start,rsi=byte count. No write or observer notification occurs here.
__wbl_paer_raw_touch:
    STRUCTURAL_RAW_GUARD
    STRUCTURAL_RAW_SCOPE
    ; An arbitrary raw address can change ownership topology. The proof is
    ; one-way for the execution-context lifetime and cannot be re-enabled by WBL.
    push rax
    mov rax, [rbp - 8]
    mov qword [rax + {unique}], 0
    STRUCTURAL_INVALIDATE_RAX
    pop rax
    call __wbl_paer_guard_private_range
    SAVE
    mov r13, rdi
    mov r14, rsi
    test r14, r14
    jz .done
    mov rax, r13
    add rax, r14
    jc __wbl_fail_96
    xor r15d, r15d
.owner:
    mov rax, r15
    call __wbl_paer_owner_at
    test rdi, rdi
    jz .done
    mov r11, rdi
    mov rsi, r13
    mov rdx, r14
    call __wbl_paer_owner_hits
    test eax, eax
    jz .next
    mov rdi, r11
    call __wbl_paer_touch
.next:
    inc r15
    jmp .owner
.done:
    mov rdi,r13
    mov rsi,r14
    STRUCTURAL_RAW_NOTE
    RESTORE
    ret
__wbl_paer_touch_aliases:
    SAVE
    sub rsp, 16
    mov r13, rdi
    call __wbl_paer_touch
    mov rax, [rbp - 8]
    cmp qword [rax + {unique}], 1
    je .done
    STRUCTURAL_UNLINKED_UNIQUE
    ; Retain all private-range validation, once per source node. Enrollment
    ; below is candidate-first and never re-walks an owner's own chain.
    mov rbx, r13
    mov qword [rsp], 0
.validate:
    inc qword [rsp]
    cmp qword [rsp], {chainLimit}
    ja __wbl_fail_96
    mov rdi, [rbx]
    mov rsi, [rbx + 8]
    test rdi, rdi
    jnz .guard
    lea rdi, [rbx + 8]
    mov esi, 8
.guard:
    call __wbl_paer_guard_private_range
    STRUCTURAL_END_VALIDATE
    mov rbx, [rbx + 24]
    test rbx, rbx
    jnz .validate
.owners:
    xor r14d, r14d
.owner:
    mov rax, r14
    call __wbl_paer_owner_at
    test rdi, rdi
    jz .done
    cmp rdi, r13
    je .next_owner
    mov r15, rdi
    mov rbx, r13
    mov qword [rsp], 0
.node:
    inc qword [rsp]
    cmp qword [rsp], {chainLimit}
    ja __wbl_fail_96
    mov rsi, [rbx]
    mov rdx, [rbx + 8]
    test rsi, rsi
    jnz .hit
    lea rsi, [rbx + 8]
    mov edx, 8
.hit:
    mov rdi, r15
    call __wbl_paer_owner_hits
    test eax, eax
    jnz .touch
    STRUCTURAL_END_OWNER
    mov rbx, [rbx + 24]
    test rbx, rbx
    jnz .node
    jmp .next_owner
.touch:
    mov rdi, r15
    call __wbl_paer_touch
.next_owner:
    inc r14
    jmp .owner
.done:
    add rsp, 16
    RESTORE
    ret
__wbl_paer_touch_all:
    SAVE
    xor r14d, r14d
.loop:
    mov rax, r14
    call __wbl_paer_owner_at
    test rdi, rdi
    jz .done
    call __wbl_paer_touch
    inc r14
    jmp .loop
.done:
    RESTORE
    ret

; Native bodies without their own notifications publish a changed owner's event
; once. Descriptor-aware helpers already notify and are not double-published.
__wbl_paer_native_publish:
    SAVE
    mov r12, [rbp - 8]
    mov rax, [r12 + {depth}]
    test rax, rax
    jz .done
    dec rax
    mov r14, [r12 + rax*8 + {marks}]
.loop:
    cmp r14, [r12 + {count}]
    jae .done
    mov r13, r14
    shl r13, 6
    lea r13, [r12 + r13 + {records}]
    mov rdi, r13
    call __wbl_paer_record_changed
    test eax, eax
    jz .next
    mov rdi, [r13]
    mov rax, [rdi + 32]
    test rax, rax
    jz .next
    mov rcx, [r13 + 48]
    mov r11, [r12 + {jbase}]
    mov rcx, [r11 + rcx + 56]
    cmp rcx, [rax + 40]
    jne .next
    call __wbl_display_mutated
    STRUCTURAL_NATIVE_ALIAS_PUBLICATION
.next:
    inc r14
    jmp .loop
.done:
    RESTORE
    ret

; rdi=root record -> eax=changed; compare exact descriptors and every old byte.
__wbl_paer_record_changed:
    push r12
    push r13
    push r14
    push r15
    mov r12, [rbp - 8]
    mov r13, rdi
    mov r14, [r13 + 48]
.loop:
    cmp r14, [r13 + 56]
    jae .same
    mov r15, [r12 + {jbase}]
    add r15, r14
    mov rdi, [r15]
    lea rsi, [r15 + 8]
    mov ecx, 40
    call __wbl_paer_equal_memory
    test eax, eax
    jz .changed
    mov rdi, [r15]
    mov rax, [rdi + 32]
    xor edx, edx
    test rax, rax
    jz .extent_compared
    mov rdx, [rax + 32]
    and edx, 256
.extent_compared:
    cmp rdx, [r15 + 64]
    jne .changed
    mov rcx, [r15 + 48]
    test rcx, rcx
    jz .advance
    mov rdi, [r15 + 8]
    lea rsi, [r15 + 80]
    call __wbl_paer_equal_memory
    test eax, eax
    jz .changed
.advance:
    add r14, [r15 + 48]
    add r14, 95
    and r14, -16
    jmp .loop
.same:
    xor eax, eax
    jmp .done
.changed:
    mov eax, 1
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    ret

__wbl_paer_exit:
    SAVE
    mov r12, [rbp - 8]
    mov r8, [r12 + {depth}]
    test r8, r8
    jz .done
    dec r8
    mov rax, [r12 + r8*8 + {rcounts}]
    cmp rax, -1
    je .legacy
    mov rdi, rax
    mov rsi, [r12 + r8*8 + {rpointers}]
.legacy:
    mov r14, rdi
    mov r15, rsi
    ; Release only this activation's contingency before detaching its results.
    ; All enclosing contingencies remain unavailable to ordinary allocations.
    mov rax, [r12 + r8*8 + {returnReserveFrames}]
    sub [r12 + {returnReserve}], rax
    mov qword [r12 + r8*8 + {returnReserveFrames}], 0
    mov qword [r12 + {restoring}], 1
    STRUCTURAL_BEGIN_EXIT
    call __wbl_paer_detach_conflicts
    mov r10, [r12 + {count}]
    mov r9, [r12 + r8*8 + {marks}]
.restore_loop:
    cmp r10, r9
    jbe .finish
    dec r10
    mov r13, r10
    shl r13, 6
    lea r13, [r12 + r13 + {records}]
    xor ecx, ecx
.skip_scan:
    cmp rcx, r14
    jae .restore
    mov rax, [r13]
    cmp [r15 + rcx*8], rax
    je .unpin_return
    inc rcx
    jmp .skip_scan
.restore:
    push r8
    push r9
    push r10
    mov rdi, r13
    call __wbl_paer_record_changed
    push rax
    ; Release the current value only when topology changed. Equal topology must
    ; retain its original allocations while original bytes are restored in place.
    mov rdi, [r13]
    mov rax, [r13 + 8]
    cmp [rdi], rax
    jne .release
    mov rax, [r13 + 32]
    cmp [rdi + 24], rax
    je .restore_nodes
.release:
    call __wbl_release_descriptor_current
.restore_nodes:
    mov rbx, [r13 + 48]
.node:
    cmp rbx, [r13 + 56]
    jae .nodes_done
    mov r11, [r12 + {jbase}]
    add r11, rbx
    STRUCTURAL_NODE_RESTORE_NOTICE
    mov rdi, [r11]
    lea rsi, [r11 + 8]
    mov ecx, 40
    call __wbl_paer_copy_memory
    mov rdi, [r11]
    mov rax, [rdi + 32]
    test rax, rax
    jz .extent_restored
    and qword [rax + 32], -257
    mov rdx, [r11 + 64]
    or [rax + 32], rdx
.extent_restored:
    VIEW_PIN_RESTORE
    mov rcx, [r11 + 48]
    test rcx, rcx
    jz .node_next
    mov rdi, [r11 + 8]
    lea rsi, [r11 + 80]
    call __wbl_paer_copy_memory
    mov rdi, [r11 + 8]
    xor esi, esi
    mov edx, 1
    mov rcx, [r11 + 48]
    call __wbl_paer_pin
.node_next:
    add rbx, [r11 + 48]
    add rbx, 95
    and rbx, -16
    jmp .node
.nodes_done:
    pop rax
    test rax, rax
    jz .restore_counters
    mov rdi, [r13]
    STRUCTURAL_RESTORE_NOTIFY
.restore_counters:
    pop r10
    pop r9
    pop r8
.unpin_return:
    mov rbx, [r13 + 48]
.unpin_loop:
    cmp rbx, [r13 + 56]
    jae .restore_loop
    mov r11, [r12 + {jbase}]
    add r11, rbx
    VIEW_PIN_RELEASE
    cmp qword [r11 + 8], 0
    je .unpin_next
    mov rdi, [r11 + 8]
    mov rsi, -1
    xor edx, edx
    mov rcx, [r11 + 48]
    call __wbl_paer_pin
.unpin_next:
    add rbx, [r11 + 48]
    add rbx, 95
    and rbx, -16
    jmp .unpin_loop
.finish:
    STRUCTURAL_FINISH_EXIT
    cmp qword [r12 + r8*8 + {rcounts}], 0
    je .no_result_frame
    dec qword [r12 + {resultFrames}]
.no_result_frame:
    mov [r12 + {count}], r9
    mov [r12 + {depth}], r8
    mov rax, [r12 + r8*8 + {jframes}]
    mov [r12 + {cursor}], rax
    mov r14, [r12 + r8*8 + {oframes}]
.temporary_cleanup:
    cmp r14, [r12 + {ocount}]
    jae .owners_done
    mov rdi, [r12 + r14*8 + {owners}]
    mov rax, [rdi + 32]
    test rax, rax
    jz .release_temporary
    ; Addressable compiler expression temporaries have a mandatory Display too.
    ; Their existing Temp|Compiler role and descriptor back-pointer identify
    ; them; ordinary owners/formal aliases must retain their caller's storage.
    cmp [rax], rdi
    jne .next_temporary
    mov rax, [rax + 32]
    and eax, 36
    cmp eax, 36
    jne .next_temporary
.release_temporary:
    call __wbl_release_descriptor_current
.next_temporary:
    inc r14
    jmp .temporary_cleanup
.owners_done:
    ; Releasing a temporary may clobber volatile r8. Depth was published at
    ; finish and remains the authoritative frame index.
    mov r8, [r12 + {depth}]
    mov rax, [r12 + r8*8 + {oframes}]
    mov [r12 + {ocount}], rax
    mov qword [r12 + {restoring}], 0
    cmp qword [r12 + {depth}], 0
    jne .done
    call __wbl_paer_release_journal
    cmp qword [r12 + {instanceHeaderStart} + 40], 1
    je .done
    mov qword [r12 + {stackBase}], 0
.done:
    RESTORE
    ret
`)
}
