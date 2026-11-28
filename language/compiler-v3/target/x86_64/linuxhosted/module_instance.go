package linuxhosted

import (
	"fmt"
	"sort"

	core "waferbyte/wbl/compiler-v3/ir"
	"waferbyte/wbl/compiler-v3/target/x86_64"
)

// The public five-field descriptor and seven-word Display record do not change.
// These two previously reserved private context slots identify this context's
// coallocated mutable instance and live registry. Immutable code/names are shared.
const (
	ContextModuleInstanceOffset = 112
	ContextModuleRegistryOffset = 120
	moduleInstanceHeaderBytes   = 64
	moduleInstanceInitOffset    = 40
	displayFlagInstance         = 128
)

type instanceObject struct {
	label         string
	offset, bytes int
}
type instanceStore struct {
	offset   int
	value    string
	relative bool
}
type moduleInstanceLayout struct {
	objects                              []instanceObject
	offsets                              map[string]int
	stores                               []instanceStore
	bytes, registryOffset, registryCount int
	privateEnd                           int
}

func (g *generator) baseContextBytes() int {
	if g.usesViews() {
		return g.viewBase() + viewContextBytes
	}
	if g.usesStructural() {
		return g.structuralBase() + structuralContextBytes
	}
	if g.profile == profileFreestanding {
		return ContextSmallJournalOffset + PAERJournalBytes
	}
	return ExecutionContextBytes
}
func (g *generator) indexModuleInstance() error {
	l := &moduleInstanceLayout{offsets: map[string]int{}, bytes: moduleInstanceHeaderBytes}
	add := func(name string, bytes int) int {
		off := l.bytes
		l.offsets[name] = off
		l.objects = append(l.objects, instanceObject{name, off, bytes})
		l.bytes += bytes
		return off
	}
	put := func(off int, value string, relative bool) {
		l.stores = append(l.stores, instanceStore{off, value, relative})
	}
	// Private expression-policy snapshots are compiler control metadata, not
	// descriptor fields or source variables. Keep module snapshots within the
	// native-write-protected header region; ordinary source storage follows.
	for _, m := range g.program.Modules {
		copyValues, actuals := x86_64.ByteCopyValues(moduleBlocks(m)), x86_64.CallArgumentValues(moduleBlocks(m))
		for _, b := range moduleBlocks(m) {
			for _, id := range collectBlockValues(b) {
				if copyValues[id] && !actuals[id] {
					add(label("value_extent", id), 8)
				}
			}
		}
	}
	l.privateEnd = l.bytes
	for _, m := range g.program.Modules {
		for _, v := range m.Variables {
			desc := g.descriptors[v.ID]
			off := add(desc, 40)
			if v.VariableKind == "hidden-literal" && !v.ExactBytes {
				put(off+8, "load:"+label("literal_seed", v.ID), false)
			}
			if v.ExactBytes && len(v.HiddenLiteralBytes) == 0 {
				put(off, "56", true)
			}
			if v.Storage != nil && v.Storage.Dynamic {
				put(off, "56", true)
			}
			if v.Storage != nil && !v.Storage.Dynamic {
				size, _ := storageBytes(*v.Storage)
				chunks := storageChunks(size)
				for i, chunk := range chunks {
					d := desc
					if i > 0 {
						d = fixedContinuationDescriptorLabel(v.ID, i+1)
						off = add(d, 40)
					}
					put(off, fixedStorageLabel(v.ID, i+1), true)
					put(off+8, fmt.Sprint(chunk), false)
					if i > 0 {
						left := desc
						if i > 1 {
							left = fixedContinuationDescriptorLabel(v.ID, i)
						}
						put(off+16, left, true)
					}
					if i+1 < len(chunks) {
						put(off+24, fixedContinuationDescriptorLabel(v.ID, i+2), true)
					}
					put(off+32, g.displays[v.ID], true)

				}
			}
			put(l.offsets[desc]+32, g.displays[v.ID], true)
		}
	}
	if g.isUEFI() {
		for _, name := range []string{"image_handle", "system_table", "entry_result"} {
			off := add("desc_uefi_"+name, 40)
			put(off+32, "display_uefi_"+name, true)
		}
	}
	l.registryOffset = l.bytes
	moduleIDs := map[string]int{}
	for i, m := range g.program.Modules {
		moduleIDs[m.ID] = i + 1
	}
	record := func(name, desc, id, module, source string, flags int, fixed uint64) {
		off := add(name, 56)
		slot := l.registryCount
		l.registryCount++
		put(off, desc, true)
		put(off+8, id, false)
		put(off+16, module, false)
		put(off+24, source, false)
		// Encode registry slot in otherwise unused high bits; low flags retain V1 meanings.
		put(off+32, fmt.Sprint(uint64(flags|displayFlagInstance)|(uint64(slot)<<32)), false)
		put(off+48, fmt.Sprint(fixed), false)
	}
	id := 1
	for _, m := range g.program.Modules {
		for _, v := range m.Variables {
			flags, fixed := g.displayFlags(v)
			record(g.displays[v.ID], g.descriptors[v.ID], fmt.Sprint(id), fmt.Sprint(moduleIDs[m.ID]), displayNameLabel(v.ID), flags, fixed)
			id++
		}
	}
	if g.isUEFI() {
		for i, name := range []string{"image_handle", "system_table", "entry_result"} {
			flags := displayFlagEnv | displayFlagCompiler
			if i == 2 {
				flags |= displayFlagTemp
			}
			record("display_uefi_"+name, "desc_uefi_"+name, fmt.Sprint(900001+i), "0", "display_name_uefi_"+name, flags, 0)
		}
	}
	// Module-initialization call values are private, context-owned descriptors.
	// Register their Display records with the existing owner census, after all
	// source variables so source-visible IDs and name ownership stay unchanged.
	for _, m := range g.program.Modules {
		values := x86_64.CallArgumentValues(moduleBlocks(m))
		for _, b := range moduleBlocks(m) {
			for _, v := range collectBlockValues(b) {
				if values[v] {
					name := "0"
					if g.isStructuralValue(&core.Reference{Kind: "value", ID: v}) {
						name = "structural_expression_name"
					}
					record(label("display_value", v), label("value", v), fmt.Sprint(id), fmt.Sprint(moduleIDs[m.ID]), name, displayFlagTemp|displayFlagCompiler, 0)
					id++
				}
			}
		}
	}
	for _, m := range g.program.Modules {
		for _, v := range m.Variables {
			if v.Storage != nil && !v.Storage.Dynamic {
				size, _ := storageBytes(*v.Storage)
				for i, n := range storageChunks(size) {
					bytes := int(n)
					if v.ExactBytes {
						bytes = (bytes + 7) &^ 7
					}
					add(fixedStorageLabel(v.ID, i+1), bytes)
				}
			}
		}
	}
	for _, m := range g.program.Modules {
		callValues := x86_64.CallArgumentValues(moduleBlocks(m))
		for _, b := range moduleBlocks(m) {
			for _, v := range collectBlockValues(b) {
				name := label("value", v)
				if _, ok := l.offsets[name]; !ok {
					off := add(name, 40)
					if callValues[v] {
						put(off+32, label("display_value", v), true)
					}
				}
			}
		}
	}
	l.bytes = x86_64.Align16(l.bytes)
	if int64(g.baseContextBytes())+int64(l.bytes) > 2147483647 {
		return g.capabilityError("module instance exceeds x86-64 context displacement capacity")
	}
	g.instance = l
	return nil
}
func (g *generator) emitInstanceAddress(reg, name string) {
	off, ok := g.instance.offsets[name]
	if !ok {
		g.recordInternalError("unindexed module instance object: %s", name)
		return
	}
	g.emitLoadCurrentContext(reg)
	g.line("    add %s, %d", reg, g.baseContextBytes()+off)
}
func (g *generator) emitModuleInstanceData() {
	if g.usesViews() {
		g.line("wbl_view_debug_layout:")
		for _, v := range []int{1, g.viewBase() + 128, ContextMemBlockPayloadsOffset, ContextMemBlockUsedOffset, g.baseContextBytes() + g.instance.registryOffset, g.instance.registryCount, MemoryBlockCount, 104} {
			g.line("    dq %d", v)
		}
	}
	g.line("wbl_module_instance_bytes: dq %d", g.instance.bytes)
	g.line("wbl_module_instance_context_offset: dq %d", g.baseContextBytes())
	g.line("__wbl_module_instance_cookie: dq 1")
	g.line("wbl_display_registry_base: dq wbl_display_registry_begin")
	g.line("wbl_display_registry_count: dq %d", g.instance.registryCount)
	for _, m := range g.program.Modules {
		for _, v := range m.Variables {
			g.line("%s: db '%s', 0", displayNameLabel(v.ID), displayNameText(v))
			if v.VariableKind == "hidden-literal" {
				if v.ExactBytes {
					g.line("%s:", label("literal_seed", v.ID))
					for j := 0; j < len(v.HiddenLiteralBytes); j += 8 {
						var word uint64
						for k := 0; k < 8 && j+k < len(v.HiddenLiteralBytes); k++ {
							word |= uint64(v.HiddenLiteralBytes[j+k]) << (8 * k)
						}
						g.line("    dq %d", word)
					}
				} else {
					g.line("%s: dq %s", label("literal_seed", v.ID), decimalU64(v.HiddenLiteralDecimal))
				}
			}
		}
	}
	if g.isUEFI() {
		for _, n := range []string{"image_handle", "system_table", "entry_result"} {
			g.line("display_name_uefi_%s: db 'uefi.%s', 0", n, n)
		}
	}
}
func (g *generator) emitModuleInstanceBSS() {
	g.line("__wbl_default_module_instance: resb %d", moduleInstanceHeaderBytes)
	if g.instance.registryCount == 0 {
		g.line("wbl_display_registry_begin:")
	}
	objects := append([]instanceObject(nil), g.instance.objects...)
	sort.Slice(objects, func(i, j int) bool { return objects[i].offset < objects[j].offset })
	cursor := moduleInstanceHeaderBytes
	for _, o := range objects {
		if o.offset > cursor {
			g.line("resb %d", o.offset-cursor)
		}
		if g.instance.registryCount > 0 && o.offset == g.instance.registryOffset {
			g.line("wbl_display_registry_begin:")
		}
		g.line("%s: resb %d", o.label, o.bytes)
		cursor = o.offset + o.bytes
	}
	if cursor < g.instance.bytes {
		g.line("resb %d", g.instance.bytes-cursor)
	}
}
func (g *generator) emitModuleInstanceRuntime() {
	// Only rax/r11/flags are volatile, matching context-identity initialization.
	g.line("__wbl_module_instance_ensure:")
	g.emitLoadCurrentContext("r11")
	g.line("    lea rax, [r11 + %d]", g.baseContextBytes())
	g.line("    cmp qword [r11 + %d], 0", ContextModuleInstanceOffset)
	g.line("    je .initialize")
	g.line("    cmp [r11 + %d], rax", ContextModuleInstanceOffset)
	g.line("    jne __wbl_fail_96")
	g.line("    cmp [rax], r11")
	g.line("    jne __wbl_fail_96")
	g.line("    push rdx")
	g.line("    mov rdx, [r11 + %d]", ContextIdentityOffset)
	g.line("    cmp [rax + 8], rdx")
	g.line("    jne .bad")
	g.line("    lea rdx, [rel __wbl_module_instance_cookie]")
	g.line("    cmp [rax + 16], rdx")
	g.line("    jne .bad")
	g.line("    lea rdx, [rax + %d]", g.instance.registryOffset)
	g.line("    cmp [r11 + %d], rdx", ContextModuleRegistryOffset)
	g.line("    jne .bad")
	g.line("    pop rdx")
	g.line("    ret")
	g.line(".bad:")
	g.line("    pop rdx")
	g.line("    jmp __wbl_fail_96")
	g.line(".initialize:")
	g.line("    cmp qword [rax], 0")
	g.line("    jne __wbl_fail_96")
	g.line("    cmp qword [r11 + %d], 0", ContextModuleRegistryOffset)
	g.line("    jne __wbl_fail_96")
	g.line("    push rdx")
	g.line("    mov [rax], r11")
	g.line("    mov rdx, [r11 + %d]", ContextIdentityOffset)
	g.line("    mov [rax + 8], rdx")
	g.line("    lea rdx, [rel __wbl_module_instance_cookie]")
	g.line("    mov [rax + 16], rdx")
	g.line("    mov [r11 + %d], rax", ContextModuleInstanceOffset)
	g.line("    lea rdx, [rax + %d]", g.instance.registryOffset)
	g.line("    mov [r11 + %d], rdx", ContextModuleRegistryOffset)
	for _, s := range g.instance.stores {
		if s.relative {
			off, ok := g.instance.offsets[s.value]
			if s.value == "56" {
				off = 56
				ok = true
			}
			if !ok {
				g.recordInternalError("unknown instance relocation %s", s.value)
				return
			}
			g.line("    lea rax, [r11 + %d]", g.baseContextBytes()+off)
		} else if len(s.value) > 5 && s.value[:5] == "load:" {
			g.line("    mov rax, [rel %s]", s.value[5:])
		} else if stringsIsZero(s.value) {
			continue
		} else if len(s.value) > 0 && (s.value[0] < '0' || s.value[0] > '9') {
			g.line("    lea rax, [rel %s]", s.value)
		} else {
			g.line("    mov rax, %s", s.value)
		}
		g.line("    mov [r11 + %d], rax", g.baseContextBytes()+s.offset)
	}
	// Literal seeds are immutable compiled data. Copy their exact bytes once
	// per module instance, using the existing bounded internal copy routine.
	// Payload chunks for one fixed literal are contiguous; only the last chunk
	// has non-meaningful word-alignment padding. No per-word instruction growth.
	g.line("    push rcx")
	g.line("    push rdi")
	g.line("    push rsi")
	for _, m := range g.program.Modules {
		for _, v := range m.Variables {
			if !v.ExactBytes || len(v.HiddenLiteralBytes) == 0 {
				continue
			}
			g.line("    lea rsi, [rel %s]", label("literal_seed", v.ID))
			g.line("    lea rdi, [r11 + %d]", g.baseContextBytes()+g.instance.offsets[fixedStorageLabel(v.ID, 1)])
			g.line("    mov rcx, %d", len(v.HiddenLiteralBytes))
			g.line("    call __wbl_paer_copy_memory")
		}
	}
	g.line("    pop rsi")
	g.line("    pop rdi")
	g.line("    pop rcx")
	g.line("    pop rdx")
	g.line("    ret")
	// Validate formal aliases that point into another instance's owned descriptors.
	// External embedding descriptors and private temporaries retain their V1 contract.
	g.line("__wbl_module_alias_check:")
	g.line("    push rax")
	g.line("    push rcx")
	g.line("    push rdx")
	g.line("    push r11")
	g.line("    mov rax, [rdi + 32]")
	g.line("    test rax, rax")
	g.line("    jz .ok")
	g.line("    mov rdx, [rax + 32]")
	g.line("    test rdx, %d", displayFlagInstance)
	g.line("    jz .ok")
	g.line("    shr rdx, 32")
	g.line("    imul rdx, 56")
	g.line("    sub rax, rdx")
	g.line("    sub rax, %d", g.instance.registryOffset)
	g.emitLoadCurrentContext("r11")
	g.line("    cmp [rax], r11")
	g.line("    jne .reject")
	g.line("    mov rcx, [r11 + %d]", ContextIdentityOffset)
	g.line("    cmp [rax + 8], rcx")
	g.line("    jne .reject")
	g.line("    cmp [r11 + %d], rax", ContextModuleInstanceOffset)
	g.line("    jne .reject")
	g.line(".ok:")
	g.line("    pop r11")
	g.line("    pop rdx")
	g.line("    pop rcx")
	g.line("    pop rax")
	g.line("    ret")
	g.line(".reject:")
	g.line("    pop r11")
	g.line("    pop rdx")
	g.line("    pop rcx")
	g.line("    pop rax")
	g.line("    jmp __wbl_fail_96")
	g.emitModuleInitializer()
	g.emitModuleDestroy()
}
func stringsIsZero(s string) bool { return s == "0" }
func (g *generator) emitModuleInitializer() {
	g.line("__wbl_module_initialize:")
	g.emitLoadCurrentContext("r11")
	g.line("    cmp qword [r11 + %d], 3", g.baseContextBytes()+moduleInstanceInitOffset)
	g.line("    je __wbl_fail_96")
	g.line("    cmp qword [r11 + %d], 0", g.baseContextBytes()+moduleInstanceInitOffset)
	g.line("    jne __wbl_module_initialize_ready")
	g.line("    mov rax, r11")
	g.line("    push rbp")
	g.line("    mov rbp, rsp")
	g.line("    sub rsp, 16")
	g.line("    mov [rbp - 8], rax")
	g.strictAssembly("SAVE")
	g.line("    mov qword [r11 + %d], 1", g.baseContextBytes()+moduleInstanceInitOffset)
	for _, m := range g.moduleInitOrder() {
		if len(moduleBlocks(m)) == 0 {
			continue
		}
		end := label("init_done", m.ID)
		g.initExit = end
		g.currentInit = true
		for _, b := range moduleBlocks(m) {
			g.emitBlock(b)
		}
		g.currentInit = false
		g.initExit = ""
		g.line("%s:", end)
	}
	g.emitLoadCurrentContext("r11")
	g.line("    mov qword [r11 + %d], 2", g.baseContextBytes()+moduleInstanceInitOffset)
	g.strictAssembly("RESTORE")
	g.line("    leave")
	g.line("    ret")
	g.line("__wbl_module_initialize_ready:")
	g.line("    ret")
}

// Private native embedding helper. The caller owns the current frame/context and
// must have returned from all WBL calls and closed external resources first.
// No per-function allocation, copying, shared-instance lock, or source syntax.
func (g *generator) emitModuleDestroy() {
	g.line("__wbl_module_context_destroy:")
	g.strictAssembly("SAVE")
	g.emitLoadCurrentContext("r12")
	g.line("    cmp qword [r12 + %d], 0", ContextPAERDepthOffset)
	g.line("    jne __wbl_fail_96")
	g.line("    cmp qword [r12 + %d], 0", ContextModuleInstanceOffset)
	g.line("    je .unissued")
	g.line("    call __wbl_module_instance_ensure")
	g.line(".unissued:")
	g.line("    cmp qword [r12 + %d], 0", ContextNativeOffset)
	g.line("    jne __wbl_fail_96")
	g.line("    xor ecx, ecx")
	g.line(".regions:")
	g.line("    imul rax, rcx, 24")
	g.line("    cmp qword [r12 + rax + %d], 0", ContextNativeRegionsOffset)
	g.line("    jne __wbl_fail_96")
	g.line("    inc rcx")
	g.line("    cmp rcx, %d", NativeRegionCapacity)
	g.line("    jb .regions")

	if g.isUEFI() {
		g.line("    call __wbl_native_release_workspace")
	}
	g.line("    call __wbl_paer_release_journal")
	g.line("    mov rdi, r12")
	g.line("    mov rcx, %d", g.executionContextBytes()/32)
	g.line(".zero:")
	for _, n := range []int{0, 8, 16, 24} {
		g.line("    mov qword [rdi + %d], 0", n)
	}
	g.line("    add rdi, 32")
	g.line("    dec rcx")
	g.line("    jnz .zero")
	if g.executionContextBytes()%32 != 0 {
		for n := 0; n < g.executionContextBytes()%32; n += 8 {
			g.line("    mov qword [rdi + %d], 0", n)
		}
	}
	g.strictAssembly("RESTORE")
	g.line("    ret")
}
