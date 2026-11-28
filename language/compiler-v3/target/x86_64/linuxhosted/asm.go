package linuxhosted

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"waferbyte/wbl/compiler-v3/diagnostics"
	core "waferbyte/wbl/compiler-v3/ir"
	"waferbyte/wbl/compiler-v3/systemdebugmap"
	"waferbyte/wbl/compiler-v3/target/x86_64"
	"waferbyte/wbl/compiler-v3/target/x86_64/machine"
)

type AssemblyOptions struct {
	SourcePath      string
	Entry           string
	EntryKind       string
	UEFITest        bool
	DebugRendezvous string
}

const (
	profileHosted       = "hosted"
	profileFreestanding = "freestanding"
	profileUEFI         = "uefi"
	profileUEFITest     = "uefi-test"

	displayFlagDynamic  = 1
	displayFlagFixed    = 2
	displayFlagTemp     = 4
	displayFlagHidden   = 8
	displayFlagEnv      = 16
	displayFlagCompiler = 32
	displayFlagOrdinary = 64
	// Value-associated representation policy, never a string type or length.
	displayFlagExactBytes = 256
)

type generator struct {
	numericViewReads     map[string]bool
	viewChecked          bool
	viewEnabled          bool
	emittingViewWrappers bool
	structuralChecked    bool
	structuralEnabled    bool
	structuralValues     map[string]bool
	structuralEffects    map[string]*structuralEffect
	program              *core.Program
	x86                  machine.Program
	currentSect          int
	sectionIndex         map[string]int
	globals              map[string]bool
	labelScope           string
	descriptors          map[string]string
	displays             map[string]string
	storage              map[string]string
	functions            map[string]*core.Function
	functionLabs         map[string]string
	valueSlots           map[string]int
	valueExtentSlots     map[string]int
	localSlots           map[string]x86_64.FrameLocalSlot
	frameSize            int
	stackGuardSequence   int
	bindingIndex         map[string]map[string]int
	currentFn            *core.Function
	currentInit          bool
	initExit             string
	entryName            string
	entryKind            string
	targetName           string
	profile              string
	debugRendezvous      bool
	currentSource        *machine.SourceProvenance
	nativeEffects        x86_64.NativeEffects
	instance             *moduleInstanceLayout
	internalError        *diagnostics.Diagnostic
}

func GenerateAssembly(program *core.Program, options AssemblyOptions) (string, error) {
	x86Program, err := GenerateX86Program(program, options)
	if err != nil {
		return "", err
	}
	return machine.RenderNASM(x86Program, machine.NASMOptions{TargetName: TargetName, SourcePath: options.SourcePath}), nil
}

func GenerateFreestandingAssembly(program *core.Program, options AssemblyOptions) (string, error) {
	if strings.TrimSpace(options.Entry) == "" {
		return "", &Diagnostic{Message: fmt.Sprintf("%s V3-09: freestanding build requires --entry alias.Callable", FreestandingTargetName)}
	}
	x86Program, err := GenerateFreestandingX86Program(program, options)
	if err != nil {
		return "", err
	}
	return machine.RenderNASM(x86Program, machine.NASMOptions{TargetName: FreestandingTargetName, SourcePath: options.SourcePath}), nil
}

func GenerateUEFIAssembly(program *core.Program, options AssemblyOptions) (string, error) {
	if strings.TrimSpace(options.Entry) == "" {
		return "", &Diagnostic{Message: fmt.Sprintf("%s V3-10: UEFI build requires --entry alias.Callable", UEFITargetName)}
	}
	profile := profileUEFI
	if options.UEFITest {
		profile = profileUEFITest
	}
	x86Program, err := generateX86Program(program, options, UEFITargetName, profile)
	if err != nil {
		return "", err
	}
	return machine.RenderNASM(x86Program, machine.NASMOptions{TargetName: UEFITargetName, SourcePath: options.SourcePath}), nil
}

func GenerateX86Program(program *core.Program, options AssemblyOptions) (machine.Program, error) {
	return generateX86Program(program, options, TargetName, profileHosted)
}

func GenerateFreestandingX86Program(program *core.Program, options AssemblyOptions) (machine.Program, error) {
	if strings.TrimSpace(options.Entry) == "" {
		return machine.Program{}, &Diagnostic{Message: fmt.Sprintf("%s V3-09: freestanding build requires --entry alias.Callable", FreestandingTargetName)}
	}
	return generateX86Program(program, options, FreestandingTargetName, profileFreestanding)
}

func GenerateUEFIX86Program(program *core.Program, options AssemblyOptions) (machine.Program, error) {
	if strings.TrimSpace(options.Entry) == "" {
		return machine.Program{}, &Diagnostic{Message: fmt.Sprintf("%s V3-10: UEFI build requires --entry alias.Callable", UEFITargetName)}
	}
	profile := profileUEFI
	if options.UEFITest {
		profile = profileUEFITest
	}
	return generateX86Program(program, options, UEFITargetName, profile)
}

func generateX86Program(program *core.Program, options AssemblyOptions, targetName string, profile string) (machine.Program, error) {
	if err := Verify(program); err != nil {
		return machine.Program{}, err
	}
	if err := verifyLinuxEnvironment(program, targetName); err != nil {
		return machine.Program{}, err
	}
	nativeEffects, err := x86_64.AuthenticatedNativeEffects()
	if err != nil {
		return machine.Program{}, capabilityError("native effect metadata: %v", err)
	}
	g := &generator{
		nativeEffects:   nativeEffects,
		program:         program,
		x86:             machine.Program{},
		currentSect:     -1,
		sectionIndex:    map[string]int{},
		globals:         map[string]bool{},
		descriptors:     map[string]string{},
		displays:        map[string]string{},
		storage:         map[string]string{},
		functions:       map[string]*core.Function{},
		functionLabs:    map[string]string{},
		bindingIndex:    map[string]map[string]int{},
		entryName:       options.Entry,
		entryKind:       options.EntryKind,
		targetName:      targetName,
		profile:         profile,
		debugRendezvous: options.DebugRendezvous != "",
	}
	g.index()
	if err := g.indexModuleInstance(); err != nil {
		return machine.Program{}, err
	}
	if options.Entry != "" {
		if _, err := g.resolveEntry(); err != nil {
			return machine.Program{}, err
		}
	}
	g.emitHeader(options)
	g.emitData()
	g.emitBSS()
	g.emitText()
	return g.emittedProgram()
}

func (g *generator) emittedProgram() (machine.Program, error) {
	if g.internalError != nil {
		return machine.Program{}, g.internalError
	}
	return g.x86, nil
}

func (g *generator) recordInternalError(format string, args ...interface{}) {
	if g.internalError == nil {
		g.internalError = &diagnostics.Diagnostic{Category: "E-INTERNAL", Code: "E-INTERNAL", Message: fmt.Sprintf(format, args...)}
	}
}

func (g *generator) index() {
	for _, module := range g.program.Modules {
		for _, variable := range module.Variables {
			base := label("desc", variable.ID)
			g.descriptors[variable.ID] = base
			g.displays[variable.ID] = label("display", variable.ID)
			if variable.Storage != nil && !variable.Storage.Dynamic {
				size, _ := storageBytes(*variable.Storage)
				if size > 0 {
					g.storage[variable.ID] = label("storage", variable.ID)
				}
			}
		}
	}
	for _, fn := range g.program.Functions {
		g.functions[fn.ID] = fn
		g.functionLabs[fn.ID] = label("fn", fn.ID)
		indexes := map[string]int{}
		for _, binding := range fn.Bindings {
			// Actual call slots contain every input followed by every result,
			// even when one formal binding has both roles. Unique-binding
			// ordinal is not the stack slot of a later result-only binding.
			if binding.Input {
				indexes[binding.ID] = binding.ParamIndex
			} else {
				indexes[binding.ID] = len(fn.InputIDs) + binding.ResultIndex
			}
		}
		g.bindingIndex[fn.ID] = indexes
	}
}

func (g *generator) emitHeader(options AssemblyOptions) {
	g.line("; generated by wblc for %s", g.targetName)
	if options.SourcePath != "" {
		g.line("; source: %s", options.SourcePath)
	}
	switch g.profile {
	case profileFreestanding:
		g.line("; freestanding target: NASM text rendering for oracle/inspection; no Linux runtime services")
	case profileUEFI:
		g.line("; UEFI target: NASM text rendering for oracle/inspection")
	case profileUEFITest:
		g.line("; UEFI QEMU test target: includes debug-exit instrumentation")
	default:
		g.line("; hosted development target: NASM text rendering for oracle/inspection")
	}
	g.line("; source application numeric literals are data descriptors, not code immediates")
	g.line("default rel")
	g.line("global wbl_display_observer")
	g.line("global wbl_display_registry_base")
	g.line("global wbl_display_registry_count")
	g.line("global wbl_execution_context_size")
	g.line("global wbl_execution_context_alignment")
	g.line("global wbl_default_context")
	g.line("global wbl_fault_site")
	g.line("")
}

func (g *generator) emitData() {
	g.line("section .data")
	g.line("wbl_execution_context_size: dq %d", g.executionContextBytes())
	g.line("wbl_execution_context_alignment: dq %d", ExecutionContextAlignmentBytes)
	g.line("__wbl_context_next_identity: dq 1")
	if g.profile == profileFreestanding {
		g.line("; initialization flag is per execution-context module instance")
	} else if g.isUEFI() {
		g.line("; initialization flag is per execution-context module instance")
		g.line("wbl_uefi_status: dq 0")
		g.line("wbl_uefi_saved_rsp: dq 0")
	} else {
		g.line("host_exit_code: dq 0")
		g.emitHostedStartupData()
		g.emitHostedResourceData()
	}
	g.line("wbl_display_observer: dq 0")
	g.line("dynamic_empty_anchor: dq 0")
	if g.usesStructural() {
		g.line("structural_empty_anchor: dq 0")
		g.line("structural_expression_name: db '$structural-expression', 0")
		g.emitStructuralCatalog()
	}
	g.line("")
	g.emitModuleInstanceData()
	g.line("")
}

func (g *generator) displayFlags(variable *core.Variable) (int, uint64) {
	flags := displayFlagOrdinary
	if variable.ExactBytes {
		flags |= displayFlagExactBytes
	}
	fixed := uint64(0)
	if variable.VariableKind == "hidden-literal" {
		flags &^= displayFlagOrdinary
		flags |= displayFlagHidden | displayFlagCompiler
	}
	if variable.Storage != nil {
		if variable.Storage.Dynamic {
			flags |= displayFlagDynamic
		} else {
			flags |= displayFlagFixed
			fixed, _ = storageBytes(*variable.Storage)
		}
	}
	return flags, fixed
}

func (g *generator) emitBSS() {
	g.line("section .bss")
	g.line("align 16")
	g.line("wbl_default_context: resb %d", ContextFaultSiteOffset)
	g.line("wbl_fault_site: resq 1")
	g.line("resb %d", g.baseContextBytes()-ContextFaultSiteOffset-8)
	g.emitModuleInstanceBSS()
	g.line("")
}

func (g *generator) emitText() {
	g.line("section .text")
	if g.profile == profileFreestanding {
		g.emitFreestandingText()
		return
	}
	if g.isUEFI() {
		g.emitUEFIText()
		return
	}
	g.line("global _start")
	g.line("_start:")
	g.line("    mov qword [rel wbl_default_context + %d], 1", ContextUniqueOwnershipOffset)
	// Linux's original RSP is authoritative before any generated prologue/call.
	g.line("    mov rdi, rsp")
	g.line("    call __wbl_host_capture_startup")
	g.line("    lea rax, [wbl_default_context]")
	g.emitEntryFrameWithContext("rax")
	g.line("    mov qword [host_exit_code], 0")
	g.line("    call __wbl_context_identity_ensure")
	g.line("    call __wbl_module_initialize")

	if g.entryName != "" {
		fn, err := g.resolveEntry()
		if err != nil {
			g.line("    ; entry resolution error: %s", err.Error())
			g.line("    jmp __wbl_fail_96")
		} else {
			g.emitLoadCurrentContext("rax")
			g.line("    push rax")
			g.line("    call %s", g.functionLabs[fn.ID])
			g.line("    add rsp, 8")
			g.line("    jmp __wbl_host_exit")
		}
		g.line("")
		for _, fn := range g.program.Functions {
			g.emitFunction(fn)
		}
		g.emitRuntime()
		return
	}
	g.line("    jmp __wbl_host_exit")
	g.line("")
	for _, fn := range g.program.Functions {
		g.emitFunction(fn)
	}
	g.emitRuntime()
}

func (g *generator) emitFreestandingText() {
	g.line("global wbl_freestanding_entry")
	g.line("global wbl_freestanding_entry_with_context")
	g.line("wbl_freestanding_entry:")
	g.line("    mov rax, 0")
	g.line("    jmp wbl_freestanding_entry_context_ready")
	g.line("wbl_freestanding_entry_with_context:")
	g.line("    mov rax, rsi")
	g.line("wbl_freestanding_entry_context_ready:")
	g.emitEntryFrameWithContext("rax")
	g.emitLoadCurrentContext("rax")
	g.line("    mov [rax + %d], rbp", ContextEntryRBPOffset)
	g.line("    mov [rax + %d], rdi", ContextEnvironmentOffset)
	g.line("    mov qword [rax + %d], 0", ContextCompletionClassOffset)
	g.line("    mov qword [rax + %d], 0", ContextCompletionValueOffset)
	g.line("    mov qword [rax + %d], 0", ContextFaultIDOffset)
	g.line("    mov qword [rax + %d], 0", ContextFaultSiteOffset)
	g.line("    call __wbl_context_identity_ensure")
	g.line("    call __wbl_module_initialize")
	g.line("wbl_freestanding_runtime_ready:")
	if g.debugRendezvous {
		g.emitFreestandingDebugRendezvous()
	}
	fn, err := g.resolveEntry()
	if err != nil {
		g.line("    ; entry resolution error: %s", err.Error())
		g.line("    jmp __wbl_fail_96")
	} else {
		g.emitLoadCurrentContext("rax")
		g.line("    push rax")
		g.line("    call %s", g.functionLabs[fn.ID])
		g.line("    add rsp, 8")
		g.line("    call __wbl_complete")
		g.line("    leave")
		g.line("    ret")
	}
	g.line("")
	for _, fn := range g.program.Functions {
		g.emitFunction(fn)
	}
	g.emitRuntime()
}

func (g *generator) emitUEFIText() {
	g.line("global wbl_uefi_entry")
	g.line("wbl_uefi_entry:")
	g.line("    lea rax, [wbl_default_context]")
	g.emitEntryFrameWithContext("rax")
	g.line("    push rbx")
	g.line("    push rdi")
	g.line("    push rsi")
	g.line("    push r12")
	g.line("    push r13")
	g.line("    push r14")
	g.line("    push r15")
	g.line("    mov [wbl_uefi_saved_rsp], rsp")
	g.emitLoadCurrentContext("rax")
	g.line("    mov qword [wbl_uefi_status], 0")
	g.line("    mov qword [rax + %d], 0", ContextCompletionClassOffset)
	g.line("    mov qword [rax + %d], 0", ContextCompletionValueOffset)
	g.line("    mov qword [rax + %d], 0", ContextFaultIDOffset)
	g.line("    mov qword [rax + %d], 0", ContextFaultSiteOffset)
	g.line("    call __wbl_context_identity_ensure")
	g.line("    mov qword [desc_uefi_image_handle + 0], 0")
	g.line("    mov [desc_uefi_image_handle + 8], rcx")
	g.line("    mov qword [desc_uefi_image_handle + 16], 0")
	g.line("    mov qword [desc_uefi_image_handle + 24], 0")
	g.emitInstanceAddress("rdi", "desc_uefi_image_handle")
	g.line("    call __wbl_display_mutated")
	g.line("    mov qword [desc_uefi_system_table + 0], 0")
	g.line("    mov [desc_uefi_system_table + 8], rdx")
	g.line("    mov qword [desc_uefi_system_table + 16], 0")
	g.line("    mov qword [desc_uefi_system_table + 24], 0")
	g.emitInstanceAddress("rdi", "desc_uefi_system_table")
	g.line("    call __wbl_display_mutated")
	g.line("    call __wbl_module_initialize")
	g.line("wbl_uefi_runtime_ready:")
	if g.debugRendezvous {
		g.emitUEFIDebugRendezvous()
	}
	fn, err := g.resolveEntry()
	if err != nil {
		g.line("    ; entry resolution error: %s", err.Error())
		g.line("    jmp __wbl_fail_96")
	} else {
		g.emitUEFIEntryCall(fn)
		g.emitUEFICompletionMapping(fn)
	}
	g.line("    jmp wbl_uefi_exit")
	g.line("wbl_uefi_exit:")
	g.line("    call __wbl_native_release_workspace")
	g.line("    call __wbl_paer_release_journal")
	if g.profile == profileUEFITest {
		g.emitQEMUExitProbe()
	}
	g.line("    mov rax, [wbl_uefi_status]")
	g.line("    mov rsp, [wbl_uefi_saved_rsp]")
	g.line("    pop r15")
	g.line("    pop r14")
	g.line("    pop r13")
	g.line("    pop r12")
	g.line("    pop rsi")
	g.line("    pop rdi")
	g.line("    pop rbx")
	g.line("    leave")
	g.line("    ret")
	g.line("")
	for _, fn := range g.program.Functions {
		g.emitFunction(fn)
	}
	g.emitRuntime()
}

func (g *generator) emitFreestandingDebugRendezvous() {
	skipLabel := "wblrdv_freestanding_skip"
	g.line("    cmp dword [rel %s], %d", systemdebugmap.LabelState, systemdebugmap.StateReady)
	g.line("    jne %s", skipLabel)
	g.line("    pushfq")
	g.line("    cli")
	g.line("%s:", systemdebugmap.LabelTrap)
	g.line("    hlt")
	g.line("    popfq")
	g.line("    mov dword [rel %s], %d", systemdebugmap.LabelState, systemdebugmap.StateConsumed)
	g.line("%s:", skipLabel)
}

func (g *generator) emitUEFIDebugRendezvous() {
	g.line("    mov dword [rel %s], %d", systemdebugmap.LabelState, systemdebugmap.StateInitializing)
	g.line("    lea rax, [rel wbl_uefi_entry]")
	g.line("    sub rax, 0x1000")
	g.line("    mov qword [rel %s], rax", systemdebugmap.LabelRuntimeImageBase)
	g.line("    lea rax, [rel wbl_display_registry_base]")
	g.line("    mov qword [rel %s], rax", systemdebugmap.LabelRuntimeRegistryBaseLocator)
	g.line("    lea rax, [rel wbl_display_registry_count]")
	g.line("    mov qword [rel %s], rax", systemdebugmap.LabelRuntimeRegistryCountLocator)
	g.line("    lea rax, [rel %s]", systemdebugmap.LabelTrap)
	g.line("    mov qword [rel %s], rax", systemdebugmap.LabelRuntimeTrapAddress)
	g.line("    mov qword [rel %s], 1", systemdebugmap.LabelLoadGeneration)
	g.line("    mov dword [rel %s], %d", systemdebugmap.LabelState, systemdebugmap.StateReady)
	g.line("    pushfq")
	g.line("    cli")
	g.line("%s:", systemdebugmap.LabelTrap)
	g.line("    hlt")
	g.line("    popfq")
	g.line("    mov dword [rel %s], %d", systemdebugmap.LabelState, systemdebugmap.StateConsumed)
}

func (g *generator) emitUEFIEntryCall(fn *core.Function) {
	stackSlots := 0
	if fn.CallKind == "get" && len(fn.ReturnIDs) == 1 {
		g.emitInstanceAddress("rax", "desc_uefi_entry_result")
		g.line("    push rax")
		stackSlots++
	}
	if len(fn.InputIDs) == 2 {
		g.emitInstanceAddress("rax", "desc_uefi_system_table")
		g.line("    push rax")
		g.emitInstanceAddress("rax", "desc_uefi_image_handle")
		g.line("    push rax")
		stackSlots += 2
	}
	g.emitLoadCurrentContext("rax")
	g.line("    push rax")
	stackSlots++
	g.line("    call %s", g.functionLabs[fn.ID])
	if stackSlots > 0 {
		g.line("    add rsp, %d", stackSlots*8)
	}
}

func (g *generator) emitUEFICompletionMapping(fn *core.Function) {
	g.emitLoadCurrentContext("rcx")
	g.line("    cmp qword [rcx + %d], 1", ContextCompletionClassOffset)
	g.line("    jne .uefi_completion_success_%s", safeLocal(fn.ID))
	g.line("    mov rax, 0x8000000000000005")
	g.line("    mov [wbl_uefi_status], rax")
	g.line("    jmp .uefi_completion_done_%s", safeLocal(fn.ID))
	g.line(".uefi_completion_success_%s:", safeLocal(fn.ID))
	if fn.CallKind == "get" && len(fn.ReturnIDs) == 1 {
		g.emitInstanceAddress("rdi", "desc_uefi_entry_result")
		g.line("    call __wbl_load_word")
		g.line("    mov [wbl_uefi_status], rax")
	} else {
		g.line("    mov qword [wbl_uefi_status], 0")
	}
	g.line(".uefi_completion_done_%s:", safeLocal(fn.ID))
}

func (g *generator) emitQEMUExitProbe() {
	g.line("    mov dx, 0x00e9")
	g.emitLoadCurrentContext("rax")
	g.line("    cmp qword [rax + %d], 0", ContextFaultIDOffset)
	g.line("    jne .qemu_fault")
	g.line("    mov al, 'S'")
	g.line("    out dx, al")
	g.emitLoadCurrentContext("rax")
	g.line("    mov rax, [rax + %d]", ContextCompletionValueOffset)
	g.line("    cmp rax, 0")
	g.line("    jne .qemu_exit")
	g.line("    mov rax, [wbl_uefi_status]")
	g.line("    jmp .qemu_exit")
	g.line(".qemu_fault:")
	g.line("    mov al, 'F'")
	g.line("    out dx, al")
	g.line("    mov al, '@'")
	g.line("    out dx, al")
	g.emitLoadCurrentContext("rax")
	g.line("    mov r8, [rax + %d]", ContextFaultSiteOffset)
	g.line("    test r8, r8")
	g.line("    jz .qemu_fault_site_ready")
	g.line("    lea r9, [rel wbl_uefi_entry]")
	g.line("    sub r8, r9")
	g.line("    add r8, 0x1000")
	g.line(".qemu_fault_site_ready:")
	g.line("    mov rcx, 60")
	g.line(".qemu_fault_site_hex:")
	g.line("    mov rax, r8")
	g.line("    shr rax, cl")
	g.line("    and rax, 15")
	g.line("    cmp rax, 9")
	g.line("    jbe .qemu_fault_site_digit")
	g.line("    add rax, 55")
	g.line("    jmp .qemu_fault_site_emit")
	g.line(".qemu_fault_site_digit:")
	g.line("    add rax, 48")
	g.line(".qemu_fault_site_emit:")
	g.line("    out dx, al")
	g.line("    sub rcx, 4")
	g.line("    jns .qemu_fault_site_hex")
	g.emitLoadCurrentContext("rax")
	g.line("    mov rax, [rax + %d]", ContextFaultIDOffset)
	g.line(".qemu_exit:")
	g.line("    mov dx, 0x00f4")
	g.line("    out dx, eax")
}

func (g *generator) resolveEntry() (*core.Function, error) {
	parts := strings.Split(g.entryName, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, g.capabilityError("--entry must use alias.Callable")
	}
	alias := parts[0]
	member := parts[1]
	var module *core.Module
	for _, candidate := range g.program.Modules {
		for _, candidateAlias := range candidate.Aliases {
			if candidateAlias == alias {
				module = candidate
				break
			}
		}
		if module != nil {
			break
		}
	}
	if module == nil {
		return nil, g.capabilityError("entry %q uses unknown module alias %q", g.entryName, alias)
	}
	var matches []*core.Function
	for _, fn := range g.program.Functions {
		if fn.ModuleID != module.ID || fn.Name != member {
			continue
		}
		if g.entryKind != "" && fn.CallKind != g.entryKind {
			continue
		}
		matches = append(matches, fn)
	}
	if len(matches) == 0 {
		if g.entryKind == "" {
			return nil, g.capabilityError("entry %q does not name a get/set callable", g.entryName)
		}
		return nil, g.capabilityError("entry %q does not name a %s callable", g.entryName, g.entryKind)
	}
	if len(matches) > 1 {
		return nil, g.capabilityError("entry %q is ambiguous; pass --entry-kind get or --entry-kind set", g.entryName)
	}
	fn := matches[0]
	if g.isUEFI() {
		if len(fn.InputIDs) != 0 && len(fn.InputIDs) != 2 {
			return nil, g.capabilityError("%s --entry %q requires zero inputs or exactly imageHandle/systemTable inputs", g.targetName, g.entryName)
		}
		if fn.CallKind == "set" && len(fn.ReturnIDs) != 0 {
			return nil, g.capabilityError("%s set --entry %q cannot have return bindings", g.targetName, g.entryName)
		}
		if fn.CallKind == "get" && len(fn.ReturnIDs) > 1 {
			return nil, g.capabilityError("%s get --entry %q supports zero or one EFI_STATUS result binding", g.targetName, g.entryName)
		}
		return fn, nil
	}
	if len(fn.InputIDs) != 0 {
		return nil, g.capabilityError("%s --entry %q currently requires zero input bindings", g.targetName, g.entryName)
	}
	if len(fn.ReturnIDs) != 0 {
		return nil, g.capabilityError("%s --entry %q currently requires zero return bindings; use success/return completion for environment/process status", g.targetName, g.entryName)
	}
	return fn, nil
}

func (g *generator) capabilityError(format string, args ...interface{}) error {
	target := g.targetName
	if target == "" {
		target = TargetName
	}
	milestone := "V3-09"
	if g.isUEFI() {
		milestone = "V3-10"
	}
	return &Diagnostic{Message: fmt.Sprintf(target+" "+milestone+": "+format, args...)}
}

func (g *generator) isUEFI() bool {
	return g.profile == profileUEFI || g.profile == profileUEFITest
}

func (g *generator) isEnvironmentObjectProfile() bool {
	return g.profile == profileFreestanding || g.isUEFI()
}

func (g *generator) emitStoreContextFrameFromReg(reg string) {
	g.line("    cmp %s, 0", reg)
	g.line("    jne .wbl_ctx_ready_%s", safeLocal(reg))
	g.line("    lea %s, [wbl_default_context]", reg)
	g.line(".wbl_ctx_ready_%s:", safeLocal(reg))
	g.line("    mov [rbp - %d], %s", ContextFrameSlotOffset, reg)
}

func (g *generator) emitLoadCurrentContext(reg string) {
	g.line("    mov %s, [rbp - %d]", reg, ContextFrameSlotOffset)
}

func (g *generator) emitEntryFrameWithContext(reg string) {
	g.line("    push rbp")
	g.line("    mov rbp, rsp")
	g.line("    sub rsp, 16")
	g.emitStoreContextFrameFromReg(reg)
}

func (g *generator) moduleInitOrder() []*core.Module {
	byID := map[string]*core.Module{}
	for _, module := range g.program.Modules {
		byID[module.ID] = module
	}
	seen := map[string]bool{}
	loading := map[string]bool{}
	var out []*core.Module
	var visit func(*core.Module)
	visit = func(module *core.Module) {
		if module == nil || seen[module.ID] || loading[module.ID] {
			return
		}
		loading[module.ID] = true
		for _, imp := range module.Imports {
			visit(byID[imp.ModuleID])
		}
		loading[module.ID] = false
		seen[module.ID] = true
		out = append(out, module)
	}
	visit(g.rootModule())
	for _, module := range g.program.Modules {
		visit(module)
	}
	return out
}

func (g *generator) rootModule() *core.Module {
	for _, module := range g.program.Modules {
		if module.ID == g.program.RootModule {
			return module
		}
	}
	return nil
}

func (g *generator) emitFunction(fn *core.Function) {
	g.currentFn = fn
	layout := collectFunctionFrameLayout(fn)
	g.valueSlots = layout.ValueSlots
	g.valueExtentSlots = layout.ValueExtentSlots
	g.localSlots = layout.LocalSlots
	g.frameSize = layout.FrameSize
	g.withFunctionSource(fn, func() {
		g.line("%s:", g.functionLabs[fn.ID])
		g.line("    push rbp")
		g.line("    mov rbp, rsp")
	})
	if layout.FrameSize > 0 {
		g.withFunctionSource(fn, func() {
			// Establish the context slot before testing the frame reservation. Do
			// not touch a potentially exhausted large frame to report its error.
			g.line("    sub rsp, 16")
			g.line("    mov rax, [rbp + 16]")
			g.emitStoreContextFrameFromReg("rax")
			g.emitNativeStackReservation(x86_64.Align16(layout.FrameSize) - 16)
			if extra := x86_64.Align16(layout.FrameSize) - 16; extra > 0 {
				g.line("    sub rsp, %d", extra)
			}
			g.line("    call __wbl_context_identity_ensure")
			g.emitBindingAliasGuard(fn)
			g.line("    call __wbl_module_initialize")
			for _, binding := range fn.Bindings {
				g.line("    mov rdi, [rbp + %d]", 24+g.bindingIndex[fn.ID][binding.ID]*8)
				g.line("    call __wbl_module_alias_check")
			}
			g.emitInitLocalSlots(fn)
			for _, offset := range sortedOffsets(g.valueSlots) {
				g.line("    lea rdi, [rbp - %d]", offset)
				g.line("    call __wbl_clear_temp_descriptor")
			}
			for _, offset := range sortedOffsets(layout.ValueExtentSlots) {
				g.line("    mov qword [rbp - %d], 0", offset)
			}
			for _, id := range sortedFrameValueIDs(layout.ValueDisplaySlots) {
				desc, display := g.valueSlots[id], layout.ValueDisplaySlots[id]
				g.emitInitLocalDisplay(x86_64.FrameLocalSlot{DescOffsets: []int{desc}, DisplayOffset: display})
				g.line("    mov qword %s, %d", frameField(display, x86_64.DisplayOffsetFlags), displayFlagTemp|displayFlagCompiler)
				if g.isStructuralValue(&core.Reference{Kind: "value", ID: id}) {
					g.line("    lea rax, [rel structural_expression_name]")
					g.line("    mov %s, rax", frameField(display, x86_64.DisplayOffsetName))
				}
				g.line("    lea rax, [rbp - %d]", display)
				g.line("    mov %s, rax", frameField(desc, x86_64.OffsetDisplayLink))
			}
		})
	}
	for _, block := range fn.Blocks {
		g.emitBlock(block)
	}
	g.line("")
	g.currentFn = nil
	g.valueSlots = nil
	g.valueExtentSlots = nil
	g.localSlots = nil
	g.frameSize = 0
}

func (g *generator) emitBlock(block *core.Block) {
	g.line("%s:", g.blockLabel(block.ID))
	for _, op := range block.Operations {
		g.withOperationSource(op, func() {
			g.emitOp(op)
		})
	}
	g.withBlockSource(block, func() {
		g.emitTerminator(block.Terminator)
	})
}

func (g *generator) emitOp(op *core.Operation) {
	switch op.Kind {
	case "LoadVariable":
		g.emitValueAddress(op.Result)
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Source)
		g.line("    mov rsi, rax")
		g.emitCopyValue(op)
	case "LoadBinding":
		g.emitValueAddress(op.Result)
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Source)
		g.line("    mov rsi, rax")
		g.emitCopyValue(op)
	case "StoreVariable", "StoreBinding":
		g.emitDescriptorAddress(op.Target)
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Source)
		g.line("    mov rsi, rax")
		g.emitStoreValue(op.Source)
	case "LoadHardware":
		g.emitHardwareLoad(op.Source.HardwareName)
		g.storeInlineValue(op.Result)
	case "StoreHardware":
		g.loadReference(op.Source)
		g.emitHardwareStore(op.Target.HardwareName)
	case "Unary":
		g.loadReference(op.Operand)
		switch op.Operator {
		case "-":
			g.line("    neg rax")
		case "not":
			g.line("    cmp rax, 0")
			g.line("    sete al")
			g.line("    movzx rax, al")
		default:
			g.line("    mov rax, 0")
		}
		g.storeInlineValue(op.Result)
	case "Binary":
		g.emitBinary(op)
		g.storeInlineValue(op.Result)
	case "ViewBind":
		g.emitViewBind(op)
	case "StructuralTargetCheck":
		g.emitDescriptorAddress(op.Target)
		g.line("    mov rdi, rax")
		g.line("    call __wbl_structural_target_check")
	case "StructuralBind":
		g.emitStructuralBind(op)
	case "AT":
		g.loadReference(op.Source)
		g.line("    mov rax, [rax]")
		g.storeInlineValue(op.Result)
	case "DirectAddress":
		g.loadReference(op.Source)
		g.storeInlineValue(op.Result)
	case "StoreDirectAddress":
		g.loadReference(&core.Reference{Kind: "value", ID: op.Target.ID})
		g.line("    push rax")
		g.loadReference(op.Source)
		g.line("    pop rdx")
		g.line("    mov rdi, rdx")
		g.line("    mov rsi, 8")
		g.line("    call __wbl_paer_raw_touch")
		g.line("    mov [rdx], rax")
		g.line("    call __wbl_paer_raw_notify")
		g.line("    call __wbl_paer_native_publish")
	case "AddressAT":
		g.emitDescriptorAddress(op.Source)
		g.line("    mov rdi, rax")
		g.line("    call __wbl_address_at")
		g.storeInlineValue(op.Result)
	case "IN":
		site := ".fault_site_" + safeLocal(op.ID)
		g.emitFaultSiteAddress(site)
		g.loadReference(op.Left)
		g.line("    mov rdx, rax")
		g.line("    push rdx")
		g.loadReference(op.Right)
		g.line("    mov rcx, rax")
		g.line("    pop rdx")
		g.emitValueAddress(op.Result)
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Source)
		g.line("    mov rsi, rax")
		g.line("    call __wbl_in_bytes")
		g.line("%s:", site)
	case "StoreRegion":
		site := ".fault_site_" + safeLocal(op.ID)
		g.emitFaultSiteAddress(site)
		g.loadReference(op.Left)
		g.line("    mov rdx, rax")
		g.line("    push rdx")
		g.loadReference(op.Right)
		g.line("    mov rcx, rax")
		g.line("    pop rdx")
		g.emitDescriptorAddress(op.Target)
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Source)
		g.line("    mov rsi, rax")
		g.line("    call __wbl_store_region")
		g.line("%s:", site)
	case "SizeOF":
		g.emitDescriptorAddress(op.Source)
		g.line("    mov rdi, rax")
		g.line("    call __wbl_sizeof")
		g.storeInlineValue(op.Result)
	case "GetCall", "SetCall":
		if g.emitTrapCall(op) {
			g.emitStructuralArgumentsDrop(op.Args)
			return
		}
		g.emitCall(op)
		g.emitStructuralArgumentsDrop(op.Args)
	case "PAEREnter":
		g.emitStrictFunctionEnter()
	case "PAERTouch":
		g.emitDescriptorAddress(op.Target)
		g.line("    mov rdi, rax")
		g.line("    call __wbl_paer_touch")
	case "PAERExit":
		g.emitPAERExit(op)
	case "Completion":
		g.emitCompletion(op)
	}
	if op.Kind == "IN" || op.Kind == "SizeOF" || op.Kind == "AddressAT" {
		g.emitStructuralValueDrop(op.Source)
	}
}

func (g *generator) emitBinary(op *core.Operation) {
	g.loadReference(op.Left)
	g.line("    push rax")
	g.loadReference(op.Right)
	g.line("    mov rbx, rax")
	g.line("    pop rax")
	switch op.Operator {
	case "+":
		g.line("    add rax, rbx")
	case "-":
		g.line("    sub rax, rbx")
	case "*":
		g.line("    imul rax, rbx")
	case "/":
		g.line("    test rbx, rbx")
		site := ".fault_site_" + safeLocal(op.ID)
		g.emitFaultSiteAddress(site)
		g.line("    jz __wbl_fail_97")
		g.line("%s:", site)
		g.line("    mov rdx, rax")
		g.line("    shl rdx, 1")
		g.line("    jnz .div_normal_%s", safeLocal(op.ID))
		g.line("    test rax, rax")
		g.line("    jns .div_normal_%s", safeLocal(op.ID))
		g.line("    mov rdx, rbx")
		g.line("    inc rdx")
		g.line("    jnz .div_normal_%s", safeLocal(op.ID))
		g.line("    jmp .div_done_%s", safeLocal(op.ID))
		g.line(".div_normal_%s:", safeLocal(op.ID))
		g.line("    cqo")
		g.line("    idiv rbx")
		g.line(".div_done_%s:", safeLocal(op.ID))
	case "%":
		g.line("    test rbx, rbx")
		site := ".fault_site_" + safeLocal(op.ID)
		g.emitFaultSiteAddress(site)
		g.line("    jz __wbl_fail_97")
		g.line("%s:", site)
		g.line("    mov rdx, rax")
		g.line("    shl rdx, 1")
		g.line("    jnz .mod_normal_%s", safeLocal(op.ID))
		g.line("    test rax, rax")
		g.line("    jns .mod_normal_%s", safeLocal(op.ID))
		g.line("    mov rdx, rbx")
		g.line("    inc rdx")
		g.line("    jnz .mod_normal_%s", safeLocal(op.ID))
		g.line("    mov rax, 0")
		g.line("    jmp .mod_done_%s", safeLocal(op.ID))
		g.line(".mod_normal_%s:", safeLocal(op.ID))
		g.line("    cqo")
		g.line("    idiv rbx")
		g.line("    mov rax, rdx")
		g.line(".mod_done_%s:", safeLocal(op.ID))
	case "shl":
		g.line("    cmp rbx, 64")
		g.line("    jae .shift_zero_%s", safeLocal(op.ID))
		g.line("    mov rcx, rbx")
		g.line("    shl rax, cl")
		g.line("    jmp .shift_done_%s", safeLocal(op.ID))
		g.line(".shift_zero_%s:", safeLocal(op.ID))
		g.line("    mov rax, 0")
		g.line(".shift_done_%s:", safeLocal(op.ID))
	case "shr":
		g.line("    cmp rbx, 64")
		g.line("    jae .shift_zero_%s", safeLocal(op.ID))
		g.line("    mov rcx, rbx")
		g.line("    shr rax, cl")
		g.line("    jmp .shift_done_%s", safeLocal(op.ID))
		g.line(".shift_zero_%s:", safeLocal(op.ID))
		g.line("    mov rax, 0")
		g.line(".shift_done_%s:", safeLocal(op.ID))
	case "=":
		g.compare("e")
	case "!":
		g.compare("ne")
	case ">":
		g.compare("g")
	case "<":
		g.compare("l")
	case ">=":
		g.compare("ge")
	case "<=":
		g.compare("le")
	case "and":
		g.line("    cmp rax, 0")
		g.line("    setne al")
		g.line("    movzx rax, al")
		g.line("    cmp rbx, 0")
		g.line("    setne bl")
		g.line("    movzx rbx, bl")
		g.line("    and rax, rbx")
	case "or":
		g.line("    cmp rax, 0")
		g.line("    setne al")
		g.line("    movzx rax, al")
		g.line("    cmp rbx, 0")
		g.line("    setne bl")
		g.line("    movzx rbx, bl")
		g.line("    or rax, rbx")
	case "xor":
		g.line("    xor rax, rbx")
	default:
		g.line("    mov rax, 0")
	}
}

func (g *generator) emitFaultSiteAddress(site string) {
	g.line("    lea rcx, [rel %s]", site)
	g.emitLoadCurrentContext("r11")
	g.line("    mov [r11 + %d], rcx", ContextFaultSiteOffset)
}

func (g *generator) emitHardwareLoad(name string) {
	reg, _ := x86_64.LookupRegister(name)
	switch reg.Width {
	case 64:
		g.line("    mov rax, %s", reg.ASMName)
	case 32:
		g.line("    mov eax, %s", reg.ASMName)
	case 16, 8:
		g.line("    movzx eax, %s", reg.ASMName)
	default:
		g.line("    mov rax, 0")
	}
}

func (g *generator) emitHardwareStore(name string) {
	reg, _ := x86_64.LookupRegister(name)
	switch reg.Width {
	case 64:
		g.line("    mov %s, rax", reg.ASMName)
	case 32:
		g.line("    mov %s, eax", reg.ASMName)
	case 16:
		g.line("    mov %s, ax", reg.ASMName)
	case 8:
		g.line("    mov %s, al", reg.ASMName)
	}
}

func (g *generator) compare(condition string) {
	g.line("    cmp rax, rbx")
	g.line("    set%s al", condition)
	g.line("    movzx rax, al")
}

func (g *generator) emitCall(op *core.Operation) {
	if g.currentFn != nil && op.Kind == "GetCall" {
		for _, result := range op.Results {
			if g.emitStructuralCallerPreservation(op, result) {
				continue
			}
			g.emitDescriptorAddress(result)
			g.line("    mov rdi, rax")
			g.line("    call __wbl_paer_touch")
		}
	}
	actuals := append([]*core.Reference{}, op.Args...)
	actuals = append(actuals, op.Results...)
	g.emitNativeStackArrayReservation((len(actuals)+1)*8 + 16)
	for i := len(actuals) - 1; i >= 0; i-- {
		g.emitDescriptorAddress(actuals[i])
		g.line("    push rax")
	}
	g.emitLoadCurrentContext("rax")
	g.line("    push rax")
	g.line("    call %s", g.functionLabs[op.CalleeID])
	g.line("    add rsp, %d", (len(actuals)+1)*8)
}

func (g *generator) emitTrapCallBody(op *core.Operation) bool {
	binding, ok := g.trapBindingForCall(op)
	if !ok {
		return false
	}
	switch binding.OperationID {
	case "std_memory_zeroed", "std_memory_with_byte", "std_memory_with_word", "std_memory_with_range":
		g.emitStrictMemoryCall(op, binding.OperationID)
	case "cpuid":
		g.loadReference(op.Args[0])
		g.line("    mov r8, rax")
		g.loadReference(op.Args[1])
		g.line("    mov rcx, rax")
		g.line("    mov rax, r8")
		g.line("    cpuid")
		g.line("    push rdx")
		g.line("    push rcx")
		g.line("    push rbx")
		g.line("    push rax")
		for _, result := range op.Results {
			g.line("    pop rsi")
			g.emitDescriptorAddress(result)
			g.line("    mov rdi, rax")
			g.line("    call __wbl_set_inline")
		}
	case "rdtsc":
		g.line("    rdtsc")
		g.line("    push rdx")
		g.line("    push rax")
		for _, result := range op.Results {
			g.line("    pop rsi")
			g.emitDescriptorAddress(result)
			g.line("    mov rdi, rax")
			g.line("    call __wbl_set_inline")
		}
	case "pause":
		g.line("    pause")
	case "lfence":
		g.line("    lfence")
	case "sfence":
		g.line("    sfence")
	case "mfence":
		g.line("    mfence")
	case "read_cr0", "read_cr2", "read_cr3", "read_cr4":
		g.line("    mov rsi, %s", controlRegister(binding.OperationID))
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_set_inline")
	case "read_flags":
		g.line("    pushfq")
		g.line("    pop rsi")
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_set_inline")
	case "freestanding_environment":
		if g.profile != profileFreestanding {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.emitLoadCurrentContext("r11")
		g.line("    mov rsi, [r11 + %d]", ContextEnvironmentOffset)
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_set_inline")
	case "execution_context_size":
		g.line("    mov rsi, %d", g.executionContextBytes())
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_set_inline")
	case "execution_context_alignment":
		g.line("    mov rsi, %d", ExecutionContextAlignmentBytes)
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_set_inline")
	case "current_execution_context_identity":
		g.emitLoadCurrentContext("r11")
		g.line("    mov rsi, [r11 + %d]", ContextIdentityOffset)
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_context_set_word")
	case "is_current_execution_context":
		g.loadReference(op.Args[0])
		g.emitLoadCurrentContext("r11")
		g.line("    cmp rax, [r11 + %d]", ContextIdentityOffset)
		g.line("    sete sil")
		g.line("    movzx rsi, sil")
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_context_set_word")
	case "transfer_no_return":
		g.loadReference(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    mov rdi, rax")
		g.line("    pop rax")
		g.line("    jmp rax")
	case "transfer_no_return_with_context":
		if g.profile != profileFreestanding {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.loadReference(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    push rax")
		g.loadReference(op.Args[2])
		g.line("    mov rsi, rax")
		g.line("    cmp rsi, 0")
		g.line("    je __wbl_fail_96")
		g.line("    test rsi, %d", ExecutionContextAlignmentBytes-1)
		g.line("    jne __wbl_fail_96")
		g.line("    pop rdi")
		g.line("    pop rax")
		g.line("    jmp rax")
	case "write_cr0", "write_cr3", "write_cr4":
		g.loadReference(op.Args[0])
		g.line("    mov %s, rax", controlRegister(binding.OperationID))
	case "cli":
		g.line("    cli")
	case "sti":
		g.line("    sti")
	case "hlt":
		g.line("    hlt")
	case "lgdt":
		g.loadReference(op.Args[0])
		g.line("    lgdt [rax]")
	case "lidt":
		g.loadReference(op.Args[0])
		g.line("    lidt [rax]")
	case "ltr":
		g.loadReference(op.Args[0])
		g.line("    ltr ax")
	case "invlpg":
		g.loadReference(op.Args[0])
		g.line("    invlpg [rax]")
	case "rdmsr":
		g.loadReference(op.Args[0])
		g.line("    mov rcx, rax")
		g.line("    rdmsr")
		g.line("    push rdx")
		g.line("    push rax")
		for _, result := range op.Results {
			g.line("    pop rsi")
			g.emitDescriptorAddress(result)
			g.line("    mov rdi, rax")
			g.line("    call __wbl_set_inline")
		}
	case "wrmsr":
		g.loadReference(op.Args[0])
		g.line("    mov rcx, rax")
		g.loadReference(op.Args[1])
		g.line("    mov r8, rax")
		g.loadReference(op.Args[2])
		g.line("    mov rdx, rax")
		g.line("    mov rax, r8")
		g.line("    wrmsr")
	case "in8", "in16", "in32":
		g.loadReference(op.Args[0])
		g.line("    mov rdx, rax")
		switch binding.OperationID {
		case "in8":
			g.line("    in al, dx")
			g.line("    movzx rsi, al")
		case "in16":
			g.line("    in ax, dx")
			g.line("    movzx rsi, ax")
		case "in32":
			g.line("    in eax, dx")
			g.line("    mov rsi, rax")
		}
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_set_inline")
	case "read_mmio32":
		g.loadReference(op.Args[0])
		g.line("    mov eax, dword [rax]")
		g.line("    mov rsi, rax")
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_set_inline")
	case "write_mmio32":
		g.loadReference(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    mov edx, eax")
		g.line("    pop rax")
		g.line("    mov dword [rax], edx")
	case "out8", "out16", "out32":
		g.loadReference(op.Args[0])
		g.line("    mov rdx, rax")
		g.loadReference(op.Args[1])
		switch binding.OperationID {
		case "out8":
			g.line("    out dx, al")
		case "out16":
			g.line("    out dx, ax")
		case "out32":
			g.line("    out dx, eax")
		}
	case "cmpxchg64":
		g.emitLoadReferencesToRegs(op.Args, []string{"rdi", "r8", "rbx"})
		g.line("    mov rax, r8")
		g.line("    lock cmpxchg [rdi], rbx")
		g.line("    mov rsi, rax")
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_set_inline")
	case "uefi_get_image_handle":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.emitInstanceAddress("rsi", "desc_uefi_image_handle")
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_assign_descriptor")
	case "uefi_get_system_table":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.emitInstanceAddress("rsi", "desc_uefi_system_table")
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_assign_descriptor")
	case "uefi_call":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.loadReference(op.Args[0])
		g.line("    push rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rsi, rax")
		g.loadReference(op.Args[2])
		g.line("    mov rdx, rax")
		g.line("    pop rdi")
		g.line("    call __wbl_uefi_call")
		g.line("    mov rsi, rax")
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_set_inline")
	case "uefi_console_write":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_uefi_console_write")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "uefi_allocate_pool":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.emitLoadReferencesToRegs(op.Args, []string{"rdi", "rsi"})
		g.line("    call __wbl_uefi_allocate_pool")
		g.line("    push rdx")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
		g.line("    pop rsi")
		g.storeWordToRef(op.Results[1])
	case "uefi_free_pool":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.loadReference(op.Args[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_uefi_free_pool")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "uefi_allocate_pages":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.emitLoadReferencesToRegs(op.Args, []string{"rdi", "rsi", "rdx"})
		g.line("    call __wbl_uefi_allocate_pages")
		g.line("    push rdx")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
		g.line("    pop rsi")
		g.storeWordToRef(op.Results[1])
	case "uefi_free_pages":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.emitLoadReferencesToRegs(op.Args, []string{"rdi", "rsi"})
		g.line("    call __wbl_uefi_free_pages")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "uefi_get_memory_map":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    pop rdi")
		g.line("    call __wbl_uefi_get_memory_map")
		g.line("    push rdx")
		g.line("    push rcx")
		g.line("    push r8")
		g.line("    push r9")
		g.line("    push rax")
		g.line("    pop rsi")
		g.storeWordToRef(op.Results[0])
		g.line("    pop rsi")
		g.storeWordToRef(op.Args[3])
		g.line("    pop rsi")
		g.storeWordToRef(op.Args[2])
		g.line("    pop rsi")
		g.storeWordToRef(op.Results[1])
		g.line("    pop rsi")
		g.storeWordToRef(op.Results[2])
	case "uefi_locate_protocol":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.emitLoadReferencesToRegs(op.Args, []string{"rdi", "rsi"})
		g.line("    call __wbl_uefi_locate_protocol")
		g.line("    push rdx")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
		g.line("    pop rsi")
		g.storeWordToRef(op.Results[1])
	case "uefi_handle_protocol":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.emitLoadReferencesToRegs(op.Args, []string{"rdi", "rsi"})
		g.line("    call __wbl_uefi_handle_protocol")
		g.line("    push rdx")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
		g.line("    pop rsi")
		g.storeWordToRef(op.Results[1])
	case "uefi_get_runtime_services":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.line("    call __wbl_uefi_runtime_services")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "uefi_get_time_result", "uefi_get_memory_map_result":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		// Result actuals are captured before publication, including aliases.
		g.line("    sub rsp, %d", len(op.Results)*8)
		for i, ref := range op.Results {
			g.emitDescriptorAddress(ref)
			g.line("    mov [rsp + %d], rax", i*8)
		}
		if binding.OperationID == "uefi_get_time_result" {
			g.line("    mov rdi, rsp")
			g.line("    call __wbl_uefi_time_result")
		} else {
			g.loadReference(op.Args[0])
			g.line("    mov rdi, rax")
			g.line("    mov rsi, rsp")
			g.line("    call __wbl_uefi_map_result")
		}
		g.line("    add rsp, %d", len(op.Results)*8)
	case "uefi_copy_out":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.emitLoadReferencesToRegs(op.Args, []string{"rsi", "rdx"})
		g.line("    push rsi")
		g.line("    push rdx")
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    pop rdx")
		g.line("    pop rsi")
		g.line("    call __wbl_native_copy_out")
	case "uefi_get_time":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_uefi_get_time")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "uefi_exit_boot_services":
		if !g.isUEFI() {
			g.line("    jmp __wbl_fail_96")
			break
		}
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    pop rdi")
		g.line("    call __wbl_uefi_exit_boot_services")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_binary_copy":
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rsi, rax")
		g.line("    call __wbl_assign_descriptor")
	case "std_binary_fill":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    pop rdi")
		g.line("    call __wbl_binary_fill")
	case "std_binary_compare":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    call __wbl_compare_bytes")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_binary_equal":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    call __wbl_compare_bytes")
		g.line("    cmp rax, 0")
		g.line("    sete al")
		g.line("    movzx rsi, al")
		g.storeWordToRef(op.Results[0])
	case "std_binary_search":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    call __wbl_binary_search")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_binary_reverse":
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rsi, rax")
		g.line("    call __wbl_binary_reverse")
	case "std_binary_concat":
		g.emitDescriptorAddress(op.Args[2])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rsi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rdx, rax")
		g.line("    call __wbl_binary_concat")
	case "std_sizeof":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_sizeof")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_signed_add", "std_unsigned_add":
		g.emitWordBinaryResult(op, "add")
	case "std_signed_sub", "std_unsigned_sub":
		g.emitWordBinaryResult(op, "sub")
	case "std_signed_mul", "std_unsigned_mul":
		g.emitWordBinaryResult(op, "imul")
	case "std_signed_div":
		g.emitWordBinaryResult(op, "idiv")
	case "std_signed_mod":
		g.emitWordBinaryResult(op, "imod")
	case "std_unsigned_div":
		g.emitWordBinaryResult(op, "udiv")
	case "std_unsigned_mod":
		g.emitWordBinaryResult(op, "umod")
	case "std_unsigned_shl":
		g.emitWordBinaryResult(op, "shl")
	case "std_unsigned_shr":
		g.emitWordBinaryResult(op, "shr")
	case "std_signed_compare":
		g.emitWordCompareResult(op, true)
	case "std_unsigned_compare":
		g.emitWordCompareResult(op, false)
	case "std_signed_abs":
		g.loadReference(op.Args[0])
		g.line("    mov rbx, rax")
		g.line("    neg rax")
		g.line("    cmp rbx, 0")
		g.line("    cmovge rax, rbx")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_signed_min":
		g.emitWordMinMaxResult(op, "min")
	case "std_signed_max":
		g.emitWordMinMaxResult(op, "max")
	case "std_checked_add":
		g.emitCheckedBinaryResult(op, "add")
	case "std_checked_sub":
		g.emitCheckedBinaryResult(op, "sub")
	case "std_checked_mul":
		g.emitCheckedBinaryResult(op, "imul")
	case "std_checked_div":
		g.emitCheckedBinaryResult(op, "idiv")
	case "std_saturating_uadd":
		g.emitUnsignedSaturatingResult(op, "add")
	case "std_saturating_usub":
		g.emitUnsignedSaturatingResult(op, "sub")
	case "std_saturating_umul":
		g.emitUnsignedSaturatingResult(op, "mul")
	case "std_saturating_sadd":
		g.emitSignedSaturatingResult(op, "add")
	case "std_saturating_ssub":
		g.emitSignedSaturatingResult(op, "sub")
	case "std_saturating_smul":
		g.emitSignedSaturatingResult(op, "mul")
	case "std_wide_compare_unsigned":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    call __wbl_wide_compare_unsigned")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_wide_add_unsigned":
		g.emitWideSetCall(op, "__wbl_wide_add_unsigned")
	case "std_wide_sub_unsigned":
		g.emitWideSetCall(op, "__wbl_wide_sub_unsigned")
	case "std_wide_mul_unsigned":
		g.emitWideSetCall(op, "__wbl_wide_mul_unsigned")
	case "std_wide_div_unsigned":
		g.emitWideSetCall(op, "__wbl_wide_div_unsigned")
	case "std_wide_mod_unsigned":
		g.emitWideSetCall(op, "__wbl_wide_mod_unsigned")
	case "std_wide_shl_unsigned":
		g.emitWideSetCall(op, "__wbl_wide_shl_unsigned")
	case "std_wide_shr_unsigned":
		g.emitWideSetCall(op, "__wbl_wide_shr_unsigned")
	case "std_wide_compare_signed":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    call __wbl_wide_compare_signed")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_wide_add_signed":
		g.emitWideSetCall(op, "__wbl_wide_add_signed")
	case "std_wide_sub_signed":
		g.emitWideSetCall(op, "__wbl_wide_sub_signed")
	case "std_wide_mul_signed":
		g.emitWideSetCall(op, "__wbl_wide_mul_signed")
	case "std_wide_div_signed":
		g.emitWideSetCall(op, "__wbl_wide_div_signed")
	case "std_wide_mod_signed":
		g.emitWideSetCall(op, "__wbl_wide_mod_signed")
	case "std_vector_append":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    call __wbl_vector_append")
	case "std_vector_get":
		g.emitDescriptorAddress(op.Args[2])
		g.line("    push rax")
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    mov rdx, rax")
		g.line("    pop rsi")
		g.line("    pop rdi")
		g.line("    call __wbl_vector_get")
	case "std_vector_set":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    push rax")
		g.emitDescriptorAddress(op.Args[2])
		g.line("    mov rdx, rax")
		g.line("    pop rsi")
		g.line("    pop rdi")
		g.line("    call __wbl_vector_set")
	case "std_vector_insert":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    push rax")
		g.emitDescriptorAddress(op.Args[2])
		g.line("    mov rdx, rax")
		g.line("    pop rsi")
		g.line("    pop rdi")
		g.line("    call __wbl_vector_insert")
	case "std_vector_remove":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    push rax")
		g.emitDescriptorAddress(op.Args[2])
		g.line("    mov rdx, rax")
		g.line("    pop rsi")
		g.line("    pop rdi")
		g.line("    call __wbl_vector_remove")
	case "std_vector_initialize":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    pop rdi")
		g.line("    call __wbl_vector_initialize")
	case "std_vector_count", "std_map_count":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_collection_count")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_vector_clear":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_vector_clear")
	case "std_map_initialize", "std_map_initialize_zero":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_map_initialize")
	case "std_map_put":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rsi, rax")
		g.emitDescriptorAddress(op.Args[2])
		g.line("    mov rdx, rax")
		g.line("    call __wbl_map_put")
	case "std_map_get":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rsi, rax")
		g.emitDescriptorAddress(op.Args[2])
		g.line("    mov rdx, rax")
		g.emitDescriptorAddress(op.Args[3])
		g.line("    mov rcx, rax")
		g.line("    call __wbl_map_get")
	case "std_map_contains":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    call __wbl_map_contains")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_map_remove":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rsi, rax")
		g.emitDescriptorAddress(op.Args[2])
		g.line("    mov rdx, rax")
		g.line("    call __wbl_map_remove")
	case "std_text_validate":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_utf8_validate")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_text_count":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_utf8_count")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_text_decode_next":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    pop rdi")
		g.line("    call __wbl_utf8_decode_next")
		g.line("    push rdx")
		g.line("    push rcx")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
		g.line("    pop rsi")
		g.storeWordToRef(op.Results[1])
		g.line("    pop rsi")
		g.storeWordToRef(op.Results[2])
	case "std_text_encode_codepoint":
		g.loadReference(op.Args[0])
		g.line("    mov rsi, rax")
		g.emitDescriptorAddress(op.Results[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_utf8_encode_codepoint")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[1])
	case "std_text_slice_codepoint":
		g.emitDescriptorAddress(op.Args[3])
		g.line("    push rax")
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    push rax")
		g.loadReference(op.Args[2])
		g.line("    mov rcx, rax")
		g.line("    pop rdx")
		g.line("    pop rsi")
		g.line("    pop rdi")
		g.line("    call __wbl_utf8_slice_codepoint")
	case "std_text_slice_byte":
		g.emitDescriptorAddress(op.Args[3])
		g.line("    push rax")
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    push rax")
		g.loadReference(op.Args[2])
		g.line("    mov rcx, rax")
		g.line("    pop rdx")
		g.line("    pop rsi")
		g.line("    pop rdi")
		g.line("    call __wbl_slice_byte")
	case "std_text_starts_with":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    call __wbl_binary_prefix_with")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_text_ends_with":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    call __wbl_binary_ends_with")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_format_hex":
		g.loadReference(op.Args[0])
		g.line("    mov rsi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_format_hex_word")
	case "std_format_binary":
		g.loadReference(op.Args[0])
		g.line("    mov rsi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_format_binary_word")
	case "std_format_unsigned_decimal":
		g.loadReference(op.Args[0])
		g.line("    mov rsi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_format_unsigned_decimal_word")
	case "std_format_signed_decimal":
		g.loadReference(op.Args[0])
		g.line("    mov rsi, rax")
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_format_signed_decimal_word")
	case "std_format_wide_decimal":
		g.emitDescriptorAddress(op.Args[1])
		g.line("    mov rdi, rax")
		g.emitDescriptorAddress(op.Args[0])
		g.line("    mov rsi, rax")
		g.line("    call __wbl_format_wide_decimal")
	case "std_memory_copy":
		g.emitLoadReferencesToRegs(op.Args, []string{"rdi", "rsi", "rdx"})
		g.line("    call __wbl_memory_copy")
	case "std_memory_move":
		g.emitLoadReferencesToRegs(op.Args, []string{"rdi", "rsi", "rdx"})
		g.line("    call __wbl_memory_move")
	case "std_memory_zero":
		g.emitLoadReferencesToRegs(op.Args, []string{"rdi", "rsi"})
		g.line("    call __wbl_memory_zero")
	case "std_memory_compare":
		g.emitLoadReferencesToRegs(op.Args, []string{"rdi", "rsi", "rdx"})
		g.line("    call __wbl_memory_compare")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_memory_raw_read_byte":
		g.loadReference(op.Args[0])
		g.line("    movzx rsi, byte [rax]")
		g.storeWordToRef(op.Results[0])
	case "std_memory_raw_write_byte":
		g.loadReference(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    pop rdx")
		g.line("    mov [rdx], al")
	case "std_memory_align_up":
		g.emitAlignResult(op, true)
	case "std_memory_align_down":
		g.emitAlignResult(op, false)
	case "std_memory_is_aligned":
		g.loadReference(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    mov rbx, rax")
		g.line("    pop rax")
		g.line("    cmp rbx, 0")
		g.line("    je __wbl_fail_96")
		g.line("    mov rdx, 0")
		g.line("    div rbx")
		g.line("    cmp rdx, 0")
		g.line("    sete al")
		g.line("    movzx rsi, al")
		g.storeWordToRef(op.Results[0])
	case "std_memory_read_byte":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    pop rdi")
		g.line("    call __wbl_read_byte")
		g.line("    movzx rsi, al")
		g.storeWordToRef(op.Results[0])
	case "std_memory_write_byte":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    push rax")
		g.loadReference(op.Args[2])
		g.line("    mov rdx, rax")
		g.line("    pop rsi")
		g.line("    pop rdi")
		g.line("    call __wbl_write_byte")
		g.line("    call __wbl_display_mutated")
	case "std_memory_copy_range":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    push rax")
		g.emitDescriptorAddress(op.Args[2])
		g.line("    push rax")
		g.loadReference(op.Args[3])
		g.line("    push rax")
		g.loadReference(op.Args[4])
		g.line("    mov r8, rax")
		g.line("    pop rcx")
		g.line("    pop rdx")
		g.line("    pop rsi")
		g.line("    pop rdi")
		// The operation commits owned bytes. Preserve original count/owner
		// across aliasing and publish only after a nonempty successful copy.
		g.line("    push rdx")
		g.line("    push r8")
		g.line("    call __wbl_copy_range")
		g.line("    pop r8")
		g.line("    pop rdi")
		g.line("    cmp r8, 0")
		g.line("    je .memory_range_unchanged_%s", safeLocal(op.ID))
		g.line("    call __wbl_display_mutated")
		g.line(".memory_range_unchanged_%s:", safeLocal(op.ID))
	case "std_memory_read_word_raw":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    pop rdi")
		g.line("    call __wbl_read_word_raw")
		g.line("    mov rsi, rax")
		g.storeWordToRef(op.Results[0])
	case "std_memory_write_word_raw":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    push rax")
		g.loadReference(op.Args[2])
		g.line("    mov rdx, rax")
		g.line("    pop rsi")
		g.line("    pop rdi")
		g.line("    push rdi")
		g.line("    call __wbl_write_word_raw")
		g.line("    pop rdi")
		g.line("    call __wbl_display_mutated")
	case "std_memory_resize_zero":
		g.emitDescriptorAddress(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    mov rsi, rax")
		g.line("    pop rdi")
		g.line("    call __wbl_memory_resize_zero")
	case "std_sync_load":
		g.loadReference(op.Args[0])
		g.line("    mov rsi, [rax]")
		g.storeWordToRef(op.Results[0])
	case "std_sync_store":
		g.loadReference(op.Args[0])
		g.line("    push rax")
		g.loadReference(op.Args[1])
		g.line("    pop rdx")
		g.line("    mov [rdx], rax")
	case "std_sync_spin_lock":
		g.loadReference(op.Args[0])
		g.line("    mov rdi, rax")
		g.line("    call __wbl_spin_lock")
	case "std_sync_spin_unlock":
		g.loadReference(op.Args[0])
		g.line("    mov qword [rax], 0")
	case "linux_console_write":
		g.emitLinuxWrite(op.Args[0], op.Results[0], nil)
	case "linux_file_open":
		g.emitLinuxFileOpen(op)
	case "linux_file_close":
		g.emitLinuxUnarySyscall(op, 3)
	case "linux_file_read":
		g.emitLinuxReadWrite(op, 0)
	case "linux_file_write":
		g.emitLinuxReadWrite(op, 1)
	case "linux_file_seek":
		g.emitLinuxFileSeek(op)
	case "linux_clock_time":
		g.emitProcessTimeCall(op, "__wbl_host_clock", 0)
	case "linux_argument_count":
		g.emitProcessTimeCall(op, "__wbl_host_argument_count", 0)
	case "linux_host_argument_at":
		g.emitProcessTimeCall(op, "__wbl_host_argument_at", 0)
	case "linux_host_environment_lookup":
		g.emitProcessTimeCall(op, "__wbl_host_environment_lookup", 0)
	case "linux_host_monotonic_time":
		g.emitProcessTimeCall(op, "__wbl_host_clock", 1)
	case "linux_host_monotonic_resolution":
		g.emitProcessTimeCall(op, "__wbl_host_clock", 2)
	case "linux_host_resource_close":
		g.emitProcessTimeCall(op, "__wbl_host_resource_close", 0)
	case "linux_host_standard_stream":
		g.emitProcessTimeCall(op, "__wbl_host_standard_stream", 0)
	case "linux_host_buffer_create":
		g.emitProcessTimeCall(op, "__wbl_host_buffer_create", 0)
	case "linux_host_buffer_capacity":
		g.emitProcessTimeCall(op, "__wbl_host_buffer_capacity", 0)
	case "linux_host_buffer_copy_in":
		g.emitProcessTimeCall(op, "__wbl_host_buffer_copy_in", 0)
	case "linux_host_buffer_copy_out":
		g.emitProcessTimeCall(op, "__wbl_host_buffer_copy_out", 0)
	case "linux_host_file_open":
		g.emitProcessTimeCall(op, "__wbl_host_file_open", 0)
	case "linux_host_fd_read":
		g.emitProcessTimeCall(op, "__wbl_host_fd_io", 0)
	case "linux_host_regular_file_read_at":
		g.emitProcessTimeCall(op, "__wbl_host_regular_file_read_at", 0)
	case "linux_host_fd_write":
		g.emitProcessTimeCall(op, "__wbl_host_fd_io", 1)
	case "linux_host_unix_socket_create":
		g.emitProcessTimeCall(op, "__wbl_host_unix_socket_create", 0)
	case "linux_host_unix_socket_connect":
		g.emitProcessTimeCall(op, "__wbl_host_unix_socket_connect", 0)
	case "linux_host_socket_connect_status":
		g.emitProcessTimeCall(op, "__wbl_host_socket_connect_status", 0)
	case "linux_host_send_message":
		g.emitProcessTimeCall(op, "__wbl_host_send_message", 0)
	case "linux_host_receive_message":
		g.emitProcessTimeCall(op, "__wbl_host_receive_message", 0)
	case "linux_host_shared_memory_create":
		g.emitProcessTimeCall(op, "__wbl_host_shared_memory_create", 0)
	case "linux_host_map_shared":
		g.emitProcessTimeCall(op, "__wbl_host_map_shared", 0)
	case "linux_host_wake_create":
		g.emitProcessTimeCall(op, "__wbl_host_wake_create", 0)
	case "linux_host_wake_signal":
		g.emitProcessTimeCall(op, "__wbl_host_wake_signal", 0)
	case "linux_host_waitset_create":
		g.emitProcessTimeCall(op, "__wbl_host_waitset_create", 0)
	case "linux_host_waitset_add":
		g.emitProcessTimeCall(op, "__wbl_host_waitset_add", 0)
	case "linux_host_waitset_remove":
		g.emitProcessTimeCall(op, "__wbl_host_waitset_remove", 0)
	case "linux_host_waitset_wait":
		g.emitProcessTimeCall(op, "__wbl_host_waitset_wait", 0)
	case "linux_host_waitset_event_at":
		g.emitProcessTimeCall(op, "__wbl_host_waitset_event_at", 0)
	case "std_deadline_scalar":
		g.emitProcessTimeCall(op, "__wbl_deadline_scalar", 0)
	case "std_deadline_validate_after":
		g.emitProcessTimeCall(op, "__wbl_deadline_validate_after", 0)
	case "linux_complete_process":
		g.loadReference(op.Args[0])
		g.line("    mov [host_exit_code], rax")
	default:
		g.line("    jmp __wbl_fail_96")
	}
	return true
}

func (g *generator) storeWordToRef(ref *core.Reference) {
	g.emitDescriptorAddress(ref)
	g.line("    mov rdi, rax")
	g.line("    call __wbl_set_inline")
}

func (g *generator) emitLoadReferencesToRegs(args []*core.Reference, regs []string) {
	for _, arg := range args {
		g.loadReference(arg)
		g.line("    push rax")
	}
	for i := len(regs) - 1; i >= 0; i-- {
		g.line("    pop %s", regs[i])
	}
}

func (g *generator) emitWideSetCall(op *core.Operation, helper string) {
	g.emitDescriptorAddress(op.Args[2])
	g.line("    mov rdi, rax")
	g.emitDescriptorAddress(op.Args[0])
	g.line("    mov rsi, rax")
	g.emitDescriptorAddress(op.Args[1])
	g.line("    mov rdx, rax")
	g.line("    call %s", helper)
}

func (g *generator) emitWordBinaryResult(op *core.Operation, kind string) {
	g.loadReference(op.Args[0])
	g.line("    push rax")
	g.loadReference(op.Args[1])
	g.line("    mov rbx, rax")
	g.line("    pop rax")
	switch kind {
	case "add":
		g.line("    add rax, rbx")
	case "sub":
		g.line("    sub rax, rbx")
	case "imul":
		g.line("    imul rax, rbx")
	case "idiv":
		g.emitSignedDivideModulo(op, false)
	case "imod":
		g.emitSignedDivideModulo(op, true)
	case "udiv":
		g.line("    test rbx, rbx")
		g.line("    jz __wbl_fail_97")
		g.line("    mov rdx, 0")
		g.line("    div rbx")
	case "umod":
		g.line("    test rbx, rbx")
		g.line("    jz __wbl_fail_97")
		g.line("    mov rdx, 0")
		g.line("    div rbx")
		g.line("    mov rax, rdx")
	case "shl":
		g.line("    cmp rbx, 64")
		g.line("    jae .lib_shift_zero_%s", safeLocal(op.ID))
		g.line("    mov rcx, rbx")
		g.line("    shl rax, cl")
		g.line("    jmp .lib_shift_done_%s", safeLocal(op.ID))
		g.line(".lib_shift_zero_%s:", safeLocal(op.ID))
		g.line("    mov rax, 0")
		g.line(".lib_shift_done_%s:", safeLocal(op.ID))
	case "shr":
		g.line("    cmp rbx, 64")
		g.line("    jae .lib_shift_zero_%s", safeLocal(op.ID))
		g.line("    mov rcx, rbx")
		g.line("    shr rax, cl")
		g.line("    jmp .lib_shift_done_%s", safeLocal(op.ID))
		g.line(".lib_shift_zero_%s:", safeLocal(op.ID))
		g.line("    mov rax, 0")
		g.line(".lib_shift_done_%s:", safeLocal(op.ID))
	}
	g.line("    mov rsi, rax")
	g.storeWordToRef(op.Results[0])
}

func (g *generator) emitSignedDivideModulo(op *core.Operation, modulo bool) {
	suffix := safeLocal(op.ID)
	g.line("    test rbx, rbx")
	g.line("    jz __wbl_fail_97")
	g.line("    mov rdx, rax")
	g.line("    shl rdx, 1")
	g.line("    jnz .lib_div_normal_%s", suffix)
	g.line("    test rax, rax")
	g.line("    jns .lib_div_normal_%s", suffix)
	g.line("    mov rdx, rbx")
	g.line("    inc rdx")
	g.line("    jnz .lib_div_normal_%s", suffix)
	if modulo {
		g.line("    mov rax, 0")
	}
	g.line("    jmp .lib_div_done_%s", suffix)
	g.line(".lib_div_normal_%s:", suffix)
	g.line("    cqo")
	g.line("    idiv rbx")
	if modulo {
		g.line("    mov rax, rdx")
	}
	g.line(".lib_div_done_%s:", suffix)
}

func (g *generator) emitWordCompareResult(op *core.Operation, signed bool) {
	g.loadReference(op.Args[0])
	g.line("    push rax")
	g.loadReference(op.Args[1])
	g.line("    mov rbx, rax")
	g.line("    pop rax")
	g.line("    cmp rax, rbx")
	if signed {
		g.line("    mov rcx, 0")
		g.line("    setl cl")
		g.line("    mov rdx, 0")
		g.line("    setg dl")
	} else {
		g.line("    mov rcx, 0")
		g.line("    setb cl")
		g.line("    mov rdx, 0")
		g.line("    seta dl")
	}
	g.line("    mov rax, rdx")
	g.line("    sub rax, rcx")
	g.line("    mov rsi, rax")
	g.storeWordToRef(op.Results[0])
}

func (g *generator) emitWordMinMaxResult(op *core.Operation, mode string) {
	suffix := safeLocal(op.ID)
	g.loadReference(op.Args[0])
	g.line("    push rax")
	g.loadReference(op.Args[1])
	g.line("    mov rbx, rax")
	g.line("    pop rax")
	g.line("    cmp rax, rbx")
	if mode == "min" {
		g.line("    jle .lib_minmax_keep_%s", suffix)
	} else {
		g.line("    jge .lib_minmax_keep_%s", suffix)
	}
	g.line("    mov rax, rbx")
	g.line(".lib_minmax_keep_%s:", suffix)
	g.line("    mov rsi, rax")
	g.storeWordToRef(op.Results[0])
}

func (g *generator) emitCheckedBinaryResult(op *core.Operation, kind string) {
	g.loadReference(op.Args[0])
	g.line("    push rax")
	g.loadReference(op.Args[1])
	g.line("    mov rbx, rax")
	g.line("    pop rax")
	g.line("    mov rcx, 0")
	switch kind {
	case "add":
		g.line("    add rax, rbx")
		g.line("    seto cl")
	case "sub":
		g.line("    sub rax, rbx")
		g.line("    seto cl")
	case "imul":
		g.line("    imul rax, rbx")
		g.line("    seto cl")
	case "idiv":
		g.line("    test rbx, rbx")
		g.line("    setz cl")
		g.line("    jz .lib_checked_done_%s", safeLocal(op.ID))
		g.emitSignedDivideModulo(op, false)
		g.line(".lib_checked_done_%s:", safeLocal(op.ID))
	}
	g.line("    push rcx")
	g.line("    mov rsi, rax")
	g.storeWordToRef(op.Results[0])
	g.line("    pop rsi")
	g.storeWordToRef(op.Results[1])
}

func (g *generator) emitUnsignedSaturatingResult(op *core.Operation, kind string) {
	g.loadReference(op.Args[0])
	g.line("    push rax")
	g.loadReference(op.Args[1])
	g.line("    mov rbx, rax")
	g.line("    pop rax")
	switch kind {
	case "add":
		g.line("    add rax, rbx")
		g.line("    jc .lib_sat_overflow_%s", safeLocal(op.ID))
		g.line("    jmp .lib_sat_done_%s", safeLocal(op.ID))
		g.line(".lib_sat_overflow_%s:", safeLocal(op.ID))
		g.line("    mov rax, -1")
	case "sub":
		g.line("    sub rax, rbx")
		g.line("    jc .lib_sat_underflow_%s", safeLocal(op.ID))
		g.line("    jmp .lib_sat_done_%s", safeLocal(op.ID))
		g.line(".lib_sat_underflow_%s:", safeLocal(op.ID))
		g.line("    mov rax, 0")
	case "mul":
		g.line("    mul rbx")
		g.line("    cmp rdx, 0")
		g.line("    je .lib_sat_done_%s", safeLocal(op.ID))
		g.line("    mov rax, -1")
	}
	g.line(".lib_sat_done_%s:", safeLocal(op.ID))
	g.line("    mov rsi, rax")
	g.storeWordToRef(op.Results[0])
}

func (g *generator) emitSignedSaturatingResult(op *core.Operation, kind string) {
	suffix := safeLocal(op.ID)
	g.loadReference(op.Args[0])
	g.line("    push rax")
	g.loadReference(op.Args[1])
	g.line("    mov rbx, rax")
	g.line("    pop rax")
	switch kind {
	case "add":
		g.line("    add rax, rbx")
		g.line("    jo .lib_ssat_overflow_%s", suffix)
		g.line("    jmp .lib_ssat_done_%s", suffix)
	case "sub":
		g.line("    sub rax, rbx")
		g.line("    jo .lib_ssat_overflow_%s", suffix)
		g.line("    jmp .lib_ssat_done_%s", suffix)
	case "mul":
		g.line("    mov rcx, rax")
		g.line("    xor rcx, rbx")
		g.line("    imul rax, rbx")
		g.line("    jo .lib_ssat_mul_overflow_%s", suffix)
		g.line("    jmp .lib_ssat_done_%s", suffix)
	}
	g.line(".lib_ssat_overflow_%s:", suffix)
	g.line("    cmp rax, 0")
	g.line("    jl .lib_ssat_pos_%s", suffix)
	g.line("    mov rax, 0x8000000000000000")
	g.line("    jmp .lib_ssat_done_%s", suffix)
	g.line(".lib_ssat_pos_%s:", suffix)
	g.line("    mov rax, 0x7fffffffffffffff")
	g.line("    jmp .lib_ssat_done_%s", suffix)
	g.line(".lib_ssat_mul_overflow_%s:", suffix)
	g.line("    cmp rcx, 0")
	g.line("    jl .lib_ssat_mul_neg_%s", suffix)
	g.line("    mov rax, 0x7fffffffffffffff")
	g.line("    jmp .lib_ssat_done_%s", suffix)
	g.line(".lib_ssat_mul_neg_%s:", suffix)
	g.line("    mov rax, 0x8000000000000000")
	g.line(".lib_ssat_done_%s:", suffix)
	g.line("    mov rsi, rax")
	g.storeWordToRef(op.Results[0])
}

func (g *generator) emitAlignResult(op *core.Operation, up bool) {
	g.loadReference(op.Args[0])
	g.line("    push rax")
	g.loadReference(op.Args[1])
	g.line("    mov rbx, rax")
	g.line("    pop rax")
	g.line("    cmp rbx, 0")
	g.line("    je __wbl_fail_96")
	if up {
		g.line("    mov rcx, rbx")
		g.line("    dec rcx")
		g.line("    add rax, rcx")
	}
	g.line("    mov rdx, 0")
	g.line("    div rbx")
	g.line("    imul rax, rbx")
	g.line("    mov rsi, rax")
	g.storeWordToRef(op.Results[0])
}

func (g *generator) emitLinuxWrite(buffer *core.Reference, status *core.Reference, count *core.Reference) {
	g.emitDescriptorAddress(buffer)
	g.line("    mov rdi, rax")
	g.line("    call __wbl_address_at")
	g.line("    mov rsi, rax")
	if count == nil {
		g.emitDescriptorAddress(buffer)
		g.line("    mov rdi, rax")
		g.line("    call __wbl_sizeof")
		g.line("    mov rdx, rax")
	} else {
		g.loadReference(count)
		g.line("    mov rdx, rax")
	}
	g.line("    mov rax, 1")
	g.line("    mov rdi, 1")
	g.line("    syscall")
	g.line("    mov rsi, rax")
	g.storeWordToRef(status)
}

func (g *generator) emitLinuxUnarySyscall(op *core.Operation, number int) {
	g.loadReference(op.Args[0])
	g.line("    mov rdi, rax")
	g.line("    mov rax, %d", number)
	g.line("    syscall")
	g.line("    mov rsi, rax")
	g.storeWordToRef(op.Results[0])
}

func (g *generator) emitLinuxFileOpen(op *core.Operation) {
	g.emitDescriptorAddress(op.Args[0])
	g.line("    mov rdi, rax")
	g.line("    call __wbl_address_at")
	g.line("    push rax")
	g.loadReference(op.Args[1])
	g.line("    push rax")
	g.loadReference(op.Args[2])
	g.line("    mov rdx, rax")
	g.line("    pop rsi")
	g.line("    pop rdi")
	g.line("    mov rax, 2")
	g.line("    syscall")
	g.line("    push rax")
	g.line("    mov rsi, rax")
	g.storeWordToRef(op.Results[0])
	g.line("    pop rax")
	g.line("    cmp rax, 0")
	g.line("    setl al")
	g.line("    movzx rsi, al")
	g.storeWordToRef(op.Results[1])
}

func (g *generator) emitLinuxReadWrite(op *core.Operation, number int) {
	if number == 0 {
		g.emitConformantLinuxRead(op)
		return
	}
	g.loadReference(op.Args[0])
	g.line("    push rax")
	g.emitDescriptorAddress(op.Args[1])
	g.line("    mov rdi, rax")
	g.line("    call __wbl_address_at")
	g.line("    push rax")
	g.loadReference(op.Args[2])
	g.line("    mov rdx, rax")
	g.line("    pop rsi")
	g.line("    pop rdi")
	g.line("    mov rax, %d", number)
	g.line("    syscall")
	g.line("    push rax")
	g.line("    mov rsi, rax")
	g.storeWordToRef(op.Results[0])
	g.line("    pop rax")
	g.line("    cmp rax, 0")
	g.line("    setl al")
	g.line("    movzx rsi, al")
	g.storeWordToRef(op.Results[1])
}

func (g *generator) emitLinuxFileSeek(op *core.Operation) {
	g.emitLoadReferencesToRegs(op.Args, []string{"rdi", "rsi", "rdx"})
	g.line("    mov rax, 8")
	g.line("    syscall")
	g.line("    push rax")
	g.line("    mov rsi, rax")
	g.storeWordToRef(op.Results[0])
	g.line("    pop rax")
	g.line("    cmp rax, 0")
	g.line("    setl al")
	g.line("    movzx rsi, al")
	g.storeWordToRef(op.Results[1])
}

func (g *generator) trapBindingForCall(op *core.Operation) (x86_64.TrapBinding, bool) {
	fn := g.functions[op.CalleeID]
	if fn == nil {
		return x86_64.TrapBinding{}, false
	}
	module := g.moduleByID(fn.ModuleID)
	if module == nil {
		return x86_64.TrapBinding{}, false
	}
	return x86_64.LookupTrapBinding(module.SourceSHA256, op.CallKind, fn.Name, len(op.Args), len(op.Results))
}

func (g *generator) moduleByID(id string) *core.Module {
	for _, module := range g.program.Modules {
		if module.ID == id {
			return module
		}
	}
	return nil
}

func controlRegister(op string) string {
	switch op {
	case "read_cr0", "write_cr0":
		return "cr0"
	case "read_cr2":
		return "cr2"
	case "read_cr3", "write_cr3":
		return "cr3"
	case "read_cr4", "write_cr4":
		return "cr4"
	default:
		return "cr0"
	}
}

func (g *generator) emitPAERExit(op *core.Operation) {
	if len(op.ReturnIDs) == 0 {
		g.line("    mov rdi, 0")
		g.line("    mov rsi, 0")
		g.line("    call __wbl_paer_exit")
		return
	}
	g.emitNativeStackArrayReservation(len(op.ReturnIDs) * 8)
	g.line("    sub rsp, %d", len(op.ReturnIDs)*8)
	for i, id := range op.ReturnIDs {
		g.emitDescriptorAddress(&core.Reference{Kind: "binding", ID: id})
		g.line("    mov [rsp + %d], rax", i*8)
	}
	g.line("    mov rdi, %d", len(op.ReturnIDs))
	g.line("    mov rsi, rsp")
	g.line("    call __wbl_paer_exit")
	g.line("    add rsp, %d", len(op.ReturnIDs)*8)
}

func (g *generator) emitCompletion(op *core.Operation) {
	if op.Source != nil {
		g.loadReference(op.Source)
	} else if op.Completion == "fail" {
		g.line("    mov rax, 1")
	} else {
		g.line("    mov rax, 0")
	}
	if op.Completion == "fail" {
		g.line("    cmp rax, 0")
		g.line("    jne .completion_%s", safeLocal(op.ID))
		g.line("    mov rax, 1")
		g.line(".completion_%s:", safeLocal(op.ID))
	}
	if g.isEnvironmentObjectProfile() {
		g.emitLoadCurrentContext("rcx")
		if op.Completion == "fail" {
			g.line("    mov qword [rcx + %d], 1", ContextCompletionClassOffset)
		} else {
			g.line("    mov qword [rcx + %d], 0", ContextCompletionClassOffset)
		}
		g.line("    mov [rcx + %d], rax", ContextCompletionValueOffset)
		return
	}
	g.line("    mov [host_exit_code], rax")
}

func (g *generator) emitTerminator(term core.Terminator) {
	switch term.Kind {
	case "Jump":
		g.line("    jmp %s", g.blockLabel(term.Target))
	case "Branch":
		g.loadReference(term.Condition)
		g.line("    cmp rax, 0")
		g.line("    jne %s", g.blockLabel(term.TrueBlock))
		g.line("    jmp %s", g.blockLabel(term.FalseBlock))
	case "Return":
		if g.currentFn != nil {
			for _, offset := range sortedOffsets(g.releaseFrameOffsets()) {
				g.line("    lea rdi, [rbp - %d]", offset)
				g.line("    call __wbl_release_descriptor_current")
			}
		}
		g.line("    leave")
		g.line("    ret")
	case "Done":
		if g.currentInit {
			if g.initExit != "" {
				g.line("    jmp %s", g.initExit)
			} else {
				g.line("    ; module initialization done")
			}
			return
		}
		if g.profile == profileFreestanding {
			g.line("    call __wbl_complete")
			g.line("    leave")
			g.line("    ret")
			return
		}
		if g.isUEFI() {
			g.line("    jmp wbl_uefi_exit")
			return
		}
		g.line("    jmp __wbl_host_exit")
	}
}

func (g *generator) loadReference(ref *core.Reference) {
	if ref == nil {
		g.line("    mov rax, 0")
		return
	}
	switch ref.Kind {
	case "value":
		g.emitValueAddress(ref.ID)
		g.line("    mov rdi, rax")
		if g.hasValueExtent(ref.ID) {
			g.emitValueExtentAddress("rdx", ref.ID)
			g.line("    mov rdx, [rdx]")
			g.line("    call __wbl_load_value_word")
		} else {
			g.line("    call __wbl_load_word")
		}
	case "variable", "binding":
		g.emitDescriptorAddress(ref)
		g.line("    mov rdi, rax")
		g.line("    call __wbl_load_word")
	case "hardware":
		g.emitHardwareLoad(ref.HardwareName)
	default:
		g.line("    mov rax, 0")
	}
	g.emitStructuralValueDrop(ref)
}

func (g *generator) emitDescriptorAddress(ref *core.Reference) {
	if ref == nil {
		g.line("    mov rax, 0")
		return
	}
	switch ref.Kind {
	case "variable":
		if slot, ok := g.localSlots[ref.ID]; ok && len(slot.DescOffsets) > 0 {
			g.line("    lea rax, [rbp - %d]", slot.DescOffsets[0])
			return
		}
		g.emitInstanceAddress("rax", g.descriptors[ref.ID])
	case "binding":
		index := g.bindingIndex[g.currentFn.ID][ref.ID]
		g.line("    mov rax, [rbp + %d]", 24+index*8)
	case "value":
		g.emitValueAddress(ref.ID)
	default:
		g.line("    mov rax, 0")
	}
}

func (g *generator) emitValueAddress(id string) {
	if id == "" {
		g.line("    mov rax, 0")
		return
	}
	if g.currentFn != nil {
		g.line("    lea rax, [rbp - %d]", g.valueOffset(id))
		return
	}
	g.emitInstanceAddress("rax", label("value", id))
}

func (g *generator) storeInlineValue(id string) {
	if id == "" {
		return
	}
	g.line("    mov rsi, rax")
	g.emitValueAddress(id)
	g.line("    mov rdi, rax")
	g.line("    call __wbl_set_inline")
}

func (g *generator) valueOffset(id string) int {
	if offset, ok := g.valueSlots[id]; ok {
		return offset
	}
	return x86_64.DescriptorSizeBytes
}

func (g *generator) blockLabel(id string) string {
	return label("block", id)
}

func (g *generator) emitRuntime() {
	g.emitModuleInstanceRuntime()
	g.emitRuntimeV306()
}

func collectBlockValues(block *core.Block) []string {
	seen := map[string]bool{}
	var out []string
	for _, op := range block.Operations {
		if op.Result != "" && !seen[op.Result] {
			seen[op.Result] = true
			out = append(out, op.Result)
		}
	}
	return out
}

func collectFunctionFrameLayout(fn *core.Function) x86_64.FunctionFrameLayout {
	return x86_64.CollectFunctionFrameLayout(fn)
}

func sortedOffsets(values map[string]int) []int {
	var out []int
	for _, offset := range values {
		out = append(out, offset)
	}
	sort.Ints(out)
	return out
}

func sortedFrameValueIDs(values map[string]int) []string {
	var ids []string
	for id := range values {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (g *generator) releaseFrameOffsets() map[string]int {
	out := map[string]int{}
	for id, offset := range g.valueSlots {
		out[id] = offset
	}
	for id, slot := range g.localSlots {
		if len(slot.DescOffsets) > 0 {
			out[id] = slot.DescOffsets[0]
		}
	}
	return out
}

func (g *generator) emitInitLocalSlots(fn *core.Function) {
	for _, local := range fn.Locals {
		slot, ok := g.localSlots[local.ID]
		if !ok || len(slot.DescOffsets) == 0 {
			continue
		}
		g.emitInitLocalDisplay(slot)
		switch {
		case len(slot.Chunks) > 0:
			g.emitInitFixedLocalDescriptor(slot)
		case slot.Dynamic:
			g.emitInitDynamicLocalDescriptor(slot)
		default:
			g.emitInitInlineLocalDescriptor(slot)
		}
	}
}

func (g *generator) emitInitLocalDisplay(slot x86_64.FrameLocalSlot) {
	descOffset := slot.DescOffsets[0]
	g.line("    lea rax, [rbp - %d]", descOffset)
	g.line("    mov %s, rax", frameField(slot.DisplayOffset, x86_64.DisplayOffsetDescriptor))
	g.line("    mov qword %s, 0", frameField(slot.DisplayOffset, x86_64.DisplayOffsetVariableID))
	g.line("    mov qword %s, 0", frameField(slot.DisplayOffset, x86_64.DisplayOffsetModuleID))
	g.line("    mov qword %s, 0", frameField(slot.DisplayOffset, x86_64.DisplayOffsetName))
	g.line("    mov qword %s, %d", frameField(slot.DisplayOffset, x86_64.DisplayOffsetFlags), localDisplayFlags(slot))
	g.line("    mov qword %s, 0", frameField(slot.DisplayOffset, x86_64.DisplayOffsetGeneration))
	g.line("    mov qword %s, %d", frameField(slot.DisplayOffset, x86_64.DisplayOffsetFixedSize), slot.FixedBytes)
}

func localDisplayFlags(slot x86_64.FrameLocalSlot) int {
	flags := displayFlagOrdinary
	if slot.Dynamic {
		flags |= displayFlagDynamic
	} else if len(slot.Chunks) > 0 {
		flags |= displayFlagFixed
	}
	return flags
}

func (g *generator) emitInitInlineLocalDescriptor(slot x86_64.FrameLocalSlot) {
	descOffset := slot.DescOffsets[0]
	g.line("    mov qword %s, 0", frameField(descOffset, x86_64.OffsetStartAddress))
	g.line("    mov qword %s, 0", frameField(descOffset, x86_64.OffsetSize))
	g.line("    mov qword %s, 0", frameField(descOffset, x86_64.OffsetLeftLink))
	g.line("    mov qword %s, 0", frameField(descOffset, x86_64.OffsetRightLink))
	g.line("    lea rax, [rbp - %d]", slot.DisplayOffset)
	g.line("    mov %s, rax", frameField(descOffset, x86_64.OffsetDisplayLink))
}

func (g *generator) emitInitDynamicLocalDescriptor(slot x86_64.FrameLocalSlot) {
	descOffset := slot.DescOffsets[0]
	g.line("    lea rax, [dynamic_empty_anchor]")
	g.line("    mov %s, rax", frameField(descOffset, x86_64.OffsetStartAddress))
	g.line("    mov qword %s, 0", frameField(descOffset, x86_64.OffsetSize))
	g.line("    mov qword %s, 0", frameField(descOffset, x86_64.OffsetLeftLink))
	g.line("    mov qword %s, 0", frameField(descOffset, x86_64.OffsetRightLink))
	g.line("    lea rax, [rbp - %d]", slot.DisplayOffset)
	g.line("    mov %s, rax", frameField(descOffset, x86_64.OffsetDisplayLink))
}

func (g *generator) emitInitFixedLocalDescriptor(slot x86_64.FrameLocalSlot) {
	for i, descOffset := range slot.DescOffsets {
		g.line("    lea rax, [rbp - %d]", slot.StorageOffsets[i])
		g.line("    mov %s, rax", frameField(descOffset, x86_64.OffsetStartAddress))
		g.line("    mov qword %s, %d", frameField(descOffset, x86_64.OffsetSize), slot.Chunks[i])
		if i == 0 {
			g.line("    mov qword %s, 0", frameField(descOffset, x86_64.OffsetLeftLink))
		} else {
			g.line("    lea rax, [rbp - %d]", slot.DescOffsets[i-1])
			g.line("    mov %s, rax", frameField(descOffset, x86_64.OffsetLeftLink))
		}
		if i+1 == len(slot.DescOffsets) {
			g.line("    mov qword %s, 0", frameField(descOffset, x86_64.OffsetRightLink))
		} else {
			g.line("    lea rax, [rbp - %d]", slot.DescOffsets[i+1])
			g.line("    mov %s, rax", frameField(descOffset, x86_64.OffsetRightLink))
		}
		g.line("    lea rax, [rbp - %d]", slot.DisplayOffset)
		g.line("    mov %s, rax", frameField(descOffset, x86_64.OffsetDisplayLink))
	}
}

func frameField(baseOffset int, fieldOffset int) string {
	if fieldOffset == 0 {
		return fmt.Sprintf("[rbp - %d]", baseOffset)
	}
	return fmt.Sprintf("[rbp - %d + %d]", baseOffset, fieldOffset)
}

func align16(n int) int {
	if n%16 == 0 {
		return n
	}
	return n + 16 - n%16
}

func label(prefix string, id string) string {
	var b strings.Builder
	b.WriteString(prefix)
	b.WriteByte('_')
	for _, r := range id {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func fixedStorageLabel(id string, index int) string {
	if index <= 1 {
		return label("storage", id)
	}
	return fmt.Sprintf("%s_block_%04d", label("storage", id), index)
}

func displayNameLabel(id string) string {
	return label("display_name", id)
}

func displayNameText(variable *core.Variable) string {
	if variable == nil {
		return "unknown"
	}
	if variable.SourceName != "" {
		return variable.SourceName
	}
	if variable.Name != "" {
		return variable.Name
	}
	return variable.ID
}

func fixedContinuationDescriptorLabel(id string, index int) string {
	return fmt.Sprintf("%s_block_%04d", label("desc", id), index)
}

func storageChunks(size uint64) []uint64 {
	if size == 0 {
		return nil
	}
	var chunks []uint64
	remaining := size
	for remaining > 0 {
		chunk := uint64(MemoryBlockPayloadBytes)
		if remaining < chunk {
			chunk = remaining
		}
		chunks = append(chunks, chunk)
		remaining -= chunk
	}
	return chunks
}

func safeLocal(id string) string {
	return strings.TrimPrefix(label("", id), "_")
}

func (g *generator) line(format string, args ...interface{}) {
	text := format
	if len(args) == 0 {
		text = format
	} else {
		text = fmt.Sprintf(format, args...)
	}
	if g.usesViews() && !g.emittingViewWrappers {
		if replacement, ok := viewWrappedLabels[text]; ok {
			text = replacement
		}
	}
	g.emitStructuredLine(text)
}
