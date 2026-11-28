package linuxhosted

// HOST-01 implements the frozen process/time boundary without changing the WBL
// descriptor, PAER or context ABI. Native templates pass through the same
// structured instruction parser/encoder as existing runtime helpers (no assembler
// or native library is used by production builds).
import (
	"fmt"
	"strings"

	core "waferbyte/wbl/compiler-v3/ir"
	"waferbyte/wbl/compiler-v3/target/x86_64"
)

const (
	hostInspectionLimit = 16 * 1024 * 1024
	hostVectorLimit     = 1048576
	hostStringLimit     = 131072 // includes the kernel's terminating NUL
	hostInvalidArgument = 65536
	hostRange           = 65537
	hostOverflow        = 65538
	hostLimit           = 65542
	hostNotInitialized  = 65544
)

// Linux is an environment capability, not an instruction implied by x86-64.
// Check before emission, including calls in initializers and imported bodies.
func verifyLinuxEnvironment(program *core.Program, target string) error {
	if target == TargetName {
		return nil
	}
	functions := map[string]*core.Function{}
	modules := map[string]*core.Module{}
	for _, m := range program.Modules {
		modules[m.ID] = m
	}
	for _, f := range program.Functions {
		functions[f.ID] = f
	}
	check := func(block *core.Block) error {
		for _, op := range block.Operations {
			f := functions[op.CalleeID]
			if f == nil {
				continue
			}
			m := modules[f.ModuleID]
			if m != nil && (m.SourceSHA256 == x86_64.PlatformLinuxSHA256 || m.SourceSHA256 == x86_64.PlatformLinuxHostSHA256 || m.SourceSHA256 == x86_64.ReleasedSDK1017LinuxHostSHA256) {
				return &Diagnostic{Message: fmt.Sprintf("%s: Linux-hosted operation %s requires %s", target, f.Name, TargetName)}
			}
		}
		return nil
	}
	for _, m := range program.Modules {
		for _, b := range moduleBlocks(m) {
			if err := check(b); err != nil {
				return err
			}
		}
	}
	for _, f := range program.Functions {
		for _, b := range f.Blocks {
			if err := check(b); err != nil {
				return err
			}
		}
	}
	return nil
}

// Results are touched in the caller's PAER frame, just like an ordinary get-call.
// The private helper receives a transient array of descriptor addresses, never
// application-visible startup pointers. RBP continues to identify the WBL frame.
func (g *generator) emitProcessTimeCall(op *core.Operation, helper string, mode int) {
	if g.currentFn != nil {
		for _, result := range op.Results {
			g.emitDescriptorAddress(result)
			g.line("    mov rdi, rax")
			g.line("    call __wbl_paer_touch")
		}
	}
	actuals := append(append([]*core.Reference{}, op.Args...), op.Results...)
	for i := len(actuals) - 1; i >= 0; i-- {
		g.emitDescriptorAddress(actuals[i])
		g.line("    push rax")
	}
	g.line("    mov rdi, rsp")
	g.line("    mov rsi, %d", mode)
	g.line("    call %s", helper)
	g.line("    add rsp, %d", len(actuals)*8)
}

func (g *generator) emitFoundationText(text string) {
	r := strings.NewReplacer("@budget@", fmt.Sprint(hostInspectionLimit), "@vectors@", fmt.Sprint(hostVectorLimit),
		"@strings@", fmt.Sprint(hostStringLimit), "@invalid@", fmt.Sprint(hostInvalidArgument),
		"@range@", fmt.Sprint(hostRange), "@overflow@", fmt.Sprint(hostOverflow),
		"@limit@", fmt.Sprint(hostLimit), "@uninitialized@", fmt.Sprint(hostNotInitialized))
	for _, line := range strings.Split(r.Replace(text), "\n") {
		g.line("%s", line)
	}
}

func (g *generator) emitHostedStartupData() {
	// Eight image-owned words (64 bytes); not context state or public symbols.
	for _, name := range []string{"initial_rsp", "argc", "argv", "envp", "env_end", "upper", "env_count", "ready"} {
		g.line("__wbl_host_%s: dq 0", name)
	}
}

func (g *generator) emitHostedProcessTimeRuntime() {
	g.emitHostedStartupCapture()
	g.emitHostedArgumentRuntime()
	g.emitHostedEnvironmentRuntime()
	g.emitHostedClockRuntime()
}

func (g *generator) usesDeadlineModule() bool {
	for _, module := range g.program.Modules {
		if module.SourceSHA256 == x86_64.StdDeadlineSHA256 {
			return true
		}
	}
	return false
}

func (g *generator) emitHostedStartupCapture() {
	// Kernel-created vectors/strings are trusted mapped process-entry objects.
	// Validate counts, arithmetic, terminators and pointer envelope before any WBL
	// initializer. This is not a safe probe for arbitrary fabricated machine memory.
	g.emitFoundationText(`
__wbl_host_capture_startup:
    call __wbl_host_stack_budget_init
    cmp qword [__wbl_host_ready], 0
    jne __wbl_fail_96
    test rdi, rdi
    jz __wbl_fail_96
    test rdi, 7
    jnz __wbl_fail_96
    mov r10, rdi
    add r10, @budget@
    jc __wbl_fail_96
    mov [__wbl_host_initial_rsp], rdi
    mov [__wbl_host_upper], r10
    mov rax, [rdi]
    cmp rax, @vectors@
    jae __wbl_fail_96
    mov [__wbl_host_argc], rax
    lea r11, [rdi + 8]
    mov [__wbl_host_argv], r11
    mov r8, rax
    shl rax, 3
    add rax, r11
    jc __wbl_fail_96
    cmp rax, r10
    jae __wbl_fail_96
    mov rsi, r11
.argv:
    cmp rsi, rax
    jae .argv_end
    cmp qword [rsi], 0
    je __wbl_fail_96
    add rsi, 8
    jmp .argv
.argv_end:
    cmp qword [rax], 0
    jne __wbl_fail_96
    add rax, 8
    mov [__wbl_host_envp], rax
    add r8, 2
    mov rdx, 0
.env:
    cmp r8, @vectors@
    ja __wbl_fail_96
    cmp rax, r10
    jae __wbl_fail_96
    cmp qword [rax], 0
    je .env_end
    inc rdx
    inc r8
    add rax, 8
    jmp .env
.env_end:
    mov [__wbl_host_env_end], rax
    mov [__wbl_host_env_count], rdx
    lea r8, [rax + 8]
    mov r9, r10
    sub r9, r8
    mov rsi, [__wbl_host_argv]
.vector:
    cmp rsi, [__wbl_host_env_end]
    jae .ready
    mov rdi, [rsi]
    add rsi, 8
    test rdi, rdi
    jz .vector
    cmp rdi, r8
    jb __wbl_fail_96
.string:
    test r9, r9
    jz __wbl_fail_96
    cmp rdi, r10
    jae __wbl_fail_96
    dec r9
    cmp byte [rdi], 0
    je .vector
    inc rdi
    jmp .string
.ready:
    mov qword [__wbl_host_ready], 1
    ret

__wbl_host_string_length:
    mov rax, 0
.byte:
    cmp rax, @strings@
    jae .limit
    cmp rdi, [__wbl_host_upper]
    jae .limit
    cmp byte [rdi], 0
    je .done
    inc rdi
    inc rax
    jmp .byte
.limit:
    mov rax, 0
    mov rdx, @limit@
    ret
.done:
    mov rdx, 0
    ret
`)
}

// These descriptor helpers have no Linux dependency. Deadline arithmetic stays
// ordinary WBL; only ABI-safe scalar decoding and descriptor-identity validation
// require native support. In particular, addressAT(empty dynamic values) cannot
// safely stand in for descriptor identity.
func (g *generator) emitFoundationDescriptorRuntime() {
	g.emitFoundationText(`
__wbl_foundation_scalar:
    cmp qword [rdi], 0
    jne .external
    mov rax, [rdi + 8]
    mov rdx, 0
    ret
.external:
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    call __wbl_sizeof
    cmp rax, 8
    ja .invalid
    mov r13, rax
    mov r14, 0
    mov r15, 0
.byte:
    cmp r14, r13
    jae .done
    mov rdi, r12
    mov rsi, r14
    call __wbl_read_byte
    movzx rax, al
    mov rcx, r14
    shl rcx, 3
    shl rax, cl
    or r15, rax
    inc r14
    jmp .byte
.done:
    mov rax, r15
    mov rdx, 0
    jmp .return
.invalid:
    mov rax, 0
    mov rdx, @invalid@
.return:
    pop r15
    pop r14
    pop r13
    pop r12
    ret

__wbl_foundation_unique_results:
    mov r8, 0
.outer:
    cmp r8, rsi
    jae .valid
    mov r9, r8
    inc r9
.inner:
    cmp r9, rsi
    jae .next
    mov rax, [rdi + r8*8]
    cmp rax, [rdi + r9*8]
    je .invalid
    inc r9
    jmp .inner
.next:
    inc r8
    jmp .outer
.invalid:
    mov rax, @invalid@
    ret
.valid:
    mov rax, 0
    ret

__wbl_foundation_publish_words:
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov r15, 0
.word:
    cmp r15, r14
    jae .done
    mov rdi, [r12 + r15*8]
    mov rsi, [r13 + r15*8]
    call __wbl_set_inline
    inc r15
    jmp .word
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    ret

__wbl_deadline_scalar:
    push r12
    mov r12, rdi
    mov rdi, [r12]
    call __wbl_foundation_scalar
    test rdx, rdx
    jnz __wbl_fail_96
    mov rsi, rax
    mov rdi, [r12 + 8]
    call __wbl_set_inline
    pop r12
    ret

__wbl_deadline_validate_after:
    push r12
    push r13
    mov r12, rdi
    mov rdi, [r12]
    call __wbl_foundation_scalar
    mov r13, rdx
    test r13, r13
    jnz .result
    mov rdi, [r12 + 8]
    call __wbl_foundation_scalar
    mov r13, rdx
    test r13, r13
    jnz .result
    mov rax, [r12 + 16]
    cmp rax, [r12 + 24]
    jne .result
    mov r13, @invalid@
.result:
    mov rdi, [r12 + 32]
    mov rsi, r13
    call __wbl_set_inline
    pop r13
    pop r12
    ret
`)
}

func (g *generator) emitHostedArgumentRuntime() {
	g.emitFoundationText(`
__wbl_host_argument_count:
    cmp qword [__wbl_host_ready], 1
    jne __wbl_fail_96
    mov rdi, [rdi]
    mov rsi, [__wbl_host_argc]
    jmp __wbl_set_inline

__wbl_host_copy_bytes:
    push r12
    push r13
    push r14
    sub rsp, 40
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov qword [rsp], 0
    mov qword [rsp + 8], 0
    mov qword [rsp + 16], 0
    mov qword [rsp + 24], 0
    mov qword [rsp + 32], 0
    cmp r14, 8
    ja .borrow
    mov rcx, 0
.small:
    cmp rcx, r14
    jae .assign
    mov al, [r13 + rcx]
    mov [rsp + rcx + 8], al
    inc rcx
    jmp .small
.borrow:
    mov [rsp], r13
    mov [rsp + 8], r14
.assign:
    mov rdi, r12
    mov rsi, rsp
    call __wbl_assign_descriptor
    add rsp, 40
    pop r14
    pop r13
    pop r12
    ret

__wbl_host_argument_at:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24
    mov r12, rdi
    mov rdi, [r12]
    call __wbl_foundation_scalar
    test rdx, rdx
    jnz .invalid
    mov r13, rax
    lea rdi, [r12 + 8]
    mov rsi, 3
    call __wbl_foundation_unique_results
    test rax, rax
    jnz .error
    cmp qword [__wbl_host_ready], 1
    jne .uninitialized
    test r13, r13
    jz .range
    cmp r13, [__wbl_host_argc]
    ja .range
    dec r13
    mov rax, [__wbl_host_argv]
    mov r14, [rax + r13*8]
    mov rdi, r14
    call __wbl_host_string_length
    test rdx, rdx
    jnz .length_error
    mov r15, rax
    mov rdi, [r12 + 8]
    mov rsi, r14
    mov rdx, r15
    call __wbl_host_copy_bytes
    mov [rsp], r15
    mov qword [rsp + 8], 0
    lea rdi, [r12 + 16]
    mov rsi, rsp
    mov rdx, 2
    call __wbl_foundation_publish_words
    jmp .done
.invalid:
    mov rax, @invalid@
    jmp .error
.range:
    mov rax, @range@
    jmp .error
.uninitialized:
    mov rax, @uninitialized@
    jmp .error
.length_error:
    mov rax, rdx
.error:
    mov qword [rsp], 0
    mov qword [rsp + 8], 0
    mov [rsp + 16], rax
    lea rdi, [r12 + 8]
    mov rsi, rsp
    mov rdx, 3
    call __wbl_foundation_publish_words
.done:
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    ret
`)
}

func (g *generator) emitHostedEnvironmentRuntime() {
	g.emitFoundationText(`
__wbl_host_environment_lookup:
    push r12
    push r13
    push r14
    push r15
    sub rsp, 64
    mov r12, rdi
    mov r13, [r12]
    mov rdi, [r12 + 8]
    call __wbl_foundation_scalar
    test rdx, rdx
    jnz .invalid
    mov r14, rax
    lea rdi, [r12 + 16]
    mov rsi, 4
    call __wbl_foundation_unique_results
    test rax, rax
    jnz .error
    mov rdi, r13
    call __wbl_sizeof
    cmp r14, rax
    ja .range
    test r14, r14
    jz .invalid
    cmp r14, 131071
    ja .limit
    mov r15, 0
.name:
    cmp r15, r14
    jae .lookup
    mov rdi, r13
    mov rsi, r15
    call __wbl_read_byte
    cmp al, 0
    je .invalid
    cmp al, 61
    je .invalid
    inc r15
    jmp .name
.lookup:
    cmp qword [__wbl_host_ready], 1
    jne .uninitialized
    mov rax, [__wbl_host_envp]
    mov [rsp + 32], rax
.entry:
    mov rax, [rsp + 32]
    cmp rax, [__wbl_host_env_end]
    jae .missing
    mov rdi, [rax]
    mov [rsp + 40], rdi
    call __wbl_host_string_length
    test rdx, rdx
    jnz .limit
    mov [rsp + 48], rax
    cmp rax, r14
    jbe .next
    mov rdx, [rsp + 40]
    cmp byte [rdx + r14], 61
    jne .next
    mov r15, 0
.compare:
    cmp r15, r14
    jae .found
    mov rdi, r13
    mov rsi, r15
    call __wbl_read_byte
    mov rdx, [rsp + 40]
    cmp al, [rdx + r15]
    jne .next
    inc r15
    jmp .compare
.next:
    add qword [rsp + 32], 8
    jmp .entry
.found:
    mov r13, [rsp + 40]
    add r13, r14
    inc r13
    mov rax, [rsp + 48]
    sub rax, r14
    dec rax
    mov r14, rax
    mov rdi, [r12 + 16]
    mov rsi, r13
    mov rdx, r14
    call __wbl_host_copy_bytes
    mov [rsp], r14
    mov qword [rsp + 8], 1
    mov qword [rsp + 16], 0
    lea rdi, [r12 + 24]
    mov rsi, rsp
    mov rdx, 3
    call __wbl_foundation_publish_words
    jmp .done
.missing:
    mov rax, 0
    jmp .error
.invalid:
    mov rax, @invalid@
    jmp .error
.range:
    mov rax, @range@
    jmp .error
.limit:
    mov rax, @limit@
    jmp .error
.uninitialized:
    mov rax, @uninitialized@
.error:
    mov qword [rsp], 0
    mov qword [rsp + 8], 0
    mov qword [rsp + 16], 0
    mov [rsp + 24], rax
    lea rdi, [r12 + 16]
    mov rsi, rsp
    mov rdx, 4
    call __wbl_foundation_publish_words
.done:
    add rsp, 64
    pop r15
    pop r14
    pop r13
    pop r12
    ret
`)
}

func (g *generator) emitHostedClockRuntime() {
	// x86-64 Linux UAPI: clock_gettime=228, clock_getres=229;
	// CLOCK_REALTIME=0, CLOCK_MONOTONIC=1; timespec is two signed 64-bit words.
	// RCX/R11 are architectural syscall clobbers. Save all six argument registers
	// as well, so no helper state or hidden WBL frame relies on a C calling ABI.
	g.emitFoundationText(`
__wbl_host_syscall:
    push rcx
    push r11
    push rdi
    push rsi
    push rdx
    push r10
    push r8
    push r9
    syscall
    pop r9
    pop r8
    pop r10
    pop rdx
    pop rsi
    pop rdi
    pop r11
    pop rcx
    ret

__wbl_host_clock:
    push r12
    push r13
    sub rsp, 64
    mov r12, rdi
    mov r13, rsi
    mov qword [rsp + 32], 0
    mov qword [rsp + 40], 0
    mov qword [rsp + 48], 0
    mov rsi, 2
    test r13, r13
    jnz .validate
    mov rsi, 3
.validate:
    call __wbl_foundation_unique_results
    test rax, rax
    jnz .error
    cmp r13, 2
    ja .invalid
    mov rdi, 1
    test r13, r13
    jnz .source
    mov rdi, 0
.source:
    mov rax, 228
    cmp r13, 2
    jne .query
    mov rax, 229
.query:
    lea rsi, [rsp + 16]
    call __wbl_host_syscall
    cmp rax, -4095
    jae .kernel_error
    mov rax, [rsp + 24]
    cmp rax, 1000000000
    jae .invalid
    test r13, r13
    jz .realtime
    mov rax, [rsp + 16]
    cmp rax, 0
    jl .invalid
    mov rcx, 1000000000
    mul rcx
    test rdx, rdx
    jnz .overflow
    add rax, [rsp + 24]
    jc .overflow
    cmp r13, 2
    jne .total
    test rax, rax
    jz .invalid
.total:
    mov [rsp + 32], rax
    jmp .publish
.realtime:
    mov rax, [rsp + 16]
    mov [rsp + 32], rax
    mov rax, [rsp + 24]
    mov [rsp + 40], rax
    jmp .publish
.kernel_error:
    neg rax
    jmp .error
.invalid:
    mov rax, @invalid@
    jmp .error
.overflow:
    mov rax, @overflow@
.error:
    mov [rsp + 48], rax
.publish:
    mov rdx, 3
    test r13, r13
    jz .words
    mov rax, [rsp + 48]
    mov [rsp + 40], rax
    mov rdx, 2
.words:
    mov rdi, r12
    lea rsi, [rsp + 32]
    call __wbl_foundation_publish_words
    add rsp, 64
    pop r13
    pop r12
    ret
`)
}
