package linuxhosted

import "fmt"

// Linux x86-64 UAPI: asm/unistd_64.h, asm/stat.h and linux/stat.h.
// These are direct kernel ABI values, not libc struct/stat wrapper assumptions.
// The installed-header oracle and actual native traces qualify this private ABI.
const (
	hostFstatSyscall    = 5
	hostPread64Syscall  = 17
	hostStatBytes       = 144
	hostStatModeOffset  = 24
	hostFileTypeMask    = 61440      // S_IFMT (0170000)
	hostRegularFileType = 32768      // S_IFREG (0100000)
	hostReadMaxBytes    = 2147479552 // Linux MAX_RW_COUNT for the x86-64 4096-byte page profile.
	hostNotRegular      = 65547
	hostReadStatScratch = 128
)

// Both records remain pinned from lookup through fstat/pread64 and every exit.
// The metadata lock is released before kernel I/O. A received generic FD is
// eligible, but its *native* type must still be regular. No seek, flag mutation,
// mmap, allocation, implicit retry, or raw FD/address publication occurs here.
func (g *generator) emitRegularFileReadAtRuntime() {
	// Reuse the existing six-input shell: HOST02's four-input shell stores its
	// first result at word4, which would overlap this operation's fifth input.
	g.emitHost03Operation("__wbl_host_regular_file_read_at", 5, 2, []int{0, 1, 2, 3, 4}, hostReadStatScratch+hostStatBytes+16, -1, fmt.Sprintf(`
    mov rdi, [r13]
    mov rsi, -2
    call __wbl_host_owned_pin
    test rdx, rdx
    jnz .lookup_error
    mov r14, rax
    mov rdi, [r13 + 16]
    mov rsi, 2
    call __wbl_host_owned_pin
    test rdx, rdx
    jnz .buffer_error
    mov r15, rax
    cmp qword [r13 + 8], 0
    jl .overflow_unpin
    cmp qword [r13 + 32], %[1]d
    ja .overflow_unpin
    mov rax, [r13 + 8]
    add rax, [r13 + 32]
    jc .overflow_unpin
    cmp rax, 0
    jl .overflow_unpin
    mov rax, [r13 + 24]
    cmp rax, [r15 + 32]
    ja .range_unpin
    mov rcx, [r15 + 32]
    sub rcx, rax
    cmp [r13 + 32], rcx
    ja .range_unpin
    mov rdi, [r14 + 24]
    lea rsi, [r13 + %[2]d]
    mov rax, %[3]d
    call __wbl_host_syscall
    cmp rax, -4095
    jae .kernel_unpin
    mov eax, [r13 + %[4]d]
    and rax, %[5]d
    cmp rax, %[6]d
    jne .not_regular_unpin
    mov rdi, [r14 + 24]
    mov rsi, [r15 + 24]
    add rsi, [r13 + 24]
    mov rdx, [r13 + 32]
    mov r10, [r13 + 8]
    mov rax, %[7]d
    call __wbl_host_syscall
    cmp rax, -4095
    jae .kernel_unpin
    cmp rax, [r13 + 32]
    ja __wbl_fail_96
    mov [r13 + 48], rax
    jmp .unpin
.kernel_unpin:
    neg rax
    jmp .error_unpin
.not_regular_unpin:
    mov rax, %[8]d
    jmp .error_unpin
.range_unpin:
    mov rax, @range@
    jmp .error_unpin
.overflow_unpin:
    mov rax, @overflow@
.error_unpin:
    mov [r13 + 88], rax
.unpin:
    mov rdi, r15
    call __wbl_host_resource_unpin
    mov rdi, r14
    call __wbl_host_resource_unpin
    jmp .done
.buffer_error:
    mov [r13 + 88], rdx
    mov rdi, r14
    call __wbl_host_resource_unpin
    jmp .done
.lookup_error:
    mov rax, rdx
    jmp .error
`, hostReadMaxBytes, hostReadStatScratch, hostFstatSyscall,
		hostReadStatScratch+hostStatModeOffset, hostFileTypeMask,
		hostRegularFileType, hostPread64Syscall, hostNotRegular))
}
