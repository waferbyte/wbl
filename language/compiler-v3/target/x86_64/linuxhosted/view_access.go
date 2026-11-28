package linuxhosted

import core "waferbyte/wbl/compiler-v3/ir"

// Only label definitions are renamed. Every caller keeps the established ABI;
// artifacts without ViewBind retain the previous runtime instruction stream.
var viewWrappedLabels = map[string]string{
	"__wbl_sizeof:":                     "__wbl_sizeof_physical:",
	"__wbl_span_at:":                    "__wbl_span_at_physical:",
	"__wbl_read_byte:":                  "__wbl_read_byte_physical:",
	"__wbl_load_word:":                  "__wbl_load_word_physical:",
	"__wbl_load_exact_word:":            "__wbl_load_exact_word_physical:",
	"__wbl_read_word_raw:":              "__wbl_read_word_raw_physical:",
	"__wbl_copy_range:":                 "__wbl_copy_range_physical:",
	"__wbl_release_descriptor_current:": "__wbl_release_descriptor_physical:",
	"__wbl_address_at:":                 "__wbl_address_at_physical:",
	"__wbl_display_mutated:":            "__wbl_display_mutated_physical:",
	"__wbl_zero_bytes:":                 "__wbl_zero_bytes_physical:",
}

func (g *generator) emitViewAccess() {
	if !g.usesViews() {
		return
	}
	g.emittingViewWrappers = true
	defer func() { g.emittingViewWrappers = false }()
	g.viewAssembly(`
__wbl_display_mutated:
    call __wbl_display_mutated_physical
    call __wbl_view_notify
    ret
__wbl_sizeof:
    call __wbl_view_find
    test rax,rax
    jz __wbl_sizeof_physical
    call __wbl_view_read_enter
    call __wbl_view_total
    call __wbl_view_read_leave
    ret
__wbl_span_at:
    call __wbl_view_find
    test rax,rax
    jz __wbl_span_at_physical
    call __wbl_view_read_enter
    push r9
    push r10
    push r11
    call __wbl_view_span
    pop r11
    pop r10
    pop r9
    call __wbl_view_read_leave
    mov rbx,rdi
    ret
__wbl_read_byte:
    call __wbl_view_find
    test rax,rax
    jz __wbl_read_byte_physical
    call __wbl_view_read_enter
    push r9
    push r10
    push r11
    call __wbl_view_span
    pop r11
    pop r10
    pop r9
    movzx eax,byte [rax]
    call __wbl_view_read_leave
    ret
__wbl_load_word:
    call __wbl_view_find
    test rax,rax
    jz __wbl_load_word_physical
    jmp __wbl_view_load_word
__wbl_load_exact_word:
    call __wbl_view_find
    test rax,rax
    jz __wbl_load_exact_word_physical
__wbl_view_load_word:
    SAVE
    call __wbl_view_read_enter
    mov r13,rdi
    call __wbl_view_total
    mov r14,rax
    cmp r14,8
    jbe .bounded
    mov r14,8
.bounded:
    xor r15d,r15d
    xor r10d,r10d
.next:
    cmp r15,r14
    jae .done
    mov rdi,r13
    mov rsi,r15
    push r10
    call __wbl_view_span
    pop r10
    movzx eax,byte [rax]
    mov rcx,r15
    shl rcx,3
    shl rax,cl
    or r10,rax
    inc r15
    jmp .next
.done:
    call __wbl_view_read_leave
    mov [rsp+104],r10
    RESTORE
    ret
__wbl_read_word_raw:
    call __wbl_view_read_enter
    call __wbl_read_word_raw_physical
    call __wbl_view_read_leave
    ret
__wbl_copy_range:
    push rdi
    push rsi
    mov rsi,rdi
    mov rdi,rdx
    call __wbl_view_assignment_preflight
    pop rsi
    pop rdi
    call __wbl_copy_range_physical
    call __wbl_view_read_leave
    ret
__wbl_release_descriptor_current:
    call __wbl_view_require_writable
    call __wbl_view_find
    test rax,rax
    jz __wbl_release_descriptor_physical
    jmp __wbl_view_release
__wbl_address_at:
    call __wbl_view_require_physical
    jmp __wbl_address_at_physical
__wbl_zero_bytes:
    call __wbl_view_require_writable
    jmp __wbl_zero_bytes_physical
`)
}

// A scalar consumer of a view reads only its existing target-word interpretation.
// Ordinary explicit assignment/range-copy consumers retain full value copying.
func (g *generator) numericViewRead(id string) bool {
	if g.numericViewReads == nil {
		g.numericViewReads = map[string]bool{}
		var all []*core.Block
		for _, m := range g.program.Modules {
			all = append(all, moduleBlocks(m)...)
		}
		for _, f := range g.program.Functions {
			all = append(all, f.Blocks...)
		}
		for _, b := range all {
			for _, op := range b.Operations {
				if op.Kind == "LoadVariable" || op.Kind == "LoadBinding" {
					g.numericViewReads[op.Result] = true
				}
			}
		}
		for _, b := range all {
			for _, op := range b.Operations {
				if op.Kind == "Binary" || op.Kind == "Unary" || op.Kind == "Completion" {
					continue
				}
				refs := append([]*core.Reference{op.Target, op.Source, op.Operand, op.Left, op.Right}, op.Args...)
				for _, r := range refs {
					if r != nil && r.Kind == "value" {
						g.numericViewReads[r.ID] = false
					}
				}
			}
		}
	}
	return g.numericViewReads[id]
}
