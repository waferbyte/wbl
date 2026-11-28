package machine

import (
	"encoding/hex"
	"fmt"
	"strings"
)

func DumpProgram(p Program) string {
	var b strings.Builder
	b.WriteString("x86program\n")
	if p.DefaultRel {
		b.WriteString("default-rel true\n")
	}
	for _, name := range stableUnique(p.Globals) {
		b.WriteString("global ")
		b.WriteString(name)
		b.WriteByte('\n')
	}
	for _, name := range stableUnique(p.Externs) {
		b.WriteString("extern ")
		b.WriteString(name)
		b.WriteByte('\n')
	}
	for _, section := range p.Sections {
		b.WriteString("section ")
		b.WriteString(section.Name)
		if section.Alignment > 0 {
			b.WriteString(fmt.Sprintf(" align=%d", section.Alignment))
		}
		b.WriteByte('\n')
		for _, item := range section.Items {
			switch {
			case item.Blank:
				b.WriteString("  blank\n")
			case item.Comment != "":
				b.WriteString("  comment ")
				b.WriteString(item.Comment)
				b.WriteByte('\n')
			case item.Label != "":
				b.WriteString("  label ")
				b.WriteString(item.Label)
				if item.Global {
					b.WriteString(" global")
				}
				b.WriteByte('\n')
				dumpItemPayload(&b, item)
			default:
				dumpItemPayload(&b, item)
			}
		}
	}
	return b.String()
}

func dumpItemPayload(b *strings.Builder, item Item) {
	switch {
	case item.Instruction != nil:
		b.WriteString("    inst ")
		if item.Instruction.Lock {
			b.WriteString("lock ")
		}
		b.WriteString(item.Instruction.Op)
		for i, operand := range item.Instruction.Operands {
			if i == 0 {
				b.WriteByte(' ')
			} else {
				b.WriteString(",")
			}
			b.WriteString(dumpOperand(operand))
		}
		b.WriteByte('\n')
	case item.Data != nil:
		b.WriteString("    data")
		if item.DataUnit > 0 {
			b.WriteString(fmt.Sprintf(" unit=%d", item.DataUnit))
		}
		b.WriteByte(' ')
		b.WriteString(hex.EncodeToString(item.Data))
		b.WriteByte('\n')
	case item.Pointer != nil:
		b.WriteString(fmt.Sprintf("    ptr width=%d kind=%s target=%s addend=%d\n", item.Pointer.Width, item.Pointer.Kind, item.Pointer.Target, item.Pointer.Addend))
	case item.ZeroFill > 0:
		b.WriteString(fmt.Sprintf("    bss bytes=%d unit=%d\n", item.ZeroFill, item.ReserveUnit))
	case item.Align > 0:
		b.WriteString(fmt.Sprintf("    align %d\n", item.Align))
	}
}

func dumpOperand(operand Operand) string {
	switch operand.Kind {
	case RegisterOperand:
		return operand.Reg.Name
	case MemoryOperand:
		return renderNASMMemory(operand.Mem)
	case ImmediateOperand:
		tag := "imm"
		if operand.Imm.Provenance == SourceDataImmediate {
			tag = "source-imm"
		}
		return fmt.Sprintf("%s%d:%d", tag, operand.Imm.Width, operand.Imm.Value)
	case LabelOperand:
		return "label:" + operand.Label
	case SymbolOperand:
		return "symbol:" + operand.Label
	default:
		return "invalid:" + operand.Text
	}
}
