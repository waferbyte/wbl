package machine

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

type NASMOptions struct {
	TargetName string
	SourcePath string
}

func RenderNASM(p Program, options NASMOptions) string {
	var b strings.Builder
	for _, comment := range p.Comments {
		if strings.TrimSpace(comment) == "" {
			b.WriteByte('\n')
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(comment), ";") {
			b.WriteString(strings.TrimRight(comment, " \t"))
		} else {
			b.WriteString("; ")
			b.WriteString(strings.TrimRight(comment, " \t"))
		}
		b.WriteByte('\n')
	}
	if p.DefaultRel {
		b.WriteString("default rel\n\n")
	}
	globals := stableUnique(p.Globals)
	externs := stableUnique(p.Externs)
	for _, name := range globals {
		b.WriteString("global ")
		b.WriteString(name)
		b.WriteByte('\n')
	}
	for _, name := range externs {
		b.WriteString("extern ")
		b.WriteString(name)
		b.WriteByte('\n')
	}
	if len(globals) > 0 || len(externs) > 0 {
		b.WriteByte('\n')
	}
	for si, section := range p.Sections {
		if si > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("section ")
		b.WriteString(section.Name)
		b.WriteByte('\n')
		for i := 0; i < len(section.Items); i++ {
			if ok, consumed := renderNASMDataRun(&b, section.Items[i:]); ok {
				i += consumed - 1
				continue
			}
			renderNASMItem(&b, section.Items[i])
		}
	}
	return b.String()
}

func stableUnique(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func renderNASMItem(b *strings.Builder, item Item) {
	if item.Blank {
		b.WriteByte('\n')
		return
	}
	if item.Comment != "" {
		b.WriteString(strings.TrimRight(item.Comment, " \t"))
		b.WriteByte('\n')
		return
	}
	prefix := ""
	if item.Label != "" {
		prefix = item.Label + ":"
		if item.Instruction == nil && item.Data == nil && item.Pointer == nil && item.ZeroFill == 0 && item.Align == 0 {
			b.WriteString(prefix)
			b.WriteByte('\n')
			return
		}
	}
	if item.Align > 0 {
		if prefix != "" {
			b.WriteString(prefix)
			b.WriteByte('\n')
		}
		b.WriteString("    align ")
		b.WriteString(fmt.Sprintf("%d", item.Align))
		b.WriteByte('\n')
		return
	}
	if item.Instruction != nil {
		renderNASMInstruction(b, prefix, *item.Instruction)
		return
	}
	if item.Data != nil {
		renderNASMData(b, prefix, item.Data)
		return
	}
	if item.Pointer != nil {
		renderNASMPointer(b, prefix, item.Pointer)
		return
	}
	if item.ZeroFill > 0 {
		if prefix != "" {
			b.WriteString(prefix)
			b.WriteByte(' ')
		} else {
			b.WriteString("    ")
		}
		unit := item.ReserveUnit
		if unit == 0 {
			unit = 1
		}
		switch unit {
		case 8:
			b.WriteString("resq ")
		case 4:
			b.WriteString("resd ")
		case 2:
			b.WriteString("resw ")
		default:
			b.WriteString("resb ")
		}
		b.WriteString(fmt.Sprintf("%d", item.ZeroFill/uint64(unit)))
		b.WriteByte('\n')
	}
}

func renderNASMDataRun(b *strings.Builder, items []Item) (bool, int) {
	if len(items) == 0 {
		return false, 0
	}
	first := items[0]
	unit, ok := dataRunUnit(first)
	if !ok {
		return false, 0
	}
	values := []string{renderNASMDataValue(first, unit)}
	consumed := 1
	for consumed < len(items) {
		item := items[consumed]
		if item.Label != "" || item.Comment != "" || item.Blank || item.Align > 0 || item.ZeroFill > 0 || item.Instruction != nil {
			break
		}
		nextUnit, ok := dataRunUnit(item)
		if !ok || nextUnit != unit {
			break
		}
		values = append(values, renderNASMDataValue(item, unit))
		consumed++
	}
	if first.Label != "" {
		b.WriteString(first.Label)
		b.WriteString(": ")
	} else {
		b.WriteString("    ")
	}
	b.WriteString(dataDirectiveName(unit))
	b.WriteByte(' ')
	b.WriteString(strings.Join(values, ", "))
	b.WriteByte('\n')
	return true, consumed
}

func dataRunUnit(item Item) (int, bool) {
	if item.Data != nil {
		unit := item.DataUnit
		if unit == 0 {
			unit = len(item.Data)
		}
		if unit != 1 && unit != 2 && unit != 4 && unit != 8 {
			return 0, false
		}
		if len(item.Data) != unit {
			return 0, false
		}
		return unit, true
	}
	if item.Pointer != nil {
		if item.Pointer.Width == W32 {
			return 4, true
		}
		return 8, true
	}
	return 0, false
}

func renderNASMDataValue(item Item, unit int) string {
	if item.Pointer != nil {
		value := item.Pointer.Target
		if item.Pointer.Addend > 0 {
			value += fmt.Sprintf(" + %d", item.Pointer.Addend)
		} else if item.Pointer.Addend < 0 {
			value += fmt.Sprintf(" - %d", -item.Pointer.Addend)
		}
		return value
	}
	switch unit {
	case 8:
		return fmt.Sprintf("%d", binary.LittleEndian.Uint64(item.Data))
	case 4:
		return fmt.Sprintf("%d", binary.LittleEndian.Uint32(item.Data))
	case 2:
		return fmt.Sprintf("%d", binary.LittleEndian.Uint16(item.Data))
	default:
		return fmt.Sprintf("0x%02x", item.Data[0])
	}
}

func dataDirectiveName(unit int) string {
	switch unit {
	case 8:
		return "dq"
	case 4:
		return "dd"
	case 2:
		return "dw"
	default:
		return "db"
	}
}

func renderNASMInstruction(b *strings.Builder, prefix string, inst Instruction) {
	if prefix != "" {
		b.WriteString(prefix)
		b.WriteByte('\n')
	}
	b.WriteString("    ")
	if inst.Lock {
		b.WriteString("lock ")
	}
	b.WriteString(strings.ToLower(inst.Op))
	for i, operand := range inst.Operands {
		if i == 0 {
			b.WriteByte(' ')
		} else {
			b.WriteString(", ")
		}
		b.WriteString(renderNASMOperandForInstruction(inst, i, operand))
	}
	b.WriteByte('\n')
}

func renderNASMOperandForInstruction(inst Instruction, index int, operand Operand) string {
	if operand.Kind != MemoryOperand {
		return renderNASMOperand(operand)
	}
	if instructionMemoryWidthIsInferable(inst) {
		mem := operand.Mem
		mem.Width = 0
		return renderNASMMemory(mem)
	}
	return renderNASMOperand(operand)
}

func instructionMemoryWidthIsInferable(inst Instruction) bool {
	switch inst.Op {
	case "movzx":
		// The destination width does not identify whether the source is a byte
		// or a word. Keep the explicit memory width for diagnostic assembly.
		return false
	case "lgdt", "lidt", "ltr", "invlpg":
		return true
	case "seta", "setb", "sete", "setne", "seto", "setl", "setle", "setg", "setge":
		return false
	}
	for _, operand := range inst.Operands {
		if operand.Kind == RegisterOperand {
			return true
		}
	}
	return false
}

func renderNASMData(b *strings.Builder, prefix string, data []byte) {
	if len(data) == 0 {
		return
	}
	if prefix != "" {
		b.WriteString(prefix)
		b.WriteByte(' ')
	} else {
		b.WriteString("    ")
	}
	if len(data)%8 == 0 {
		parts := make([]string, 0, len(data)/8)
		for i := 0; i < len(data); i += 8 {
			parts = append(parts, fmt.Sprintf("%d", binary.LittleEndian.Uint64(data[i:i+8])))
		}
		b.WriteString("dq ")
		b.WriteString(strings.Join(parts, ", "))
		b.WriteByte('\n')
		return
	}
	parts := make([]string, 0, len(data))
	for _, by := range data {
		parts = append(parts, fmt.Sprintf("0x%02x", by))
	}
	b.WriteString("db ")
	b.WriteString(strings.Join(parts, ", "))
	b.WriteByte('\n')
}

func renderNASMPointer(b *strings.Builder, prefix string, ptr *DataPointer) {
	if prefix != "" {
		b.WriteString(prefix)
		b.WriteByte(' ')
	} else {
		b.WriteString("    ")
	}
	switch ptr.Width {
	case W32:
		b.WriteString("dd ")
	default:
		b.WriteString("dq ")
	}
	b.WriteString(ptr.Target)
	if ptr.Addend > 0 {
		b.WriteString(fmt.Sprintf(" + %d", ptr.Addend))
	} else if ptr.Addend < 0 {
		b.WriteString(fmt.Sprintf(" - %d", -ptr.Addend))
	}
	b.WriteByte('\n')
}

func renderNASMOperand(operand Operand) string {
	switch operand.Kind {
	case RegisterOperand:
		return operand.Reg.Name
	case MemoryOperand:
		return renderNASMMemory(operand.Mem)
	case ImmediateOperand:
		return fmt.Sprintf("%d", operand.Imm.Value)
	case LabelOperand, SymbolOperand:
		return operand.Label
	default:
		if operand.Text != "" {
			return operand.Text
		}
		return "<invalid>"
	}
}

func renderNASMMemory(mem Memory) string {
	prefix := memoryWidthPrefix(mem.Width)
	parts := make([]string, 0, 4)
	if mem.RIPRelative && mem.Symbol != "" {
		parts = append(parts, "rel "+mem.Symbol)
	} else if mem.Symbol != "" {
		parts = append(parts, mem.Symbol)
	}
	if mem.HasBase {
		parts = append(parts, mem.Base.Name)
	}
	if mem.HasIndex {
		index := mem.Index.Name
		if mem.Scale > 1 {
			index = fmt.Sprintf("%s*%d", index, mem.Scale)
		}
		parts = append(parts, index)
	}
	expr := strings.Join(parts, " + ")
	if mem.Disp != 0 {
		if expr == "" {
			expr = fmt.Sprintf("%d", mem.Disp)
		} else if mem.Disp > 0 {
			expr += fmt.Sprintf(" + %d", mem.Disp)
		} else {
			expr += fmt.Sprintf(" - %d", -mem.Disp)
		}
	}
	if expr == "" {
		expr = "0"
	}
	if prefix != "" {
		return prefix + " [" + expr + "]"
	}
	return "[" + expr + "]"
}

func memoryWidthPrefix(width Width) string {
	switch width {
	case W8:
		return "byte"
	case W16:
		return "word"
	case W32:
		return "dword"
	case W64:
		return "qword"
	default:
		return ""
	}
}
