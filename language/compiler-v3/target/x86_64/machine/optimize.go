package machine

// OptimizeBaseline applies the V3-14 release-profile peephole pass. It is
// intentionally conservative: it only removes target-mechanic instructions with
// no WBL-visible side effects, leaving descriptors, Display records, PAER, data
// materialization, calls, and hardware operations intact.
func OptimizeBaseline(p Program) Program {
	out := p
	out.Sections = make([]Section, len(p.Sections))
	for i, section := range p.Sections {
		outSection := section
		outSection.Items = optimizeItems(section.Items)
		out.Sections[i] = outSection
	}
	return out
}

func optimizeItems(items []Item) []Item {
	out := make([]Item, 0, len(items))
	for i, item := range items {
		if removableNoOpMove(item) {
			continue
		}
		if removableJumpToNextLabel(items, i, item) {
			continue
		}
		out = append(out, item)
	}
	return out
}

func removableNoOpMove(item Item) bool {
	if !compilerGeneratedItem(item) || item.Instruction == nil || item.Instruction.Lock {
		return false
	}
	inst := item.Instruction
	if inst.Op != "mov" || len(inst.Operands) != 2 {
		return false
	}
	left := inst.Operands[0]
	right := inst.Operands[1]
	return left.Kind == RegisterOperand && right.Kind == RegisterOperand && left.Reg.Name == right.Reg.Name
}

func removableJumpToNextLabel(items []Item, index int, item Item) bool {
	if !compilerGeneratedItem(item) || item.Instruction == nil || item.Instruction.Lock {
		return false
	}
	inst := item.Instruction
	if inst.Op != "jmp" || len(inst.Operands) != 1 {
		return false
	}
	target := jumpTarget(inst.Operands[0])
	if target == "" {
		return false
	}
	for i := index + 1; i < len(items); i++ {
		next := items[i]
		if next.Comment != "" || next.Blank {
			continue
		}
		if next.Label != "" {
			return next.Label == target
		}
		return false
	}
	return false
}

func jumpTarget(op Operand) string {
	switch op.Kind {
	case LabelOperand, SymbolOperand:
		return op.Label
	default:
		return ""
	}
}

func compilerGeneratedItem(item Item) bool {
	return item.Source == nil || item.Source.Generated
}
