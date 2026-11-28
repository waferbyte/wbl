package linuxhosted

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	core "waferbyte/wbl/compiler-v3/ir"
	"waferbyte/wbl/compiler-v3/source"
	"waferbyte/wbl/compiler-v3/target/x86_64/machine"
)

func (g *generator) emitStructuredLine(raw string) {
	line := strings.TrimRight(raw, " \t")
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		g.addItem(machine.Item{Blank: true})
		return
	}
	if strings.HasPrefix(trimmed, ";") {
		if g.currentSect < 0 {
			g.x86.Comments = append(g.x86.Comments, trimmed)
		} else {
			g.addItem(machine.Item{Comment: trimmed})
		}
		return
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		g.addItem(machine.Item{Blank: true})
		return
	}
	switch strings.ToLower(fields[0]) {
	case "default":
		if len(fields) >= 2 && strings.EqualFold(fields[1], "rel") {
			g.x86.DefaultRel = true
			return
		}
	case "section":
		if len(fields) < 2 {
			g.addItem(machine.Item{Comment: "; malformed section directive: " + trimmed})
			return
		}
		g.switchSection(fields[1])
		return
	case "global":
		for _, name := range fields[1:] {
			name = strings.TrimSuffix(strings.TrimSpace(name), ",")
			if name == "" {
				continue
			}
			if !g.globals[name] {
				g.globals[name] = true
				g.x86.Globals = append(g.x86.Globals, name)
			}
		}
		return
	case "extern":
		for _, name := range fields[1:] {
			name = strings.TrimSuffix(strings.TrimSpace(name), ",")
			if name != "" {
				g.x86.Externs = append(g.x86.Externs, name)
			}
		}
		return
	}
	g.emitStructuredStatement(trimmed, "")
}

func (g *generator) switchSection(name string) {
	if idx, ok := g.sectionIndex[name]; ok {
		g.currentSect = idx
		return
	}
	g.x86.Sections = append(g.x86.Sections, machine.Section{Name: name})
	g.currentSect = len(g.x86.Sections) - 1
	g.sectionIndex[name] = g.currentSect
}

func (g *generator) addItem(item machine.Item) {
	if g.currentSect < 0 {
		g.switchSection(".text")
	}
	if item.Label != "" && g.globals[item.Label] {
		item.Global = true
	}
	if item.Source == nil && g.currentSource != nil {
		source := *g.currentSource
		item.Source = &source
	}
	g.x86.Sections[g.currentSect].Items = append(g.x86.Sections[g.currentSect].Items, item)
}

func (g *generator) withFunctionSource(fn *core.Function, emit func()) {
	g.withSource(g.sourceForFunction(fn, false, ""), emit)
}

func (g *generator) withBlockSource(block *core.Block, emit func()) {
	if g.currentFn == nil {
		emit()
		return
	}
	g.withSource(g.sourceForSpan(g.currentFn, block.Span, false, ""), emit)
}

func (g *generator) withOperationSource(op *core.Operation, emit func()) {
	if g.currentFn == nil {
		emit()
		return
	}
	g.withSource(g.sourceForSpan(g.currentFn, op.Span, false, ""), emit)
}

func (g *generator) withSource(source *machine.SourceProvenance, emit func()) {
	previous := g.currentSource
	g.currentSource = source
	defer func() { g.currentSource = previous }()
	emit()
}

func (g *generator) sourceForFunction(fn *core.Function, generated bool, internal string) *machine.SourceProvenance {
	return g.sourceForSpan(fn, fn.Span, generated, internal)
}

func (g *generator) sourceForSpan(fn *core.Function, span source.Span, generated bool, internal string) *machine.SourceProvenance {
	if fn == nil {
		return nil
	}
	modulePath := ""
	if module := g.moduleByID(fn.ModuleID); module != nil {
		modulePath = module.Path
	}
	return &machine.SourceProvenance{
		ModuleID:    fn.ModuleID,
		ModulePath:  modulePath,
		FunctionID:  fn.ID,
		Function:    fn.Name,
		CallKind:    fn.CallKind,
		StartOffset: span.Start.Offset,
		EndOffset:   span.End.Offset,
		StartLine:   span.Start.Line,
		StartColumn: span.Start.Column,
		EndLine:     span.End.Line,
		EndColumn:   span.End.Column,
		Generated:   generated,
		Internal:    internal,
	}
}

func (g *generator) emitStructuredStatement(line string, forcedLabel string) {
	label := forcedLabel
	statement := strings.TrimSpace(line)
	if label == "" {
		if splitLabel, rest, ok := splitLeadingLabel(statement); ok {
			label = splitLabel
			statement = rest
		}
	}
	if label != "" {
		if strings.HasPrefix(label, ".") {
			label = qualifyLocalLabel(g.labelScope, label)
		} else {
			g.labelScope = label
		}
	}
	if statement == "" {
		g.addItem(machine.Item{Label: label})
		return
	}
	fields := strings.Fields(statement)
	if len(fields) == 0 {
		g.addItem(machine.Item{Label: label})
		return
	}
	directive := strings.ToLower(fields[0])
	rest := strings.TrimSpace(strings.TrimPrefix(statement, fields[0]))
	switch directive {
	case "align":
		value, err := strconv.ParseUint(strings.TrimSpace(rest), 10, 64)
		if err != nil {
			g.addItem(machine.Item{Comment: "; malformed align: " + statement})
			return
		}
		g.addItem(machine.Item{Label: label, Align: value})
		if value > g.x86.Sections[g.currentSect].Alignment {
			g.x86.Sections[g.currentSect].Alignment = value
		}
	case "dq", "dd", "dw", "db":
		g.emitStructuredData(label, directive, rest)
	case "resq", "resd", "resw", "resb":
		g.emitStructuredZero(label, directive, rest)
	default:
		inst, err := parseMachineInstructionLine(statement)
		if err != nil {
			g.addItem(machine.Item{Label: label, Comment: "; unsupported structured instruction: " + statement + " ; " + err.Error()})
			return
		}
		qualifyLocalInstructionLabels(&inst, g.labelScope)
		g.addItem(machine.Item{Label: label, Instruction: &inst})
	}
}

func qualifyLocalLabel(scope string, label string) string {
	if !strings.HasPrefix(label, ".") || scope == "" {
		return label
	}
	return scope + label
}

func qualifyLocalInstructionLabels(inst *machine.Instruction, scope string) {
	if scope == "" {
		return
	}
	for i := range inst.Operands {
		operand := &inst.Operands[i]
		if (operand.Kind == machine.LabelOperand || operand.Kind == machine.SymbolOperand) && strings.HasPrefix(operand.Label, ".") {
			operand.Label = qualifyLocalLabel(scope, operand.Label)
			continue
		}
		if operand.Kind == machine.MemoryOperand && strings.HasPrefix(operand.Mem.Symbol, ".") {
			operand.Mem.Symbol = qualifyLocalLabel(scope, operand.Mem.Symbol)
		}
	}
}

func splitLeadingLabel(line string) (string, string, bool) {
	colon := strings.Index(line, ":")
	if colon < 0 {
		return "", line, false
	}
	label := strings.TrimSpace(line[:colon])
	if label == "" || strings.ContainsAny(label, " \t") {
		return "", line, false
	}
	return label, strings.TrimSpace(line[colon+1:]), true
}

func (g *generator) emitStructuredData(label string, directive string, rest string) {
	width := dataDirectiveWidth(directive)
	tokens := splitGeneratedOperands(rest)
	if len(tokens) == 0 {
		g.addItem(machine.Item{Label: label})
		return
	}
	pendingLabel := label
	for _, token := range tokens {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if directive == "db" {
			data, ok := parseDBToken(token)
			if !ok {
				g.addItem(machine.Item{Label: pendingLabel, Comment: "; malformed db token: " + token})
			} else {
				g.addItem(machine.Item{Label: pendingLabel, Data: data, DataUnit: 1})
			}
			pendingLabel = ""
			continue
		}
		if value, ok := parseGeneratedNumber(token); ok {
			data := make([]byte, width)
			switch width {
			case 2:
				binary.LittleEndian.PutUint16(data, uint16(value))
			case 4:
				binary.LittleEndian.PutUint32(data, uint32(value))
			case 8:
				binary.LittleEndian.PutUint64(data, uint64(value))
			default:
				data[0] = byte(value)
			}
			g.addItem(machine.Item{Label: pendingLabel, Data: data, DataUnit: width})
			pendingLabel = ""
			continue
		}
		target, addend := parseSymbolAddend(token)
		ptrWidth := machine.W64
		kind := machine.FixupAbs64
		if width == 4 {
			ptrWidth = machine.W32
			kind = machine.FixupAbs32
		}
		g.addItem(machine.Item{Label: pendingLabel, Pointer: &machine.DataPointer{Target: target, Addend: addend, Width: ptrWidth, Kind: kind}})
		pendingLabel = ""
	}
}

func dataDirectiveWidth(directive string) int {
	switch directive {
	case "dq":
		return 8
	case "dd":
		return 4
	case "dw":
		return 2
	default:
		return 1
	}
}

func parseDBToken(token string) ([]byte, bool) {
	token = strings.TrimSpace(token)
	if strings.HasPrefix(token, "'") && strings.HasSuffix(token, "'") && len(token) >= 2 {
		body := token[1 : len(token)-1]
		return []byte(body), true
	}
	value, ok := parseGeneratedNumber(token)
	if !ok {
		return nil, false
	}
	return []byte{byte(value)}, true
}

func parseSymbolAddend(token string) (string, int64) {
	compact := strings.ReplaceAll(strings.TrimSpace(token), " ", "")
	for i := 1; i < len(compact); i++ {
		if compact[i] != '+' && compact[i] != '-' {
			continue
		}
		target := compact[:i]
		value, ok := parseGeneratedNumber(compact[i:])
		if ok {
			return target, value
		}
	}
	return compact, 0
}

func (g *generator) emitStructuredZero(label string, directive string, rest string) {
	count, err := strconv.ParseUint(strings.TrimSpace(rest), 10, 64)
	if err != nil {
		g.addItem(machine.Item{Label: label, Comment: "; malformed reserve directive: " + directive + " " + rest})
		return
	}
	switch directive {
	case "resq":
		count *= 8
	case "resd":
		count *= 4
	case "resw":
		count *= 2
	}
	unit := 1
	switch directive {
	case "resq":
		unit = 8
	case "resd":
		unit = 4
	case "resw":
		unit = 2
	}
	g.addItem(machine.Item{Label: label, ZeroFill: count, ReserveUnit: unit})
}

func parseMachineInstructionLine(line string) (machine.Instruction, error) {
	lock := false
	if strings.HasPrefix(strings.ToLower(line), "lock ") {
		lock = true
		line = strings.TrimSpace(line[len("lock "):])
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return machine.Instruction{}, fmt.Errorf("empty instruction")
	}
	op := strings.ToLower(fields[0])
	rest := strings.TrimSpace(strings.TrimPrefix(line, fields[0]))
	operandTexts := splitGeneratedOperands(rest)
	operands := make([]machine.Operand, 0, len(operandTexts))
	for _, text := range operandTexts {
		operand, err := parseGeneratedOperandForMachine(text)
		if err != nil {
			return machine.Instruction{}, err
		}
		operands = append(operands, operand)
	}
	inferGeneratedWidths(op, operands)
	if lock {
		return machine.Lock(op, operands...), nil
	}
	return machine.I(op, operands...), nil
}

func splitGeneratedOperands(rest string) []string {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return nil
	}
	var out []string
	start := 0
	depth := 0
	inQuote := false
	for i, r := range rest {
		switch r {
		case '\'':
			inQuote = !inQuote
		case '[':
			if !inQuote {
				depth++
			}
		case ']':
			if !inQuote {
				depth--
			}
		case ',':
			if depth == 0 && !inQuote {
				out = append(out, strings.TrimSpace(rest[start:i]))
				start = i + 1
			}
		}
	}
	out = append(out, strings.TrimSpace(rest[start:]))
	return out
}

func parseGeneratedOperandForMachine(text string) (machine.Operand, error) {
	text = strings.TrimSpace(text)
	width := machine.Width(0)
	for {
		fields := strings.Fields(text)
		if len(fields) == 0 {
			return machine.Operand{}, fmt.Errorf("empty operand")
		}
		switch strings.ToLower(fields[0]) {
		case "byte":
			width = machine.W8
		case "word":
			width = machine.W16
		case "dword":
			width = machine.W32
		case "qword":
			width = machine.W64
		default:
			goto parsedPrefix
		}
		text = strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
	}
parsedPrefix:
	lower := strings.ToLower(text)
	if strings.HasPrefix(lower, "cr") {
		n, err := strconv.Atoi(lower[2:])
		if err == nil {
			return machine.CR(n), nil
		}
	}
	if _, ok := machine.LookupRegister(text); ok {
		return machine.Reg(text), nil
	}
	if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
		return parseGeneratedMemoryForMachine(text, width)
	}
	if value, ok := parseGeneratedNumber(text); ok {
		return machine.Imm(value, width), nil
	}
	return machine.Label(text), nil
}

func parseGeneratedMemoryForMachine(text string, width machine.Width) (machine.Operand, error) {
	inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(text, "["), "]"))
	if strings.HasPrefix(strings.ToLower(inner), "rel ") {
		inner = strings.TrimSpace(inner[4:])
	}
	compact := strings.ReplaceAll(inner, " ", "")
	compact = strings.ReplaceAll(compact, "-", "+-")
	parts := strings.Split(compact, "+")
	var base string
	var index string
	scale := 1
	var symbol string
	var disp int64
	for _, part := range parts {
		if part == "" {
			continue
		}
		if strings.Contains(part, "*") {
			pieces := strings.Split(part, "*")
			if len(pieces) != 2 {
				return machine.Operand{}, fmt.Errorf("bad index expression %q", part)
			}
			index = pieces[0]
			parsedScale, err := strconv.Atoi(pieces[1])
			if err != nil {
				return machine.Operand{}, fmt.Errorf("bad scale %q", pieces[1])
			}
			scale = parsedScale
			continue
		}
		if _, ok := machine.LookupRegister(part); ok {
			if base == "" {
				base = part
			} else {
				index = part
				scale = 1
			}
			continue
		}
		if value, ok := parseGeneratedNumber(part); ok {
			disp += value
			continue
		}
		if symbol != "" {
			return machine.Operand{}, fmt.Errorf("multiple memory symbols in %q", text)
		}
		symbol = part
	}
	if disp < -2147483648 || disp > 2147483647 {
		return machine.Operand{}, fmt.Errorf("memory displacement out of range")
	}
	if symbol != "" {
		return machine.Operand{Kind: machine.MemoryOperand, Mem: machine.Memory{Width: width, Symbol: symbol, RIPRelative: true, Scale: 1, Disp: int32(disp)}}, nil
	}
	if base == "" {
		return machine.Operand{}, fmt.Errorf("memory operand without base or symbol: %q", text)
	}
	if index != "" {
		return machine.MemIndex(width, base, index, scale, int32(disp)), nil
	}
	return machine.Mem(width, base, int32(disp)), nil
}

func parseGeneratedNumber(text string) (int64, bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, false
	}
	if strings.HasPrefix(text, "'") && strings.HasSuffix(text, "'") && len(text) == 3 {
		return int64(text[1]), true
	}
	neg := false
	if strings.HasPrefix(text, "-") {
		neg = true
		text = text[1:]
	}
	var value uint64
	var err error
	if strings.HasPrefix(strings.ToLower(text), "0x") {
		value, err = strconv.ParseUint(text[2:], 16, 64)
	} else {
		value, err = strconv.ParseUint(text, 10, 64)
	}
	if err != nil {
		return 0, false
	}
	if neg {
		return -int64(value), true
	}
	return int64(value), true
}

func inferGeneratedWidths(op string, operands []machine.Operand) {
	for i := range operands {
		if operands[i].Kind != machine.MemoryOperand || operands[i].Mem.Width != 0 {
			continue
		}
		width := machine.W64
		for _, other := range operands {
			if other.Kind == machine.RegisterOperand && !other.Reg.Control {
				width = machine.Width(other.Reg.Width)
				break
			}
		}
		switch op {
		case "seta", "setb", "sete", "setne", "seto", "setl", "setle", "setg", "setge":
			width = machine.W8
		case "ltr":
			width = machine.W16
		}
		operands[i].Mem.Width = width
	}
}
