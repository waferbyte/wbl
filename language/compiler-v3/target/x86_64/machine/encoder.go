package machine

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

type Width int

const (
	W8  Width = 8
	W16 Width = 16
	W32 Width = 32
	W64 Width = 64
)

type Register struct {
	Name      string
	Code      uint8
	Width     Width
	High8     bool
	ForceREX8 bool
	Control   bool
}

var registers = buildRegisters()

func LookupRegister(name string) (Register, bool) {
	r, ok := registers[strings.ToLower(name)]
	return r, ok
}

func Reg(name string) Operand {
	r, ok := LookupRegister(name)
	if !ok {
		return Operand{Kind: InvalidOperand, Text: name}
	}
	return Operand{Kind: RegisterOperand, Reg: r}
}

func CR(n int) Operand {
	return Operand{Kind: RegisterOperand, Reg: Register{Name: fmt.Sprintf("cr%d", n), Code: uint8(n), Width: W64, Control: true}}
}

func buildRegisters() map[string]Register {
	out := map[string]Register{}
	add := func(name string, code uint8, width Width, high8 bool, forceREX8 bool) {
		out[strings.ToLower(name)] = Register{Name: strings.ToLower(name), Code: code, Width: width, High8: high8, ForceREX8: forceREX8}
	}
	names64 := []string{"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"}
	names32 := []string{"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"}
	names16 := []string{"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"}
	names8 := []string{"al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"}
	for i := range names64 {
		add(names64[i], uint8(i), W64, false, false)
		add(names32[i], uint8(i), W32, false, false)
		add(names16[i], uint8(i), W16, false, false)
		add(names8[i], uint8(i), W8, false, i >= 4)
	}
	add("ah", 4, W8, true, false)
	add("ch", 5, W8, true, false)
	add("dh", 6, W8, true, false)
	add("bh", 7, W8, true, false)
	for i := 8; i <= 15; i++ {
		code := uint8(i)
		add(fmt.Sprintf("r%d", i), code, W64, false, false)
		add(fmt.Sprintf("r%dd", i), code, W32, false, false)
		add(fmt.Sprintf("r%dw", i), code, W16, false, false)
		add(fmt.Sprintf("r%db", i), code, W8, false, false)
	}
	return out
}

type OperandKind int

const (
	InvalidOperand OperandKind = iota
	RegisterOperand
	MemoryOperand
	ImmediateOperand
	LabelOperand
	SymbolOperand
)

type ImmediateProvenance int

const (
	TargetMechanicImmediate ImmediateProvenance = iota
	SourceDataImmediate
)

type Immediate struct {
	Value      int64
	Width      Width
	Provenance ImmediateProvenance
}

type Memory struct {
	Width       Width
	Base        Register
	HasBase     bool
	Index       Register
	HasIndex    bool
	Scale       int
	Disp        int32
	Symbol      string
	RIPRelative bool
}

type Operand struct {
	Kind  OperandKind
	Reg   Register
	Mem   Memory
	Imm   Immediate
	Label string
	Text  string
}

func Imm(value int64, width Width) Operand {
	return Operand{Kind: ImmediateOperand, Imm: Immediate{Value: value, Width: width, Provenance: TargetMechanicImmediate}}
}

func SourceImm(value int64, width Width) Operand {
	return Operand{Kind: ImmediateOperand, Imm: Immediate{Value: value, Width: width, Provenance: SourceDataImmediate}}
}

func Label(name string) Operand {
	return Operand{Kind: LabelOperand, Label: name}
}

func Symbol(name string) Operand {
	return Operand{Kind: SymbolOperand, Label: name}
}

func Mem(width Width, base string, disp int32) Operand {
	b, ok := LookupRegister(base)
	if !ok {
		return Operand{Kind: InvalidOperand, Text: base}
	}
	return Operand{Kind: MemoryOperand, Mem: Memory{Width: width, Base: b, HasBase: true, Scale: 1, Disp: disp}}
}

func MemIndex(width Width, base string, index string, scale int, disp int32) Operand {
	b, bok := LookupRegister(base)
	i, iok := LookupRegister(index)
	if !bok || !iok {
		return Operand{Kind: InvalidOperand, Text: base + "," + index}
	}
	return Operand{Kind: MemoryOperand, Mem: Memory{Width: width, Base: b, HasBase: true, Index: i, HasIndex: true, Scale: scale, Disp: disp}}
}

func RIP(width Width, symbol string, addend int32) Operand {
	return Operand{Kind: MemoryOperand, Mem: Memory{Width: width, Symbol: symbol, RIPRelative: true, Scale: 1, Disp: addend}}
}

type Instruction struct {
	Op       string
	Operands []Operand
	Lock     bool
}

func I(op string, operands ...Operand) Instruction {
	return Instruction{Op: strings.ToLower(op), Operands: operands}
}

func Lock(op string, operands ...Operand) Instruction {
	return Instruction{Op: strings.ToLower(op), Operands: operands, Lock: true}
}

func SupportsInstruction(op string) bool {
	_, ok := supportedInstructions()[strings.ToLower(op)]
	return ok
}

func SupportedInstructions() []string {
	ops := supportedInstructions()
	out := make([]string, 0, len(ops))
	for op := range ops {
		out = append(out, op)
	}
	sort.Strings(out)
	return out
}

func supportedInstructions() map[string]struct{} {
	return map[string]struct{}{
		"add": {}, "and": {}, "call": {}, "cmp": {}, "cmpxchg": {}, "cqo": {},
		"cpuid": {}, "dec": {}, "div": {}, "hlt": {}, "idiv": {}, "imul": {}, "in": {}, "mul": {},
		"inc": {}, "invlpg": {}, "ja": {}, "jae": {}, "jb": {}, "jbe": {},
		"jc": {}, "je": {}, "jg": {}, "jge": {}, "jl": {}, "jle": {}, "jo": {},
		"jmp": {}, "jne": {}, "jns": {}, "jnz": {}, "jz": {}, "lea": {},
		"leave": {}, "lfence": {}, "lgdt": {}, "lidt": {}, "lock": {},
		"ltr": {}, "mfence": {}, "mov": {}, "movzx": {}, "neg": {}, "nop": {},
		"not": {}, "or": {}, "out": {}, "pause": {}, "pop": {}, "popfq": {}, "push": {}, "pushfq": {},
		"rdmsr": {}, "rdtsc": {}, "ret": {}, "seta": {}, "setb": {}, "sete": {},
		"setg": {}, "seto": {}, "setge": {}, "setl": {}, "setle": {}, "setne": {}, "sfence": {},
		"shl": {}, "shr": {}, "sti": {}, "cli": {}, "sub": {},
		"syscall": {}, "test": {}, "wrmsr": {}, "xor": {},
	}
}

type FixupKind string

const (
	FixupRel32 FixupKind = "PC_REL_32"
	FixupAbs64 FixupKind = "ABS_64"
	FixupAbs32 FixupKind = "ABS_32"
)

type Fixup struct {
	Section string
	Offset  int
	Kind    FixupKind
	Target  string
	Addend  int64
}

type SymbolInfo struct {
	Name    string
	Section string
	Offset  int
	Global  bool
	BSS     bool
}

type SourceProvenance struct {
	ModuleID    string
	ModulePath  string
	FunctionID  string
	Function    string
	CallKind    string
	StartOffset int
	EndOffset   int
	StartLine   int
	StartColumn int
	EndLine     int
	EndColumn   int
	Generated   bool
	Internal    string
}

type SourceRange struct {
	Section string
	Offset  int
	Size    int
	Source  SourceProvenance
}

type EncodedSection struct {
	Name      string
	Bytes     []byte
	BSSSize   uint64
	Alignment uint64
}

type EncodedProgram struct {
	Sections     []EncodedSection
	Symbols      []SymbolInfo
	Fixups       []Fixup
	SourceRanges []SourceRange
}

type Program struct {
	Comments   []string
	DefaultRel bool
	Globals    []string
	Externs    []string
	Sections   []Section
}

type Section struct {
	Name      string
	Items     []Item
	Alignment uint64
}

type Item struct {
	Label       string
	Global      bool
	Comment     string
	Blank       bool
	Instruction *Instruction
	Data        []byte
	DataUnit    int
	Pointer     *DataPointer
	ZeroFill    uint64
	ReserveUnit int
	Align       uint64
	Source      *SourceProvenance
}

type DataPointer struct {
	Target string
	Addend int64
	Width  Width
	Kind   FixupKind
}

func EncodeInstruction(inst Instruction) ([]byte, []Fixup, error) {
	e := encoder{}
	if err := e.emitInstruction(inst, ".text", nil); err != nil {
		return nil, nil, err
	}
	return e.buf.Bytes(), e.fixups, nil
}

func EncodeProgram(p Program) (EncodedProgram, error) {
	out := EncodedProgram{}
	globals := map[string]bool{}
	for _, name := range p.Globals {
		globals[name] = true
	}
	for _, section := range p.Sections {
		labels := map[string]int{}
		offset := 0
		for _, item := range section.Items {
			if item.Comment != "" || item.Blank {
				continue
			}
			if item.Align > 0 {
				offset = alignInt(offset, int(item.Align))
			}
			if item.Label != "" {
				if _, exists := labels[item.Label]; exists {
					return EncodedProgram{}, fmt.Errorf("duplicate label %q", item.Label)
				}
				labels[item.Label] = offset
				out.Symbols = append(out.Symbols, SymbolInfo{Name: item.Label, Section: section.Name, Offset: offset, Global: item.Global || globals[item.Label], BSS: item.ZeroFill > 0})
			}
			if item.Instruction != nil {
				b, _, err := EncodeInstruction(*item.Instruction)
				if err != nil {
					return EncodedProgram{}, err
				}
				addSourceRange(&out, section.Name, offset, len(b), item.Source)
				offset += len(b)
			} else if item.Data != nil {
				addSourceRange(&out, section.Name, offset, len(item.Data), item.Source)
				offset += len(item.Data)
			} else if item.Pointer != nil {
				size := widthBytes(item.Pointer.Width)
				addSourceRange(&out, section.Name, offset, size, item.Source)
				offset += size
			} else if item.ZeroFill > 0 {
				offset += int(item.ZeroFill)
			}
		}
		e := encoder{}
		for _, item := range section.Items {
			if item.Comment != "" || item.Blank {
				continue
			}
			if item.Align > 0 {
				for len(e.buf.Bytes())%int(item.Align) != 0 {
					e.buf.WriteByte(0)
				}
			}
			if item.Instruction != nil {
				if err := e.emitInstruction(*item.Instruction, section.Name, labels); err != nil {
					return EncodedProgram{}, err
				}
			} else if item.Data != nil {
				e.buf.Write(item.Data)
			} else if item.Pointer != nil {
				if err := e.emitDataPointer(section.Name, item.Pointer); err != nil {
					return EncodedProgram{}, err
				}
			}
		}
		for _, f := range e.fixups {
			out.Fixups = append(out.Fixups, f)
		}
		encoded := EncodedSection{Name: section.Name, Bytes: append([]byte(nil), e.buf.Bytes()...), Alignment: section.Alignment}
		for _, item := range section.Items {
			encoded.BSSSize += item.ZeroFill
		}
		out.Sections = append(out.Sections, encoded)
	}
	sort.Slice(out.Symbols, func(i, j int) bool {
		if out.Symbols[i].Section == out.Symbols[j].Section {
			return out.Symbols[i].Offset < out.Symbols[j].Offset
		}
		return out.Symbols[i].Section < out.Symbols[j].Section
	})
	sort.Slice(out.Fixups, func(i, j int) bool {
		if out.Fixups[i].Section == out.Fixups[j].Section {
			return out.Fixups[i].Offset < out.Fixups[j].Offset
		}
		return out.Fixups[i].Section < out.Fixups[j].Section
	})
	sort.Slice(out.SourceRanges, func(i, j int) bool {
		if out.SourceRanges[i].Section == out.SourceRanges[j].Section {
			return out.SourceRanges[i].Offset < out.SourceRanges[j].Offset
		}
		return out.SourceRanges[i].Section < out.SourceRanges[j].Section
	})
	return out, nil
}

func addSourceRange(out *EncodedProgram, section string, offset int, size int, source *SourceProvenance) {
	if source == nil || size <= 0 {
		return
	}
	rangeItem := SourceRange{Section: section, Offset: offset, Size: size, Source: *source}
	n := len(out.SourceRanges)
	if n > 0 {
		prev := &out.SourceRanges[n-1]
		if prev.Section == rangeItem.Section && prev.Offset+prev.Size == rangeItem.Offset && sameSourceProvenance(prev.Source, rangeItem.Source) {
			prev.Size += rangeItem.Size
			return
		}
	}
	out.SourceRanges = append(out.SourceRanges, rangeItem)
}

func sameSourceProvenance(a SourceProvenance, b SourceProvenance) bool {
	return a.ModuleID == b.ModuleID &&
		a.ModulePath == b.ModulePath &&
		a.FunctionID == b.FunctionID &&
		a.Function == b.Function &&
		a.CallKind == b.CallKind &&
		a.StartOffset == b.StartOffset &&
		a.EndOffset == b.EndOffset &&
		a.StartLine == b.StartLine &&
		a.StartColumn == b.StartColumn &&
		a.EndLine == b.EndLine &&
		a.EndColumn == b.EndColumn &&
		a.Generated == b.Generated &&
		a.Internal == b.Internal
}

func alignInt(v int, align int) int {
	if align <= 1 {
		return v
	}
	r := v % align
	if r == 0 {
		return v
	}
	return v + align - r
}

type encoder struct {
	buf     bytes.Buffer
	fixups  []Fixup
	section string
}

func (e *encoder) emitDataPointer(section string, ptr *DataPointer) error {
	if ptr.Target == "" {
		return fmt.Errorf("data pointer requires target symbol")
	}
	width := ptr.Width
	if width == 0 {
		width = W64
	}
	size := widthBytes(width)
	if size == 0 {
		return fmt.Errorf("unsupported data pointer width %d", width)
	}
	kind := ptr.Kind
	if kind == "" {
		if width == W64 {
			kind = FixupAbs64
		} else {
			kind = FixupAbs32
		}
	}
	off := e.buf.Len()
	e.fixups = append(e.fixups, Fixup{Section: section, Offset: off, Kind: kind, Target: ptr.Target, Addend: ptr.Addend})
	writeInt(&e.buf, ptr.Addend, size)
	return nil
}

func (e *encoder) emitInstruction(inst Instruction, section string, labels map[string]int) error {
	oldSection := e.section
	e.section = section
	defer func() {
		e.section = oldSection
	}()
	if err := rejectSourceImmediate(inst); err != nil {
		return err
	}
	if inst.Lock {
		e.buf.WriteByte(0xf0)
	}
	switch inst.Op {
	case "mov":
		return e.emitMov(inst.Operands)
	case "nop":
		e.buf.WriteByte(0x90)
		return nil
	case "int3":
		if len(inst.Operands) != 0 {
			return fmt.Errorf("int3 takes no operands")
		}
		e.buf.WriteByte(0xcc)
		return nil
	case "lea":
		return e.emitRM(0x8d, inst.Operands, true, false)
	case "movzx":
		return e.emitMovzx(inst.Operands)
	case "add", "sub", "and", "or", "xor", "cmp":
		return e.emitBinary(inst.Op, inst.Operands)
	case "test":
		return e.emitTest(inst.Operands)
	case "imul":
		return e.emitIMUL(inst.Operands)
	case "idiv":
		return e.emitGroup3(inst.Operands, 7)
	case "div":
		return e.emitGroup3(inst.Operands, 6)
	case "mul":
		return e.emitGroup3(inst.Operands, 4)
	case "neg":
		return e.emitGroup3(inst.Operands, 3)
	case "not":
		return e.emitGroup3(inst.Operands, 2)
	case "inc":
		return e.emitFF(inst.Operands, 0)
	case "dec":
		return e.emitFF(inst.Operands, 1)
	case "shl", "sal":
		return e.emitShift(inst.Operands, 4)
	case "shr":
		return e.emitShift(inst.Operands, 5)
	case "push":
		return e.emitPushPop(inst.Operands, 0x50)
	case "pop":
		return e.emitPushPop(inst.Operands, 0x58)
	case "call":
		return e.emitCall(inst.Operands, section, labels)
	case "ret":
		e.buf.WriteByte(0xc3)
		return nil
	case "leave":
		e.buf.WriteByte(0xc9)
		return nil
	case "jmp":
		if len(inst.Operands) == 1 {
			switch inst.Operands[0].Kind {
			case RegisterOperand:
				rex, err := rexFor(false, Register{Code: 4, Width: W64}, Register{}, inst.Operands[0].Reg, false)
				if err != nil {
					return err
				}
				e.writeREX(rex)
				e.buf.WriteByte(0xff)
				e.buf.WriteByte(0xe0 | (inst.Operands[0].Reg.Code & 7))
				return nil
			case MemoryOperand:
				rex, modrm, sib, disp, err := e.modRM(4, inst.Operands[0].Mem, false, Register{})
				if err != nil {
					return err
				}
				e.writeREX(rex)
				e.buf.WriteByte(0xff)
				e.buf.WriteByte(modrm)
				e.writeModRMTail(sib, disp, inst.Operands[0].Mem, 0)
				return nil
			}
		}
		return e.emitBranch(0xe9, 0, inst.Operands, section, labels, false)
	case "je", "jz":
		return e.emitBranch(0, 0x84, inst.Operands, section, labels, true)
	case "jne", "jnz":
		return e.emitBranch(0, 0x85, inst.Operands, section, labels, true)
	case "jl":
		return e.emitBranch(0, 0x8c, inst.Operands, section, labels, true)
	case "jle":
		return e.emitBranch(0, 0x8e, inst.Operands, section, labels, true)
	case "jg":
		return e.emitBranch(0, 0x8f, inst.Operands, section, labels, true)
	case "jge":
		return e.emitBranch(0, 0x8d, inst.Operands, section, labels, true)
	case "ja":
		return e.emitBranch(0, 0x87, inst.Operands, section, labels, true)
	case "jae", "jnb":
		return e.emitBranch(0, 0x83, inst.Operands, section, labels, true)
	case "jb":
		return e.emitBranch(0, 0x82, inst.Operands, section, labels, true)
	case "jbe":
		return e.emitBranch(0, 0x86, inst.Operands, section, labels, true)
	case "jc":
		return e.emitBranch(0, 0x82, inst.Operands, section, labels, true)
	case "jo":
		return e.emitBranch(0, 0x80, inst.Operands, section, labels, true)
	case "jns":
		return e.emitBranch(0, 0x89, inst.Operands, section, labels, true)
	case "sete":
		return e.emitSetcc(0x94, inst.Operands)
	case "setb":
		return e.emitSetcc(0x92, inst.Operands)
	case "seta":
		return e.emitSetcc(0x97, inst.Operands)
	case "seto":
		return e.emitSetcc(0x90, inst.Operands)
	case "setne":
		return e.emitSetcc(0x95, inst.Operands)
	case "setl":
		return e.emitSetcc(0x9c, inst.Operands)
	case "setge":
		return e.emitSetcc(0x9d, inst.Operands)
	case "setle":
		return e.emitSetcc(0x9e, inst.Operands)
	case "setg":
		return e.emitSetcc(0x9f, inst.Operands)
	case "syscall":
		e.buf.Write([]byte{0x0f, 0x05})
	case "cqo":
		e.buf.Write([]byte{0x48, 0x99})
	case "cpuid":
		e.buf.Write([]byte{0x0f, 0xa2})
	case "rdtsc":
		e.buf.Write([]byte{0x0f, 0x31})
	case "pause":
		e.buf.Write([]byte{0xf3, 0x90})
	case "pushfq":
		e.buf.WriteByte(0x9c)
	case "popfq":
		e.buf.WriteByte(0x9d)
	case "lfence":
		e.buf.Write([]byte{0x0f, 0xae, 0xe8})
	case "sfence":
		e.buf.Write([]byte{0x0f, 0xae, 0xf8})
	case "mfence":
		e.buf.Write([]byte{0x0f, 0xae, 0xf0})
	case "cli":
		e.buf.WriteByte(0xfa)
	case "sti":
		e.buf.WriteByte(0xfb)
	case "hlt":
		e.buf.WriteByte(0xf4)
	case "rdmsr":
		e.buf.Write([]byte{0x0f, 0x32})
	case "wrmsr":
		e.buf.Write([]byte{0x0f, 0x30})
	case "in":
		return e.emitIn(inst.Operands)
	case "out":
		return e.emitOut(inst.Operands)
	case "lgdt":
		return e.emitSystemMem(inst.Operands, 2)
	case "lidt":
		return e.emitSystemMem(inst.Operands, 3)
	case "ltr":
		return e.emitLTR(inst.Operands)
	case "invlpg":
		return e.emitSystemMem(inst.Operands, 7)
	case "cmpxchg":
		return e.emitCmpxchg(inst.Operands)
	default:
		return fmt.Errorf("unsupported instruction %q", inst.Op)
	}
	return nil
}

func rejectSourceImmediate(inst Instruction) error {
	for _, op := range inst.Operands {
		if op.Kind == ImmediateOperand && op.Imm.Provenance == SourceDataImmediate {
			return fmt.Errorf("source application data immediate rejected in %s", inst.Op)
		}
	}
	return nil
}

func (e *encoder) emitMov(ops []Operand) error {
	if len(ops) != 2 {
		return fmt.Errorf("mov expects two operands")
	}
	dst, src := ops[0], ops[1]
	switch {
	case dst.Kind == RegisterOperand && src.Kind == RegisterOperand && src.Reg.Control:
		return e.emitControlMove(dst, src, 0x20)
	case dst.Kind == RegisterOperand && dst.Reg.Control && src.Kind == RegisterOperand:
		return e.emitControlMove(src, dst, 0x22)
	case dst.Kind == RegisterOperand && src.Kind == ImmediateOperand:
		return e.emitMovRegImm(dst.Reg, src.Imm)
	case dst.Kind == MemoryOperand && src.Kind == ImmediateOperand:
		return e.emitMI(dst.Mem, 0, src.Imm)
	case dst.Kind == RegisterOperand && src.Kind == RegisterOperand:
		return e.emitRegRegMR(selectOpcode(src.Reg.Width, 0x88, 0x89), dst.Reg, src.Reg)
	case dst.Kind == RegisterOperand && src.Kind == MemoryOperand:
		return e.emitRM(selectOpcode(dst.Reg.Width, 0x8a, 0x8b), []Operand{dst, src}, false, false)
	case dst.Kind == MemoryOperand && src.Kind == RegisterOperand:
		return e.emitMR(selectOpcode(src.Reg.Width, 0x88, 0x89), dst, src.Reg)
	default:
		return fmt.Errorf("unsupported mov operands")
	}
}

func (e *encoder) emitMovRegImm(dst Register, imm Immediate) error {
	if imm.Width != 0 && imm.Width != dst.Width && !(dst.Width == W64 && imm.Width == W32) {
		return fmt.Errorf("mov immediate width mismatch")
	}
	if dst.Width == W8 {
		rex, err := rexFor(false, Register{}, Register{}, dst, false)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(0xb0 + dst.Code&7)
		e.buf.WriteByte(byte(imm.Value))
		return nil
	}
	if dst.Width == W16 {
		e.buf.WriteByte(0x66)
		rex, err := rexFor(false, Register{}, Register{}, dst, false)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(0xb8 + dst.Code&7)
		writeInt(&e.buf, imm.Value, 2)
		return nil
	}
	if dst.Width == W64 && (imm.Value < 0 || imm.Value > 0xffffffff) {
		rex, err := rexFor(true, Register{}, Register{}, dst, false)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(0xb8 + dst.Code&7)
		writeInt(&e.buf, imm.Value, 8)
		return nil
	}
	rex, err := rexFor(false, Register{}, Register{}, dst, false)
	if err != nil {
		return err
	}
	e.writeREX(rex)
	e.buf.WriteByte(0xb8 + dst.Code&7)
	writeInt(&e.buf, imm.Value, 4)
	return nil
}

func (e *encoder) emitMI(mem Memory, group uint8, imm Immediate) error {
	w := mem.Width
	if w == 0 {
		w = imm.Width
	}
	if w == W16 {
		e.buf.WriteByte(0x66)
	}
	rex, modrm, sib, disp, err := e.modRM(group, mem, w == W64, Register{})
	if err != nil {
		return err
	}
	e.writeREX(rex)
	if w == W8 {
		e.buf.WriteByte(0xc6)
	} else {
		if !fitsInt32(imm.Value) {
			return fmt.Errorf("memory immediate requires signed 32-bit payload")
		}
		e.buf.WriteByte(0xc7)
	}
	immSize := 4
	if w == W8 {
		immSize = 1
	} else if w == W16 {
		immSize = 2
	}
	e.buf.WriteByte(modrm)
	e.writeModRMTail(sib, disp, mem, immSize)
	if w == W8 {
		e.buf.WriteByte(byte(imm.Value))
	} else {
		writeInt(&e.buf, imm.Value, immSize)
	}
	return nil
}

func (e *encoder) emitMovzx(ops []Operand) error {
	if len(ops) != 2 || ops[0].Kind != RegisterOperand {
		return fmt.Errorf("movzx expects register destination")
	}
	srcWidth := operandWidth(ops[1])
	var opcode byte
	switch srcWidth {
	case W8:
		opcode = 0xb6
	case W16:
		opcode = 0xb7
	default:
		return fmt.Errorf("movzx source must be 8 or 16 bit")
	}
	return e.emitRM2([]byte{0x0f, opcode}, ops)
}

func (e *encoder) emitIMUL(ops []Operand) error {
	if len(ops) == 2 && ops[0].Kind == RegisterOperand && ops[1].Kind == ImmediateOperand {
		return e.emitIMULImmediate(ops[0].Reg, Operand{Kind: RegisterOperand, Reg: ops[0].Reg}, ops[1].Imm)
	}
	if len(ops) == 3 && ops[0].Kind == RegisterOperand && ops[2].Kind == ImmediateOperand {
		return e.emitIMULImmediate(ops[0].Reg, ops[1], ops[2].Imm)
	}
	return e.emitRM2([]byte{0x0f, 0xaf}, ops)
}

func (e *encoder) emitIMULImmediate(dst Register, src Operand, imm Immediate) error {
	w := dst.Width
	if w == W8 {
		return fmt.Errorf("imul immediate destination must be 16/32/64-bit")
	}
	if src.Kind == RegisterOperand && src.Reg.Width != w {
		return fmt.Errorf("imul immediate register widths differ")
	}
	if src.Kind == MemoryOperand && src.Mem.Width != 0 && src.Mem.Width != w {
		return fmt.Errorf("imul immediate memory width differs")
	}
	if src.Kind != RegisterOperand && src.Kind != MemoryOperand {
		return fmt.Errorf("imul immediate source must be r/m")
	}
	if w == W16 {
		e.buf.WriteByte(0x66)
	}
	opcode := byte(0x69)
	immSize := 4
	if fitsInt8(imm.Value) {
		opcode = 0x6b
		immSize = 1
	} else if !fitsInt32(imm.Value) {
		return fmt.Errorf("imul immediate requires signed 32-bit payload")
	}
	if src.Kind == RegisterOperand {
		rex, err := rexFor(w == W64, dst, Register{}, src.Reg, false)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(opcode)
		e.buf.WriteByte(0xc0 | ((dst.Code & 7) << 3) | (src.Reg.Code & 7))
		writeInt(&e.buf, imm.Value, immSize)
		return nil
	}
	rex, modrm, sib, disp, err := e.modRM(dst.Code, src.Mem, w == W64, dst)
	if err != nil {
		return err
	}
	e.writeREX(rex)
	e.buf.WriteByte(opcode)
	e.buf.WriteByte(modrm)
	e.writeModRMTail(sib, disp, src.Mem, immSize)
	writeInt(&e.buf, imm.Value, immSize)
	return nil
}

func (e *encoder) emitBinary(op string, ops []Operand) error {
	if len(ops) != 2 {
		return fmt.Errorf("%s expects two operands", op)
	}
	codes := map[string][4]byte{
		"add": {0x00, 0x01, 0x02, 0x03},
		"or":  {0x08, 0x09, 0x0a, 0x0b},
		"and": {0x20, 0x21, 0x22, 0x23},
		"sub": {0x28, 0x29, 0x2a, 0x2b},
		"xor": {0x30, 0x31, 0x32, 0x33},
		"cmp": {0x38, 0x39, 0x3a, 0x3b},
	}
	groups := map[string]uint8{"add": 0, "or": 1, "and": 4, "sub": 5, "xor": 6, "cmp": 7}
	code := codes[op]
	dst, src := ops[0], ops[1]
	if src.Kind == ImmediateOperand {
		return e.emitGroup1(dst, groups[op], src.Imm)
	}
	if dst.Kind == RegisterOperand && src.Kind == RegisterOperand {
		return e.emitRegRegMR(selectOpcode(src.Reg.Width, code[0], code[1]), dst.Reg, src.Reg)
	}
	if dst.Kind == RegisterOperand {
		return e.emitRM(selectOpcode(dst.Reg.Width, code[2], code[3]), ops, false, false)
	}
	if dst.Kind == MemoryOperand && src.Kind == RegisterOperand {
		return e.emitMR(selectOpcode(src.Reg.Width, code[0], code[1]), dst, src.Reg)
	}
	return fmt.Errorf("unsupported %s operands", op)
}

func (e *encoder) emitGroup1(dst Operand, group uint8, imm Immediate) error {
	w := operandWidth(dst)
	if w == W16 {
		e.buf.WriteByte(0x66)
	}
	if dst.Kind == RegisterOperand {
		return e.emitGroup1Reg(dst.Reg, group, imm, w)
	} else if dst.Kind == MemoryOperand {
		rex, modrm, sib, disp, err := e.modRM(group, dst.Mem, w == W64, Register{})
		if err != nil {
			return err
		}
		e.writeREX(rex)
		if w == W8 {
			e.buf.WriteByte(0x80)
			e.buf.WriteByte(modrm)
			e.writeModRMTail(sib, disp, dst.Mem, 1)
			e.buf.WriteByte(byte(imm.Value))
		} else if fitsInt8(imm.Value) {
			e.buf.WriteByte(0x83)
			e.buf.WriteByte(modrm)
			e.writeModRMTail(sib, disp, dst.Mem, 1)
			e.buf.WriteByte(byte(imm.Value))
		} else {
			if !fitsInt32(imm.Value) {
				return fmt.Errorf("group1 immediate requires signed 32-bit payload")
			}
			e.buf.WriteByte(0x81)
			e.buf.WriteByte(modrm)
			e.writeModRMTail(sib, disp, dst.Mem, 4)
			writeInt(&e.buf, imm.Value, 4)
		}
		return nil
	}
	return fmt.Errorf("invalid group1 destination")
}

func (e *encoder) emitGroup1Reg(reg Register, group uint8, imm Immediate, w Width) error {
	if w == W16 {
		// prefix already emitted by caller in the common path; direct calls still
		// arrive here through that path only.
	}
	rex, err := rexFor(w == W64, Register{Code: group, Width: w}, Register{}, reg, false)
	if err != nil {
		return err
	}
	e.writeREX(rex)
	modrm := byte(0xc0 | ((group & 7) << 3) | (reg.Code & 7))
	if w == W8 {
		e.buf.WriteByte(0x80)
		e.buf.WriteByte(modrm)
		e.buf.WriteByte(byte(imm.Value))
	} else if fitsInt8(imm.Value) {
		e.buf.WriteByte(0x83)
		e.buf.WriteByte(modrm)
		e.buf.WriteByte(byte(imm.Value))
	} else {
		e.buf.WriteByte(0x81)
		e.buf.WriteByte(modrm)
		writeInt(&e.buf, imm.Value, 4)
	}
	return nil
}

func (e *encoder) emitTest(ops []Operand) error {
	if len(ops) != 2 {
		return fmt.Errorf("test expects two operands")
	}
	if ops[1].Kind == ImmediateOperand {
		return e.emitGroup3Immediate(ops[0], 0, ops[1].Imm)
	}
	if ops[0].Kind == RegisterOperand {
		return e.emitRM(selectOpcode(ops[0].Reg.Width, 0x84, 0x85), []Operand{ops[1], ops[0]}, false, false)
	}
	if ops[0].Kind == MemoryOperand && ops[1].Kind == RegisterOperand {
		return e.emitMR(selectOpcode(ops[1].Reg.Width, 0x84, 0x85), ops[0], ops[1].Reg)
	}
	return fmt.Errorf("unsupported test operands")
}

func (e *encoder) emitRM(opcode byte, ops []Operand, lea bool, forceW bool) error {
	if len(ops) != 2 || ops[0].Kind != RegisterOperand {
		return fmt.Errorf("expected reg, r/m")
	}
	dst := ops[0].Reg
	if dst.Width == W16 && !lea {
		e.buf.WriteByte(0x66)
	}
	rexW := forceW || dst.Width == W64
	if lea {
		rexW = dst.Width == W64
	}
	switch ops[1].Kind {
	case RegisterOperand:
		rex, err := rexFor(rexW, dst, Register{}, ops[1].Reg, false)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(opcode)
		e.buf.WriteByte(0xc0 | ((dst.Code & 7) << 3) | (ops[1].Reg.Code & 7))
	case MemoryOperand:
		rex, modrm, sib, disp, err := e.modRM(dst.Code, ops[1].Mem, rexW, dst)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(opcode)
		e.buf.WriteByte(modrm)
		e.writeModRMTail(sib, disp, ops[1].Mem, 0)
	default:
		return fmt.Errorf("invalid r/m source")
	}
	return nil
}

func (e *encoder) emitRM2(opcodes []byte, ops []Operand) error {
	if len(ops) != 2 || ops[0].Kind != RegisterOperand {
		return fmt.Errorf("expected reg, r/m")
	}
	dst := ops[0].Reg
	if dst.Width == W16 {
		e.buf.WriteByte(0x66)
	}
	rexW := dst.Width == W64
	switch ops[1].Kind {
	case RegisterOperand:
		rex, err := rexFor(rexW, dst, Register{}, ops[1].Reg, false)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.Write(opcodes)
		e.buf.WriteByte(0xc0 | ((dst.Code & 7) << 3) | (ops[1].Reg.Code & 7))
	case MemoryOperand:
		rex, modrm, sib, disp, err := e.modRM(dst.Code, ops[1].Mem, rexW, dst)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.Write(opcodes)
		e.buf.WriteByte(modrm)
		e.writeModRMTail(sib, disp, ops[1].Mem, 0)
	default:
		return fmt.Errorf("invalid r/m source")
	}
	return nil
}

func (e *encoder) emitMR(opcode byte, dst Operand, src Register) error {
	w := src.Width
	if w == W16 {
		e.buf.WriteByte(0x66)
	}
	rex, modrm, sib, disp, err := e.modRM(src.Code, dst.Mem, w == W64, src)
	if err != nil {
		return err
	}
	e.writeREX(rex)
	e.buf.WriteByte(opcode)
	e.buf.WriteByte(modrm)
	e.writeModRMTail(sib, disp, dst.Mem, 0)
	return nil
}

func (e *encoder) emitRegRegMR(opcode byte, dst Register, src Register) error {
	w := src.Width
	if dst.Width != src.Width {
		return fmt.Errorf("register widths differ")
	}
	if w == W16 {
		e.buf.WriteByte(0x66)
	}
	rex, err := rexFor(w == W64, src, Register{}, dst, false)
	if err != nil {
		return err
	}
	e.writeREX(rex)
	e.buf.WriteByte(opcode)
	e.buf.WriteByte(0xc0 | ((src.Code & 7) << 3) | (dst.Code & 7))
	return nil
}

func (e *encoder) emitGroup3(ops []Operand, group uint8) error {
	if len(ops) != 1 {
		return fmt.Errorf("group3 expects one operand")
	}
	w := operandWidth(ops[0])
	if w == W16 {
		e.buf.WriteByte(0x66)
	}
	if ops[0].Kind == RegisterOperand {
		rex, err := rexFor(w == W64, Register{Code: group, Width: w}, Register{}, ops[0].Reg, false)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(selectOpcode(w, 0xf6, 0xf7))
		e.buf.WriteByte(0xc0 | ((group & 7) << 3) | (ops[0].Reg.Code & 7))
		return nil
	}
	if ops[0].Kind == MemoryOperand {
		rex, modrm, sib, disp, err := e.modRM(group, ops[0].Mem, w == W64, Register{})
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(selectOpcode(w, 0xf6, 0xf7))
		e.buf.WriteByte(modrm)
		e.writeModRMTail(sib, disp, ops[0].Mem, 0)
		return nil
	}
	return fmt.Errorf("invalid group3 operand")
}

func (e *encoder) emitGroup3Immediate(dst Operand, group uint8, imm Immediate) error {
	w := operandWidth(dst)
	// Operand-size override selects an imm16, including RIP-relative fixup tails.
	trailing := 4
	if w == W8 {
		trailing = 1
	} else if w == W16 {
		trailing = 2
	}
	if w == W16 {
		e.buf.WriteByte(0x66)
	}
	if dst.Kind == RegisterOperand {
		rex, err := rexFor(w == W64, Register{Code: group, Width: w}, Register{}, dst.Reg, false)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(selectOpcode(w, 0xf6, 0xf7))
		e.buf.WriteByte(0xc0 | ((group & 7) << 3) | (dst.Reg.Code & 7))
	} else if dst.Kind == MemoryOperand {
		rex, modrm, sib, disp, err := e.modRM(group, dst.Mem, w == W64, Register{})
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(selectOpcode(w, 0xf6, 0xf7))
		e.buf.WriteByte(modrm)
		e.writeModRMTail(sib, disp, dst.Mem, trailing)
	} else {
		return fmt.Errorf("invalid group3 immediate destination")
	}
	if w == W8 {
		e.buf.WriteByte(byte(imm.Value))
	} else {
		if !fitsInt32(imm.Value) {
			return fmt.Errorf("group3 immediate requires signed 32-bit payload")
		}
		writeInt(&e.buf, imm.Value, trailing)
	}
	return nil
}

func (e *encoder) emitFF(ops []Operand, group uint8) error {
	if len(ops) != 1 {
		return fmt.Errorf("ff group expects one operand")
	}
	w := operandWidth(ops[0])
	if w == W16 {
		e.buf.WriteByte(0x66)
	}
	if ops[0].Kind == RegisterOperand {
		rex, err := rexFor(w == W64, Register{Code: group, Width: w}, Register{}, ops[0].Reg, false)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(0xff)
		e.buf.WriteByte(0xc0 | ((group & 7) << 3) | (ops[0].Reg.Code & 7))
		return nil
	}
	if ops[0].Kind == MemoryOperand {
		rex, modrm, sib, disp, err := e.modRM(group, ops[0].Mem, w == W64, Register{})
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(0xff)
		e.buf.WriteByte(modrm)
		e.writeModRMTail(sib, disp, ops[0].Mem, 0)
		return nil
	}
	return fmt.Errorf("invalid ff group operand")
}

func (e *encoder) emitShift(ops []Operand, group uint8) error {
	if len(ops) != 2 {
		return fmt.Errorf("shift expects two operands")
	}
	w := operandWidth(ops[0])
	if w == W16 {
		e.buf.WriteByte(0x66)
	}
	var opcode byte
	var immByte byte
	if ops[1].Kind == RegisterOperand && ops[1].Reg.Name == "cl" {
		opcode = selectOpcode(w, 0xd2, 0xd3)
	} else if ops[1].Kind == ImmediateOperand {
		if ops[1].Imm.Value == 1 {
			opcode = selectOpcode(w, 0xd0, 0xd1)
		} else {
			opcode = selectOpcode(w, 0xc0, 0xc1)
			immByte = byte(ops[1].Imm.Value)
		}
	} else {
		return fmt.Errorf("shift count must be CL or immediate")
	}
	if ops[0].Kind == RegisterOperand {
		rex, err := rexFor(w == W64, Register{Code: group, Width: w}, Register{}, ops[0].Reg, false)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(opcode)
		e.buf.WriteByte(0xc0 | ((group & 7) << 3) | (ops[0].Reg.Code & 7))
	} else if ops[0].Kind == MemoryOperand {
		rex, modrm, sib, disp, err := e.modRM(group, ops[0].Mem, w == W64, Register{})
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(opcode)
		e.buf.WriteByte(modrm)
		trailing := 0
		if opcode == 0xc0 || opcode == 0xc1 {
			trailing = 1
		}
		e.writeModRMTail(sib, disp, ops[0].Mem, trailing)
	} else {
		return fmt.Errorf("invalid shift target")
	}
	if opcode == 0xc0 || opcode == 0xc1 {
		e.buf.WriteByte(immByte)
	}
	return nil
}

func (e *encoder) emitPushPop(ops []Operand, base byte) error {
	if len(ops) != 1 || ops[0].Kind != RegisterOperand {
		return fmt.Errorf("push/pop supports register operands here")
	}
	r := ops[0].Reg
	if r.Width != W64 && r.Width != W16 {
		return fmt.Errorf("push/pop register width must be 16 or 64")
	}
	if r.Width == W16 {
		e.buf.WriteByte(0x66)
	}
	rex, err := rexFor(false, Register{}, Register{}, r, false)
	if err != nil {
		return err
	}
	e.writeREX(rex)
	e.buf.WriteByte(base + (r.Code & 7))
	return nil
}

func (e *encoder) emitCall(ops []Operand, section string, labels map[string]int) error {
	if len(ops) != 1 {
		return fmt.Errorf("call expects one operand")
	}
	if ops[0].Kind == LabelOperand || ops[0].Kind == SymbolOperand {
		return e.emitBranch(0xe8, 0, ops, section, labels, false)
	}
	if ops[0].Kind == RegisterOperand {
		rex, err := rexFor(false, Register{Code: 2, Width: W64}, Register{}, ops[0].Reg, false)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(0xff)
		e.buf.WriteByte(0xd0 | (ops[0].Reg.Code & 7))
		return nil
	}
	if ops[0].Kind == MemoryOperand {
		rex, modrm, sib, disp, err := e.modRM(2, ops[0].Mem, false, Register{})
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.WriteByte(0xff)
		e.buf.WriteByte(modrm)
		e.writeModRMTail(sib, disp, ops[0].Mem, 0)
		return nil
	}
	return fmt.Errorf("invalid call operand")
}

func (e *encoder) emitBranch(opcode byte, jcc byte, ops []Operand, section string, labels map[string]int, conditional bool) error {
	if len(ops) != 1 {
		return fmt.Errorf("branch expects one operand")
	}
	if conditional {
		e.buf.Write([]byte{0x0f, jcc})
	} else {
		e.buf.WriteByte(opcode)
	}
	off := e.buf.Len()
	target := ops[0].Label
	if ops[0].Kind == LabelOperand && labels != nil {
		if dest, ok := labels[target]; ok {
			rel := int64(dest - (e.buf.Len() + 4))
			if rel < -2147483648 || rel > 2147483647 {
				return fmt.Errorf("branch displacement overflow to %s", target)
			}
			writeInt(&e.buf, rel, 4)
			return nil
		}
		return fmt.Errorf("unresolved local label %q", target)
	}
	if ops[0].Kind != LabelOperand && ops[0].Kind != SymbolOperand {
		return fmt.Errorf("branch target must be label or symbol")
	}
	e.fixups = append(e.fixups, Fixup{Section: section, Offset: off, Kind: FixupRel32, Target: target, Addend: -4})
	writeInt(&e.buf, 0, 4)
	return nil
}

func (e *encoder) emitSetcc(cc byte, ops []Operand) error {
	if len(ops) != 1 {
		return fmt.Errorf("setcc expects one operand")
	}
	if ops[0].Kind == RegisterOperand {
		rex, err := rexFor(false, Register{}, Register{}, ops[0].Reg, false)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.Write([]byte{0x0f, cc})
		e.buf.WriteByte(0xc0 | (ops[0].Reg.Code & 7))
		return nil
	}
	if ops[0].Kind == MemoryOperand {
		rex, modrm, sib, disp, err := e.modRM(0, ops[0].Mem, false, Register{})
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.Write([]byte{0x0f, cc})
		e.buf.WriteByte(modrm)
		e.writeModRMTail(sib, disp, ops[0].Mem, 0)
		return nil
	}
	return fmt.Errorf("invalid setcc operand")
}

func (e *encoder) emitControlMove(gpr Operand, cr Operand, opcode byte) error {
	if gpr.Kind != RegisterOperand || cr.Kind != RegisterOperand || !cr.Reg.Control {
		return fmt.Errorf("control move requires gpr and control register")
	}
	rex, err := rexFor(false, cr.Reg, Register{}, gpr.Reg, false)
	if err != nil {
		return err
	}
	e.writeREX(rex)
	e.buf.Write([]byte{0x0f, opcode})
	e.buf.WriteByte(0xc0 | ((cr.Reg.Code & 7) << 3) | (gpr.Reg.Code & 7))
	return nil
}

func (e *encoder) emitSystemMem(ops []Operand, group uint8) error {
	if len(ops) != 1 || ops[0].Kind != MemoryOperand {
		return fmt.Errorf("system memory instruction requires memory operand")
	}
	rex, modrm, sib, disp, err := e.modRM(group, ops[0].Mem, false, Register{})
	if err != nil {
		return err
	}
	e.writeREX(rex)
	e.buf.Write([]byte{0x0f, 0x01, modrm})
	e.writeModRMTail(sib, disp, ops[0].Mem, 0)
	return nil
}

func (e *encoder) emitLTR(ops []Operand) error {
	if len(ops) != 1 {
		return fmt.Errorf("ltr expects one operand")
	}
	if ops[0].Kind == RegisterOperand && ops[0].Reg.Width != W16 {
		return fmt.Errorf("ltr register operand must be 16-bit")
	}
	if ops[0].Kind == RegisterOperand {
		e.buf.Write([]byte{0x0f, 0x00, 0xd8 | (ops[0].Reg.Code & 7)})
		return nil
	}
	if ops[0].Kind == MemoryOperand {
		rex, modrm, sib, disp, err := e.modRM(3, ops[0].Mem, false, Register{})
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.Write([]byte{0x0f, 0x00, modrm})
		e.writeModRMTail(sib, disp, ops[0].Mem, 0)
		return nil
	}
	return fmt.Errorf("invalid ltr operand")
}

func (e *encoder) emitIn(ops []Operand) error {
	if len(ops) != 2 || ops[1].Kind != RegisterOperand || strings.ToLower(ops[1].Reg.Name) != "dx" || ops[0].Kind != RegisterOperand {
		return fmt.Errorf("in supports accumulator, dx")
	}
	switch ops[0].Reg.Name {
	case "al":
		e.buf.WriteByte(0xec)
	case "ax":
		e.buf.Write([]byte{0x66, 0xed})
	case "eax":
		e.buf.WriteByte(0xed)
	default:
		return fmt.Errorf("invalid in accumulator")
	}
	return nil
}

func (e *encoder) emitOut(ops []Operand) error {
	if len(ops) != 2 || ops[0].Kind != RegisterOperand || strings.ToLower(ops[0].Reg.Name) != "dx" || ops[1].Kind != RegisterOperand {
		return fmt.Errorf("out supports dx, accumulator")
	}
	switch ops[1].Reg.Name {
	case "al":
		e.buf.WriteByte(0xee)
	case "ax":
		e.buf.Write([]byte{0x66, 0xef})
	case "eax":
		e.buf.WriteByte(0xef)
	default:
		return fmt.Errorf("invalid out accumulator")
	}
	return nil
}

func (e *encoder) emitCmpxchg(ops []Operand) error {
	if len(ops) != 2 || ops[1].Kind != RegisterOperand {
		return fmt.Errorf("cmpxchg expects r/m, reg")
	}
	src := ops[1].Reg
	if src.Width == W16 {
		e.buf.WriteByte(0x66)
	}
	if ops[0].Kind == RegisterOperand {
		rex, err := rexFor(src.Width == W64, src, Register{}, ops[0].Reg, false)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.Write([]byte{0x0f, 0xb1, 0xc0 | ((src.Code & 7) << 3) | (ops[0].Reg.Code & 7)})
		return nil
	}
	if ops[0].Kind == MemoryOperand {
		rex, modrm, sib, disp, err := e.modRM(src.Code, ops[0].Mem, src.Width == W64, src)
		if err != nil {
			return err
		}
		e.writeREX(rex)
		e.buf.Write([]byte{0x0f, 0xb1, modrm})
		e.writeModRMTail(sib, disp, ops[0].Mem, 0)
		return nil
	}
	return fmt.Errorf("invalid cmpxchg destination")
}

func (e *encoder) modRM(regField uint8, mem Memory, rexW bool, reg Register) (byte, byte, *byte, []byte, error) {
	if mem.RIPRelative {
		rex, err := rexFor(rexW, reg, Register{}, Register{}, false)
		if err != nil {
			return 0, 0, nil, nil, err
		}
		return rex, byte(((regField & 7) << 3) | 5), nil, int32Bytes(mem.Disp), nil
	}
	if !mem.HasBase {
		return 0, 0, nil, nil, fmt.Errorf("memory operand requires base or RIP-relative symbol")
	}
	base := mem.Base
	if base.Width != W64 {
		return 0, 0, nil, nil, fmt.Errorf("x86-64 memory base must be 64-bit")
	}
	var index Register
	if mem.HasIndex {
		index = mem.Index
		if index.Width != W64 {
			return 0, 0, nil, nil, fmt.Errorf("x86-64 memory index must be 64-bit")
		}
	}
	forceREX := false
	rex, err := rexFor(rexW, reg, index, base, forceREX)
	if err != nil {
		return 0, 0, nil, nil, err
	}
	needsSIB := mem.HasIndex || base.Code&7 == 4
	mod := byte(0)
	disp := []byte{}
	if mem.Disp == 0 && base.Code&7 != 5 {
		mod = 0
	} else if fitsInt8(int64(mem.Disp)) {
		mod = 1
		disp = []byte{byte(mem.Disp)}
	} else {
		mod = 2
		disp = int32Bytes(mem.Disp)
	}
	rm := base.Code & 7
	var sib *byte
	if needsSIB {
		rm = 4
		scaleBits, ok := scaleToBits(mem.Scale)
		if !ok {
			return 0, 0, nil, nil, fmt.Errorf("invalid SIB scale %d", mem.Scale)
		}
		indexBits := byte(4)
		if mem.HasIndex {
			indexBits = index.Code & 7
			if index.Code&7 == 4 {
				return 0, 0, nil, nil, fmt.Errorf("rsp/r12 cannot be used as SIB index")
			}
		}
		s := byte((scaleBits << 6) | (indexBits << 3) | (base.Code & 7))
		sib = &s
	}
	modrm := byte((mod << 6) | ((regField & 7) << 3) | rm)
	return rex, modrm, sib, disp, nil
}

func rexFor(w bool, reg Register, index Register, rm Register, force bool) (byte, error) {
	rex := byte(0x40)
	if w {
		rex |= 0x08
	}
	if reg.Code >= 8 {
		rex |= 0x04
	}
	if index.Code >= 8 {
		rex |= 0x02
	}
	if rm.Code >= 8 {
		rex |= 0x01
	}
	if reg.ForceREX8 || index.ForceREX8 || rm.ForceREX8 || force {
		// keep base REX
	} else if rex == 0x40 {
		rex = 0
	}
	if rex != 0 && (reg.High8 || index.High8 || rm.High8) {
		return 0, fmt.Errorf("high 8-bit registers cannot be encoded with REX")
	}
	return rex, nil
}

func (e *encoder) writeREX(rex byte) {
	if rex != 0 {
		e.buf.WriteByte(rex)
	}
}

func (e *encoder) writeModRMTail(sib *byte, disp []byte, mem Memory, trailingBytes int) {
	if sib != nil {
		e.buf.WriteByte(*sib)
	}
	if mem.RIPRelative && mem.Symbol != "" {
		off := e.buf.Len()
		e.fixups = append(e.fixups, Fixup{Section: e.section, Offset: off, Kind: FixupRel32, Target: mem.Symbol, Addend: int64(mem.Disp) - int64(4+trailingBytes)})
		writeInt(&e.buf, 0, 4)
		return
	}
	e.buf.Write(disp)
}

func selectOpcode(width Width, op8 byte, opOther byte) byte {
	if width == W8 {
		return op8
	}
	return opOther
}

func operandWidth(op Operand) Width {
	switch op.Kind {
	case RegisterOperand:
		return op.Reg.Width
	case MemoryOperand:
		return op.Mem.Width
	case ImmediateOperand:
		return op.Imm.Width
	default:
		return 0
	}
}

func widthBytes(width Width) int {
	switch width {
	case W8:
		return 1
	case W16:
		return 2
	case W32:
		return 4
	case W64:
		return 8
	default:
		return 0
	}
}

func writeInt(buf *bytes.Buffer, value int64, size int) {
	var tmp [8]byte
	switch size {
	case 1:
		buf.WriteByte(byte(value))
	case 2:
		binary.LittleEndian.PutUint16(tmp[:2], uint16(value))
		buf.Write(tmp[:2])
	case 4:
		binary.LittleEndian.PutUint32(tmp[:4], uint32(value))
		buf.Write(tmp[:4])
	case 8:
		binary.LittleEndian.PutUint64(tmp[:8], uint64(value))
		buf.Write(tmp[:8])
	}
}

func int32Bytes(v int32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(v))
	return b[:]
}

func fitsInt8(v int64) bool {
	return v >= -128 && v <= 127
}

func fitsInt32(v int64) bool {
	return v >= -2147483648 && v <= 2147483647
}

func scaleToBits(scale int) (byte, bool) {
	switch scale {
	case 0, 1:
		return 0, true
	case 2:
		return 1, true
	case 4:
		return 2, true
	case 8:
		return 3, true
	default:
		return 0, false
	}
}
