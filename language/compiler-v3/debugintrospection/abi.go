// Package debugintrospection implements the WBL Debug Introspection ABI V1
// binary payload emitted into debug-capable artifacts.
package debugintrospection

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	core "waferbyte/wbl/compiler-v3/ir"
	"waferbyte/wbl/compiler-v3/target/x86_64"
	"waferbyte/wbl/compiler-v3/target/x86_64/machine"
)

const (
	SectionName               = ".wbldbg"
	Schema                    = "wbl-debug-introspection-v1"
	Version                   = 1
	HeaderFlagContextRegistry = 1 << 0

	HeaderSize      = 96
	ModuleRecSize   = 32
	VariableRecSize = 64
	FunctionRecSize = 64
	BindingRecSize  = 64

	AddressModelELF64Virtual  = 1
	AddressModelSectionOffset = 2
	AddressModelPE32PlusRVA   = 3

	EndianLittle = 1
	WordSize64   = 8

	FrameBaseRBP = 1

	VariableFlagDynamic       = 1 << 0
	VariableFlagFixed         = 1 << 1
	VariableFlagTemporary     = 1 << 2
	VariableFlagHidden        = 1 << 3
	VariableFlagEnvironment   = 1 << 4
	VariableFlagCompiler      = 1 << 5
	VariableFlagOrdinary      = 1 << 6
	VariableFlagSourceVisible = 1 << 7

	FunctionKindGet = 1
	FunctionKindSet = 2

	BindingFlagInput  = 1 << 0
	BindingFlagResult = 1 << 1
	BindingFlagLocal  = 1 << 2

	DescriptorLocatorDisplayRegistry = 1
)

var magic = [8]byte{'W', 'B', 'L', 'D', 'B', 'G', '1', 0}

type Options struct {
	Target       string
	Profile      string
	AddressModel string
}

type Payload struct {
	Header      Header
	Modules     []ModuleRecord
	Variables   []VariableRecord
	Functions   []FunctionRecord
	Bindings    []BindingRecord
	StringTable []byte
}

type Header struct {
	Version            uint16
	HeaderSize         uint16
	WordBytes          uint16
	Endian             uint16
	Flags              uint32
	AddressModel       uint32
	ModuleOffset       uint32
	ModuleCount        uint32
	VariableOffset     uint32
	VariableCount      uint32
	FunctionOffset     uint32
	FunctionCount      uint32
	BindingOffset      uint32
	BindingCount       uint32
	StringOffset       uint32
	StringSize         uint32
	ModuleRecordSize   uint32
	VariableRecordSize uint32
	FunctionRecordSize uint32
	BindingRecordSize  uint32
	DescriptorBytes    uint32
	DisplayRecordBytes uint32
}

type ModuleRecord struct {
	ID               uint64
	ModuleIDString   uint32
	SourcePathString uint32
	SourceSHAString  uint32
	Flags            uint32
}

type VariableRecord struct {
	ID                uint64
	ModuleID          uint64
	NameString        uint32
	SourceNameString  uint32
	CoreIDString      uint32
	Flags             uint32
	DefinitionStart   uint32
	DefinitionEnd     uint32
	DefinitionLine    uint32
	DefinitionColumn  uint32
	DisplayID         uint32
	DescriptorLocator uint32
	Reserved0         uint32
	Reserved1         uint32
}

type FunctionRecord struct {
	ID               uint64
	ModuleID         uint64
	CoreIDString     uint32
	NameString       uint32
	CallKind         uint32
	Flags            uint32
	BindingStart     uint32
	BindingCount     uint32
	DefinitionStart  uint32
	DefinitionEnd    uint32
	DefinitionLine   uint32
	DefinitionColumn uint32
	Reserved0        uint32
	Reserved1        uint32
}

type BindingRecord struct {
	ID               uint64
	FunctionID       uint64
	CoreIDString     uint32
	NameString       uint32
	Flags            uint32
	ParamIndex       uint32
	ResultIndex      uint32
	FrameBase        uint32
	FrameOffset      int32
	DefinitionStart  uint32
	DefinitionEnd    uint32
	DefinitionLine   uint32
	DefinitionColumn uint32
	Reserved0        uint32
}

func AppendSection(program machine.Program, coreProgram *core.Program, options Options) (machine.Program, error) {
	payload, err := Build(coreProgram, options)
	if err != nil {
		return machine.Program{}, err
	}
	program.Sections = append(program.Sections, machine.Section{
		Name:      SectionName,
		Alignment: 8,
		Items:     []machine.Item{{Data: payload}},
	})
	return program, nil
}

func Build(program *core.Program, options Options) ([]byte, error) {
	p, err := BuildPayload(program, options)
	if err != nil {
		return nil, err
	}
	raw, err := Encode(p)
	if err != nil {
		return nil, err
	}
	if _, err := Parse(raw); err != nil {
		return nil, fmt.Errorf("verify debug introspection payload: %w", err)
	}
	return raw, nil
}

func BuildPayload(program *core.Program, options Options) (Payload, error) {
	if program == nil {
		return Payload{}, fmt.Errorf("nil core program")
	}
	addressModel, err := addressModelID(options.AddressModel)
	if err != nil {
		return Payload{}, err
	}
	strings := stringTableBuilder{index: map[string]uint32{"": 0}, buf: []byte{0}}
	modIDs := map[string]uint64{}
	modules := make([]ModuleRecord, 0, len(program.Modules))
	for i, module := range program.Modules {
		id := uint64(i + 1)
		modIDs[module.ID] = id
		modules = append(modules, ModuleRecord{
			ID:               id,
			ModuleIDString:   strings.add(module.ID),
			SourcePathString: strings.add(module.Path),
			SourceSHAString:  strings.add(module.SourceSHA256),
		})
	}

	var variables []VariableRecord
	displayID := uint32(1)
	for _, module := range program.Modules {
		moduleID := modIDs[module.ID]
		for _, variable := range module.Variables {
			flags := variableFlags(variable)
			variables = append(variables, VariableRecord{
				ID:                uint64(displayID),
				ModuleID:          moduleID,
				NameString:        strings.add(displayName(variable)),
				SourceNameString:  strings.add(variable.SourceName),
				CoreIDString:      strings.add(variable.ID),
				Flags:             flags,
				DefinitionStart:   u32pos(variable.Span.Start.Offset),
				DefinitionEnd:     u32pos(variable.Span.End.Offset),
				DefinitionLine:    u32pos(variable.Span.Start.Line),
				DefinitionColumn:  u32pos(variable.Span.Start.Column),
				DisplayID:         displayID,
				DescriptorLocator: DescriptorLocatorDisplayRegistry,
			})
			displayID++
		}
	}
	if options.Target == "x86_64-uefi" {
		variables = append(variables,
			environmentRecord(900001, "imageHandle", &strings),
			environmentRecord(900002, "systemTable", &strings),
			environmentRecord(900003, "entryStatus", &strings),
		)
	}

	var functions []FunctionRecord
	var bindings []BindingRecord
	for i, fn := range program.Functions {
		functionID := uint64(i + 1)
		start := uint32(len(bindings))
		layout := x86_64.CollectFunctionFrameLayout(fn)
		function := FunctionRecord{
			ID:               functionID,
			ModuleID:         modIDs[fn.ModuleID],
			CoreIDString:     strings.add(fn.ID),
			NameString:       strings.add(fn.Name),
			CallKind:         callKindID(fn.CallKind),
			BindingStart:     start,
			DefinitionStart:  u32pos(fn.Span.Start.Offset),
			DefinitionEnd:    u32pos(fn.Span.End.Offset),
			DefinitionLine:   u32pos(fn.Span.Start.Line),
			DefinitionColumn: u32pos(fn.Span.Start.Column),
		}
		for _, binding := range fn.Bindings {
			// The native frame contains every input slot, then every result slot.
			// A shared input/result formal has one descriptor identity and uses its
			// input slot; unique-binding order is not the frame slot order.
			slot := binding.ParamIndex
			if !binding.Input {
				slot = len(fn.InputIDs) + binding.ResultIndex
			}
			bindings = append(bindings, BindingRecord{
				ID:               uint64(len(bindings) + 1),
				FunctionID:       functionID,
				CoreIDString:     strings.add(binding.ID),
				NameString:       strings.add(binding.Name),
				Flags:            bindingFlags(binding),
				ParamIndex:       indexOrMax(binding.ParamIndex, binding.Input),
				ResultIndex:      indexOrMax(binding.ResultIndex, binding.Return),
				FrameBase:        FrameBaseRBP,
				FrameOffset:      int32(24 + slot*8),
				DefinitionStart:  u32pos(binding.Span.Start.Offset),
				DefinitionEnd:    u32pos(binding.Span.End.Offset),
				DefinitionLine:   u32pos(binding.Span.Start.Line),
				DefinitionColumn: u32pos(binding.Span.Start.Column),
			})
		}
		for _, local := range fn.Locals {
			if !sourceVisibleLocal(local) {
				continue
			}
			slot, ok := layout.LocalSlots[local.ID]
			if !ok || len(slot.DescOffsets) == 0 {
				continue
			}
			bindings = append(bindings, BindingRecord{
				ID:               uint64(len(bindings) + 1),
				FunctionID:       functionID,
				CoreIDString:     strings.add(local.ID),
				NameString:       strings.add(displayName(local)),
				Flags:            BindingFlagLocal,
				ParamIndex:       ^uint32(0),
				ResultIndex:      ^uint32(0),
				FrameBase:        FrameBaseRBP,
				FrameOffset:      -int32(slot.DescOffsets[0]),
				DefinitionStart:  u32pos(local.Span.Start.Offset),
				DefinitionEnd:    u32pos(local.Span.End.Offset),
				DefinitionLine:   u32pos(local.Span.Start.Line),
				DefinitionColumn: u32pos(local.Span.Start.Column),
			})
		}
		function.BindingCount = uint32(len(bindings)) - start
		functions = append(functions, function)
	}

	return Payload{
		Header: Header{
			Version:            Version,
			HeaderSize:         HeaderSize,
			Flags:              HeaderFlagContextRegistry,
			WordBytes:          WordSize64,
			Endian:             EndianLittle,
			AddressModel:       addressModel,
			ModuleRecordSize:   ModuleRecSize,
			VariableRecordSize: VariableRecSize,
			FunctionRecordSize: FunctionRecSize,
			BindingRecordSize:  BindingRecSize,
			DescriptorBytes:    x86_64.DescriptorSizeBytes,
			DisplayRecordBytes: x86_64.DisplayRecordBytes,
		},
		Modules:     modules,
		Variables:   variables,
		Functions:   functions,
		Bindings:    bindings,
		StringTable: append([]byte(nil), strings.buf...),
	}, nil
}

func Encode(payload Payload) ([]byte, error) {
	stringTable := payload.StringTable
	if len(stringTable) == 0 {
		stringTable = []byte{0}
	}
	h := payload.Header
	h.ModuleOffset = HeaderSize
	h.ModuleCount = uint32(len(payload.Modules))
	h.VariableOffset = h.ModuleOffset + h.ModuleCount*ModuleRecSize
	h.VariableCount = uint32(len(payload.Variables))
	h.FunctionOffset = h.VariableOffset + h.VariableCount*VariableRecSize
	h.FunctionCount = uint32(len(payload.Functions))
	h.BindingOffset = h.FunctionOffset + h.FunctionCount*FunctionRecSize
	h.BindingCount = uint32(len(payload.Bindings))
	h.StringOffset = h.BindingOffset + h.BindingCount*BindingRecSize
	h.StringSize = uint32(len(stringTable))
	if h.Version != Version || h.HeaderSize != HeaderSize || h.WordBytes != WordSize64 || h.Endian != EndianLittle {
		return nil, fmt.Errorf("invalid debug introspection header constants")
	}
	var out bytes.Buffer
	out.Write(magic[:])
	writeU16(&out, h.Version)
	writeU16(&out, h.HeaderSize)
	writeU16(&out, h.WordBytes)
	writeU16(&out, h.Endian)
	writeU32(&out, h.Flags)
	writeU32(&out, h.AddressModel)
	writeU32(&out, h.ModuleOffset)
	writeU32(&out, h.ModuleCount)
	writeU32(&out, h.VariableOffset)
	writeU32(&out, h.VariableCount)
	writeU32(&out, h.FunctionOffset)
	writeU32(&out, h.FunctionCount)
	writeU32(&out, h.BindingOffset)
	writeU32(&out, h.BindingCount)
	writeU32(&out, h.StringOffset)
	writeU32(&out, h.StringSize)
	writeU32(&out, h.ModuleRecordSize)
	writeU32(&out, h.VariableRecordSize)
	writeU32(&out, h.FunctionRecordSize)
	writeU32(&out, h.BindingRecordSize)
	writeU32(&out, h.DescriptorBytes)
	writeU32(&out, h.DisplayRecordBytes)
	for out.Len() < HeaderSize {
		out.WriteByte(0)
	}
	for _, rec := range payload.Modules {
		writeU64(&out, rec.ID)
		writeU32(&out, rec.ModuleIDString)
		writeU32(&out, rec.SourcePathString)
		writeU32(&out, rec.SourceSHAString)
		writeU32(&out, rec.Flags)
		writeU32(&out, 0)
		writeU32(&out, 0)
	}
	for _, rec := range payload.Variables {
		writeU64(&out, rec.ID)
		writeU64(&out, rec.ModuleID)
		writeU32(&out, rec.NameString)
		writeU32(&out, rec.SourceNameString)
		writeU32(&out, rec.CoreIDString)
		writeU32(&out, rec.Flags)
		writeU32(&out, rec.DefinitionStart)
		writeU32(&out, rec.DefinitionEnd)
		writeU32(&out, rec.DefinitionLine)
		writeU32(&out, rec.DefinitionColumn)
		writeU32(&out, rec.DisplayID)
		writeU32(&out, rec.DescriptorLocator)
		writeU32(&out, rec.Reserved0)
		writeU32(&out, rec.Reserved1)
	}
	for _, rec := range payload.Functions {
		writeU64(&out, rec.ID)
		writeU64(&out, rec.ModuleID)
		writeU32(&out, rec.CoreIDString)
		writeU32(&out, rec.NameString)
		writeU32(&out, rec.CallKind)
		writeU32(&out, rec.Flags)
		writeU32(&out, rec.BindingStart)
		writeU32(&out, rec.BindingCount)
		writeU32(&out, rec.DefinitionStart)
		writeU32(&out, rec.DefinitionEnd)
		writeU32(&out, rec.DefinitionLine)
		writeU32(&out, rec.DefinitionColumn)
		writeU32(&out, rec.Reserved0)
		writeU32(&out, rec.Reserved1)
	}
	for _, rec := range payload.Bindings {
		writeU64(&out, rec.ID)
		writeU64(&out, rec.FunctionID)
		writeU32(&out, rec.CoreIDString)
		writeU32(&out, rec.NameString)
		writeU32(&out, rec.Flags)
		writeU32(&out, rec.ParamIndex)
		writeU32(&out, rec.ResultIndex)
		writeU32(&out, rec.FrameBase)
		writeI32(&out, rec.FrameOffset)
		writeU32(&out, rec.DefinitionStart)
		writeU32(&out, rec.DefinitionEnd)
		writeU32(&out, rec.DefinitionLine)
		writeU32(&out, rec.DefinitionColumn)
		writeU32(&out, rec.Reserved0)
	}
	out.Write(stringTable)
	return out.Bytes(), nil
}

func Parse(raw []byte) (Payload, error) {
	if len(raw) < HeaderSize {
		return Payload{}, fmt.Errorf("truncated debug introspection header")
	}
	if !bytes.Equal(raw[:8], magic[:]) {
		return Payload{}, fmt.Errorf("bad debug introspection magic")
	}
	h := Header{
		Version:            u16(raw, 8),
		HeaderSize:         u16(raw, 10),
		WordBytes:          u16(raw, 12),
		Endian:             u16(raw, 14),
		Flags:              u32(raw, 16),
		AddressModel:       u32(raw, 20),
		ModuleOffset:       u32(raw, 24),
		ModuleCount:        u32(raw, 28),
		VariableOffset:     u32(raw, 32),
		VariableCount:      u32(raw, 36),
		FunctionOffset:     u32(raw, 40),
		FunctionCount:      u32(raw, 44),
		BindingOffset:      u32(raw, 48),
		BindingCount:       u32(raw, 52),
		StringOffset:       u32(raw, 56),
		StringSize:         u32(raw, 60),
		ModuleRecordSize:   u32(raw, 64),
		VariableRecordSize: u32(raw, 68),
		FunctionRecordSize: u32(raw, 72),
		BindingRecordSize:  u32(raw, 76),
		DescriptorBytes:    u32(raw, 80),
		DisplayRecordBytes: u32(raw, 84),
	}
	if h.Version != Version || h.HeaderSize != HeaderSize || h.WordBytes != WordSize64 || h.Endian != EndianLittle {
		return Payload{}, fmt.Errorf("unsupported debug introspection header")
	}
	if h.ModuleRecordSize != ModuleRecSize || h.VariableRecordSize != VariableRecSize || h.FunctionRecordSize != FunctionRecSize || h.BindingRecordSize != BindingRecSize {
		return Payload{}, fmt.Errorf("unsupported debug introspection record size")
	}
	if h.DescriptorBytes != x86_64.DescriptorSizeBytes || h.DisplayRecordBytes != x86_64.DisplayRecordBytes {
		return Payload{}, fmt.Errorf("unsupported debug introspection runtime layout")
	}
	strBytes, err := table(raw, h.StringOffset, h.StringSize)
	if err != nil {
		return Payload{}, fmt.Errorf("string table: %w", err)
	}
	if len(strBytes) == 0 || strBytes[0] != 0 {
		return Payload{}, fmt.Errorf("string table must start with NUL")
	}
	modRaw, err := table(raw, h.ModuleOffset, h.ModuleCount*h.ModuleRecordSize)
	if err != nil {
		return Payload{}, fmt.Errorf("module table: %w", err)
	}
	varRaw, err := table(raw, h.VariableOffset, h.VariableCount*h.VariableRecordSize)
	if err != nil {
		return Payload{}, fmt.Errorf("variable table: %w", err)
	}
	fnRaw, err := table(raw, h.FunctionOffset, h.FunctionCount*h.FunctionRecordSize)
	if err != nil {
		return Payload{}, fmt.Errorf("function table: %w", err)
	}
	bindRaw, err := table(raw, h.BindingOffset, h.BindingCount*h.BindingRecordSize)
	if err != nil {
		return Payload{}, fmt.Errorf("binding table: %w", err)
	}

	modules := make([]ModuleRecord, h.ModuleCount)
	for i := range modules {
		off := i * ModuleRecSize
		modules[i] = ModuleRecord{ID: u64(modRaw, off), ModuleIDString: u32(modRaw, off+8), SourcePathString: u32(modRaw, off+12), SourceSHAString: u32(modRaw, off+16), Flags: u32(modRaw, off+20)}
		if err := checkStringOffsets(strBytes, modules[i].ModuleIDString, modules[i].SourcePathString, modules[i].SourceSHAString); err != nil {
			return Payload{}, fmt.Errorf("module %d: %w", i, err)
		}
	}
	variables := make([]VariableRecord, h.VariableCount)
	seenVariable := map[uint64]bool{}
	for i := range variables {
		off := i * VariableRecSize
		rec := VariableRecord{
			ID:                u64(varRaw, off),
			ModuleID:          u64(varRaw, off+8),
			NameString:        u32(varRaw, off+16),
			SourceNameString:  u32(varRaw, off+20),
			CoreIDString:      u32(varRaw, off+24),
			Flags:             u32(varRaw, off+28),
			DefinitionStart:   u32(varRaw, off+32),
			DefinitionEnd:     u32(varRaw, off+36),
			DefinitionLine:    u32(varRaw, off+40),
			DefinitionColumn:  u32(varRaw, off+44),
			DisplayID:         u32(varRaw, off+48),
			DescriptorLocator: u32(varRaw, off+52),
			Reserved0:         u32(varRaw, off+56),
			Reserved1:         u32(varRaw, off+60),
		}
		if rec.ID == 0 || seenVariable[rec.ID] {
			return Payload{}, fmt.Errorf("duplicate or zero variable ID %d", rec.ID)
		}
		seenVariable[rec.ID] = true
		if rec.DescriptorLocator != DescriptorLocatorDisplayRegistry {
			return Payload{}, fmt.Errorf("variable %d has unsupported descriptor locator %d", rec.ID, rec.DescriptorLocator)
		}
		if err := checkStringOffsets(strBytes, rec.NameString, rec.SourceNameString, rec.CoreIDString); err != nil {
			return Payload{}, fmt.Errorf("variable %d: %w", i, err)
		}
		variables[i] = rec
	}
	functions := make([]FunctionRecord, h.FunctionCount)
	seenFunction := map[uint64]bool{}
	for i := range functions {
		off := i * FunctionRecSize
		rec := FunctionRecord{
			ID:               u64(fnRaw, off),
			ModuleID:         u64(fnRaw, off+8),
			CoreIDString:     u32(fnRaw, off+16),
			NameString:       u32(fnRaw, off+20),
			CallKind:         u32(fnRaw, off+24),
			Flags:            u32(fnRaw, off+28),
			BindingStart:     u32(fnRaw, off+32),
			BindingCount:     u32(fnRaw, off+36),
			DefinitionStart:  u32(fnRaw, off+40),
			DefinitionEnd:    u32(fnRaw, off+44),
			DefinitionLine:   u32(fnRaw, off+48),
			DefinitionColumn: u32(fnRaw, off+52),
			Reserved0:        u32(fnRaw, off+56),
			Reserved1:        u32(fnRaw, off+60),
		}
		if rec.ID == 0 || seenFunction[rec.ID] {
			return Payload{}, fmt.Errorf("duplicate or zero function ID %d", rec.ID)
		}
		seenFunction[rec.ID] = true
		if rec.BindingStart > h.BindingCount || rec.BindingCount > h.BindingCount-rec.BindingStart {
			return Payload{}, fmt.Errorf("function %d binding range overflow", rec.ID)
		}
		if err := checkStringOffsets(strBytes, rec.CoreIDString, rec.NameString); err != nil {
			return Payload{}, fmt.Errorf("function %d: %w", i, err)
		}
		functions[i] = rec
	}
	bindings := make([]BindingRecord, h.BindingCount)
	for i := range bindings {
		off := i * BindingRecSize
		rec := BindingRecord{
			ID:               u64(bindRaw, off),
			FunctionID:       u64(bindRaw, off+8),
			CoreIDString:     u32(bindRaw, off+16),
			NameString:       u32(bindRaw, off+20),
			Flags:            u32(bindRaw, off+24),
			ParamIndex:       u32(bindRaw, off+28),
			ResultIndex:      u32(bindRaw, off+32),
			FrameBase:        u32(bindRaw, off+36),
			FrameOffset:      int32(u32(bindRaw, off+40)),
			DefinitionStart:  u32(bindRaw, off+44),
			DefinitionEnd:    u32(bindRaw, off+48),
			DefinitionLine:   u32(bindRaw, off+52),
			DefinitionColumn: u32(bindRaw, off+56),
			Reserved0:        u32(bindRaw, off+60),
		}
		if rec.ID == 0 || rec.FrameBase != FrameBaseRBP {
			return Payload{}, fmt.Errorf("binding %d has invalid ID or frame base", i)
		}
		if err := checkStringOffsets(strBytes, rec.CoreIDString, rec.NameString); err != nil {
			return Payload{}, fmt.Errorf("binding %d: %w", i, err)
		}
		bindings[i] = rec
	}
	return Payload{Header: h, Modules: modules, Variables: variables, Functions: functions, Bindings: bindings, StringTable: append([]byte(nil), strBytes...)}, nil
}

func addressModelID(model string) (uint32, error) {
	switch model {
	case "elf64-virtual-address":
		return AddressModelELF64Virtual, nil
	case "section-offset":
		return AddressModelSectionOffset, nil
	case "pe32plus-rva":
		return AddressModelPE32PlusRVA, nil
	default:
		return 0, fmt.Errorf("unsupported debug introspection address model %q", model)
	}
}

func variableFlags(variable *core.Variable) uint32 {
	flags := uint32(VariableFlagOrdinary)
	if variable.ProgrammerVisible {
		flags |= VariableFlagSourceVisible
	}
	if variable.VariableKind == "hidden-literal" {
		flags &^= VariableFlagOrdinary
		flags |= VariableFlagHidden | VariableFlagCompiler
	}
	if variable.Storage != nil {
		if variable.Storage.Dynamic {
			flags |= VariableFlagDynamic
		} else {
			flags |= VariableFlagFixed
		}
	}
	return flags
}

func environmentRecord(id uint64, name string, strings *stringTableBuilder) VariableRecord {
	return VariableRecord{
		ID:                id,
		ModuleID:          0,
		NameString:        strings.add(name),
		SourceNameString:  strings.add(name),
		CoreIDString:      strings.add("environment." + name),
		Flags:             VariableFlagEnvironment | VariableFlagCompiler,
		DisplayID:         uint32(id),
		DescriptorLocator: DescriptorLocatorDisplayRegistry,
	}
}

func displayName(variable *core.Variable) string {
	if variable.SourceName != "" {
		return variable.SourceName
	}
	if variable.Name != "" {
		return variable.Name
	}
	if variable.HiddenLiteralDecimal != "" {
		return variable.HiddenLiteralDecimal
	}
	return variable.ID
}

func callKindID(kind string) uint32 {
	switch strings.ToLower(kind) {
	case "get":
		return FunctionKindGet
	case "set":
		return FunctionKindSet
	default:
		return 0
	}
}

func bindingFlags(binding *core.Binding) uint32 {
	var flags uint32
	if binding.Input {
		flags |= BindingFlagInput
	}
	if binding.Return {
		flags |= BindingFlagResult
	}
	return flags
}

func sourceVisibleLocal(variable *core.Variable) bool {
	return variable != nil && variable.ProgrammerVisible && variable.VariableKind == "local"
}

func indexOrMax(value int, active bool) uint32 {
	if !active || value < 0 {
		return ^uint32(0)
	}
	return uint32(value)
}

func u32pos(value int) uint32 {
	if value <= 0 {
		return 0
	}
	return uint32(value)
}

type stringTableBuilder struct {
	index map[string]uint32
	buf   []byte
}

func (b *stringTableBuilder) add(value string) uint32 {
	if off, ok := b.index[value]; ok {
		return off
	}
	off := uint32(len(b.buf))
	b.index[value] = off
	b.buf = append(b.buf, []byte(value)...)
	b.buf = append(b.buf, 0)
	return off
}

func (b *stringTableBuilder) values() []string {
	values := make([]string, 0, len(b.index))
	for value := range b.index {
		values = append(values, value)
	}
	sort.Strings(values)
	return values
}

func table(raw []byte, off uint32, size uint32) ([]byte, error) {
	end := uint64(off) + uint64(size)
	if end > uint64(len(raw)) || end < uint64(off) {
		return nil, fmt.Errorf("table outside payload")
	}
	return raw[off:end], nil
}

func checkStringOffsets(strs []byte, offsets ...uint32) error {
	for _, off := range offsets {
		if int(off) >= len(strs) {
			return fmt.Errorf("string offset %d outside table", off)
		}
		if bytes.IndexByte(strs[off:], 0) < 0 {
			return fmt.Errorf("string offset %d is unterminated", off)
		}
	}
	return nil
}

func decodeStrings(strs []byte) []string {
	var out []string
	for start := 0; start < len(strs); {
		end := start
		for end < len(strs) && strs[end] != 0 {
			end++
		}
		out = append(out, string(strs[start:end]))
		start = end + 1
	}
	return out
}

func writeU16(out *bytes.Buffer, value uint16) { _ = binary.Write(out, binary.LittleEndian, value) }
func writeU32(out *bytes.Buffer, value uint32) { _ = binary.Write(out, binary.LittleEndian, value) }
func writeI32(out *bytes.Buffer, value int32)  { _ = binary.Write(out, binary.LittleEndian, value) }
func writeU64(out *bytes.Buffer, value uint64) { _ = binary.Write(out, binary.LittleEndian, value) }
func u16(raw []byte, off int) uint16           { return binary.LittleEndian.Uint16(raw[off:]) }
func u32(raw []byte, off int) uint32           { return binary.LittleEndian.Uint32(raw[off:]) }
func u64(raw []byte, off int) uint64           { return binary.LittleEndian.Uint64(raw[off:]) }
