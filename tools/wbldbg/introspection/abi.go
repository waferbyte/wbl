package introspection

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const (
	SectionName               = ".wbldbg"
	Version                   = 1
	HeaderFlagContextRegistry = 1 << 0

	headerSize      = 96
	moduleRecSize   = 32
	variableRecSize = 64
	functionRecSize = 64
	bindingRecSize  = 64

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

type Payload struct {
	Header    Header
	Modules   []ModuleRecord
	Variables []VariableRecord
	Functions []FunctionRecord
	Bindings  []BindingRecord
	Strings   []byte

	functionByCore map[string]FunctionRecord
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

func Parse(raw []byte) (*Payload, error) {
	if len(raw) < headerSize {
		return nil, fmt.Errorf("truncated debug introspection header")
	}
	if !bytes.Equal(raw[:8], magic[:]) {
		return nil, fmt.Errorf("bad debug introspection magic")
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
	if h.Version != Version || h.HeaderSize != headerSize || h.WordBytes != 8 || h.Endian != 1 {
		return nil, fmt.Errorf("unsupported debug introspection ABI")
	}
	if h.ModuleRecordSize != moduleRecSize || h.VariableRecordSize != variableRecSize || h.FunctionRecordSize != functionRecSize || h.BindingRecordSize != bindingRecSize {
		return nil, fmt.Errorf("unsupported debug introspection record sizes")
	}
	strs, err := table(raw, h.StringOffset, h.StringSize)
	if err != nil {
		return nil, fmt.Errorf("string table: %w", err)
	}
	if len(strs) == 0 || strs[0] != 0 {
		return nil, fmt.Errorf("string table must start with NUL")
	}
	modRaw, err := table(raw, h.ModuleOffset, h.ModuleCount*h.ModuleRecordSize)
	if err != nil {
		return nil, fmt.Errorf("module table: %w", err)
	}
	varRaw, err := table(raw, h.VariableOffset, h.VariableCount*h.VariableRecordSize)
	if err != nil {
		return nil, fmt.Errorf("variable table: %w", err)
	}
	fnRaw, err := table(raw, h.FunctionOffset, h.FunctionCount*h.FunctionRecordSize)
	if err != nil {
		return nil, fmt.Errorf("function table: %w", err)
	}
	bindRaw, err := table(raw, h.BindingOffset, h.BindingCount*h.BindingRecordSize)
	if err != nil {
		return nil, fmt.Errorf("binding table: %w", err)
	}
	p := &Payload{Header: h, Strings: append([]byte(nil), strs...), functionByCore: map[string]FunctionRecord{}}
	for i := uint32(0); i < h.ModuleCount; i++ {
		off := int(i * moduleRecSize)
		rec := ModuleRecord{ID: u64(modRaw, off), ModuleIDString: u32(modRaw, off+8), SourcePathString: u32(modRaw, off+12), SourceSHAString: u32(modRaw, off+16), Flags: u32(modRaw, off+20)}
		if rec.ID == 0 {
			return nil, fmt.Errorf("module %d has zero ID", i)
		}
		if err := p.checkStrings(rec.ModuleIDString, rec.SourcePathString, rec.SourceSHAString); err != nil {
			return nil, fmt.Errorf("module %d: %w", i, err)
		}
		p.Modules = append(p.Modules, rec)
	}
	seenVar := map[uint64]bool{}
	for i := uint32(0); i < h.VariableCount; i++ {
		off := int(i * variableRecSize)
		rec := VariableRecord{ID: u64(varRaw, off), ModuleID: u64(varRaw, off+8), NameString: u32(varRaw, off+16), SourceNameString: u32(varRaw, off+20), CoreIDString: u32(varRaw, off+24), Flags: u32(varRaw, off+28), DefinitionStart: u32(varRaw, off+32), DefinitionEnd: u32(varRaw, off+36), DefinitionLine: u32(varRaw, off+40), DefinitionColumn: u32(varRaw, off+44), DisplayID: u32(varRaw, off+48), DescriptorLocator: u32(varRaw, off+52), Reserved0: u32(varRaw, off+56), Reserved1: u32(varRaw, off+60)}
		if rec.ID == 0 || seenVar[rec.ID] {
			return nil, fmt.Errorf("duplicate or zero variable ID %d", rec.ID)
		}
		seenVar[rec.ID] = true
		if rec.DescriptorLocator != DescriptorLocatorDisplayRegistry {
			return nil, fmt.Errorf("variable %d unsupported descriptor locator %d", rec.ID, rec.DescriptorLocator)
		}
		if err := p.checkStrings(rec.NameString, rec.SourceNameString, rec.CoreIDString); err != nil {
			return nil, fmt.Errorf("variable %d: %w", i, err)
		}
		p.Variables = append(p.Variables, rec)
	}
	seenFn := map[uint64]bool{}
	for i := uint32(0); i < h.FunctionCount; i++ {
		off := int(i * functionRecSize)
		rec := FunctionRecord{ID: u64(fnRaw, off), ModuleID: u64(fnRaw, off+8), CoreIDString: u32(fnRaw, off+16), NameString: u32(fnRaw, off+20), CallKind: u32(fnRaw, off+24), Flags: u32(fnRaw, off+28), BindingStart: u32(fnRaw, off+32), BindingCount: u32(fnRaw, off+36), DefinitionStart: u32(fnRaw, off+40), DefinitionEnd: u32(fnRaw, off+44), DefinitionLine: u32(fnRaw, off+48), DefinitionColumn: u32(fnRaw, off+52), Reserved0: u32(fnRaw, off+56), Reserved1: u32(fnRaw, off+60)}
		if rec.ID == 0 || seenFn[rec.ID] {
			return nil, fmt.Errorf("duplicate or zero function ID %d", rec.ID)
		}
		seenFn[rec.ID] = true
		if rec.BindingStart > h.BindingCount || rec.BindingCount > h.BindingCount-rec.BindingStart {
			return nil, fmt.Errorf("function %d binding range overflow", rec.ID)
		}
		if err := p.checkStrings(rec.CoreIDString, rec.NameString); err != nil {
			return nil, fmt.Errorf("function %d: %w", i, err)
		}
		p.Functions = append(p.Functions, rec)
		p.functionByCore[p.String(rec.CoreIDString)] = rec
	}
	for i := uint32(0); i < h.BindingCount; i++ {
		off := int(i * bindingRecSize)
		rec := BindingRecord{ID: u64(bindRaw, off), FunctionID: u64(bindRaw, off+8), CoreIDString: u32(bindRaw, off+16), NameString: u32(bindRaw, off+20), Flags: u32(bindRaw, off+24), ParamIndex: u32(bindRaw, off+28), ResultIndex: u32(bindRaw, off+32), FrameBase: u32(bindRaw, off+36), FrameOffset: int32(u32(bindRaw, off+40)), DefinitionStart: u32(bindRaw, off+44), DefinitionEnd: u32(bindRaw, off+48), DefinitionLine: u32(bindRaw, off+52), DefinitionColumn: u32(bindRaw, off+56), Reserved0: u32(bindRaw, off+60)}
		if rec.ID == 0 || rec.FrameBase != FrameBaseRBP {
			return nil, fmt.Errorf("binding %d has invalid ID or frame base", i)
		}
		if err := p.checkStrings(rec.CoreIDString, rec.NameString); err != nil {
			return nil, fmt.Errorf("binding %d: %w", i, err)
		}
		p.Bindings = append(p.Bindings, rec)
	}
	return p, nil
}

func (p *Payload) String(offset uint32) string {
	if int(offset) >= len(p.Strings) {
		return ""
	}
	end := int(offset)
	for end < len(p.Strings) && p.Strings[end] != 0 {
		end++
	}
	return string(p.Strings[offset:end])
}

func (p *Payload) FunctionByCoreID(id string) (FunctionRecord, bool) {
	if p.functionByCore == nil {
		p.functionByCore = map[string]FunctionRecord{}
		for _, fn := range p.Functions {
			p.functionByCore[p.String(fn.CoreIDString)] = fn
		}
	}
	fn, ok := p.functionByCore[id]
	return fn, ok
}

func (p *Payload) BindingsFor(fn FunctionRecord) []BindingRecord {
	start := int(fn.BindingStart)
	end := start + int(fn.BindingCount)
	if start < 0 || end > len(p.Bindings) || start > end {
		return nil
	}
	return append([]BindingRecord(nil), p.Bindings[start:end]...)
}

func (p *Payload) checkStrings(offsets ...uint32) error {
	for _, off := range offsets {
		if int(off) >= len(p.Strings) {
			return fmt.Errorf("string offset %d outside table", off)
		}
		if bytes.IndexByte(p.Strings[off:], 0) < 0 {
			return fmt.Errorf("string offset %d is unterminated", off)
		}
	}
	return nil
}

func table(raw []byte, off uint32, size uint32) ([]byte, error) {
	end := uint64(off) + uint64(size)
	if end > uint64(len(raw)) || end < uint64(off) {
		return nil, fmt.Errorf("table outside payload")
	}
	return raw[off:end], nil
}

func u16(raw []byte, off int) uint16 { return binary.LittleEndian.Uint16(raw[off:]) }
func u32(raw []byte, off int) uint32 { return binary.LittleEndian.Uint32(raw[off:]) }
func u64(raw []byte, off int) uint64 { return binary.LittleEndian.Uint64(raw[off:]) }
