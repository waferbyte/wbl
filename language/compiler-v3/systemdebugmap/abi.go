// Package systemdebugmap implements the WBL System Debug Mapping ABI V1.
//
// The ABI is compiler/debugger infrastructure. It is not part of Waferbyte
// Language semantics.
package systemdebugmap

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"

	core "waferbyte/wbl/compiler-v3/ir"
	"waferbyte/wbl/compiler-v3/target/x86_64/artifact"
	"waferbyte/wbl/compiler-v3/target/x86_64/machine"
)

const (
	Identity = "wbl-system-debug-map-v1"

	SectionName = ".wblrdv"
	Version     = 1

	HeaderSize        = 256
	SectionRecordSize = 64

	WordBytes = 8
	EndianLE  = 1

	StateEmpty        = 0
	StateInitializing = 1
	StateReady        = 2
	StateConsumed     = 3

	TargetUEFI         = 1
	TargetFreestanding = 2

	TrapLocatorNone          = 0
	TrapLocatorPE32PlusRVA   = 1
	TrapLocatorSectionOffset = 2

	LabelHeader                      = "wblrdv_header"
	LabelState                       = "wblrdv_state"
	LabelDebugImageID                = "wblrdv_debug_image_id"
	LabelRuntimeImageBase            = "wblrdv_runtime_image_base"
	LabelRuntimeRegistryBaseLocator  = "wblrdv_runtime_registry_base_locator"
	LabelRuntimeRegistryCountLocator = "wblrdv_runtime_registry_count_locator"
	LabelLoadGeneration              = "wblrdv_load_generation"
	LabelRuntimeTrapAddress          = "wblrdv_runtime_trap_address"
	LabelTrap                        = "wblrdv_trap"
)

const (
	offMagic                       = 0
	offVersion                     = 8
	offHeaderSize                  = 10
	offWordBytes                   = 12
	offEndian                      = 14
	offState                       = 16
	offTargetKind                  = 20
	offFlags                       = 24
	offSectionRecordSize           = 28
	offSectionRecordOffset         = 32
	offSectionRecordCount          = 36
	offDebugImageID                = 40
	offTrapLocatorKind             = 72
	offTrapSectionIndex            = 76
	offTrapStaticOffset            = 80
	offRendezvousSectionIndex      = 88
	offRegistryLocatorKind         = 92
	offRegistryBaseStatic          = 96
	offRegistryCountStatic         = 104
	offRuntimeImageBase            = 112
	offRuntimeRegistryBaseLocator  = 120
	offRuntimeRegistryCountLocator = 128
	offLoadGeneration              = 136
	offRuntimeTrapAddress          = 144
	offRegistryBaseSectionIndex    = 152
	offRegistryCountSectionIndex   = 156
	offValidationFlags             = 160
	offReserved                    = 168

	recIndex       = 0
	recFlags       = 4
	recName        = 8
	recStaticBase  = 24
	recStaticSize  = 32
	recRuntimeBase = 40
	recRuntimeSize = 48
	recReserved    = 56
)

var magic = [8]byte{'W', 'B', 'L', 'R', 'D', 'V', '1', 0}

type Header struct {
	Version                     uint16
	HeaderSize                  uint16
	WordBytes                   uint16
	Endian                      uint16
	State                       uint32
	TargetKind                  uint32
	Flags                       uint32
	SectionRecordSize           uint32
	SectionRecordOffset         uint32
	SectionRecordCount          uint32
	DebugImageID                [32]byte
	TrapLocatorKind             uint32
	TrapSectionIndex            uint32
	TrapStaticOffset            uint64
	RendezvousSectionIndex      uint32
	RegistryLocatorKind         uint32
	RegistryBaseStatic          uint64
	RegistryCountStatic         uint64
	RuntimeImageBase            uint64
	RuntimeRegistryBaseLocator  uint64
	RuntimeRegistryCountLocator uint64
	LoadGeneration              uint64
	RuntimeTrapAddress          uint64
	RegistryBaseSectionIndex    uint32
	RegistryCountSectionIndex   uint32
	ValidationFlags             uint64
}

type SectionRecord struct {
	Index       uint32
	Flags       uint32
	Name        string
	StaticBase  uint64
	StaticSize  uint64
	RuntimeBase uint64
	RuntimeSize uint64
}

type Payload struct {
	Header   Header
	Sections []SectionRecord
}

func DebugImageID(program *core.Program, target string, profile string) ([32]byte, error) {
	type identity struct {
		Identity string        `json:"identity"`
		Version  int           `json:"version"`
		Target   string        `json:"target"`
		Profile  string        `json:"profile"`
		Program  *core.Program `json:"program"`
	}
	raw, err := json.Marshal(identity{Identity: Identity, Version: Version, Target: target, Profile: profile, Program: program})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

func AppendSection(program machine.Program, imageID [32]byte, targetKind uint32) machine.Program {
	payload := initialPayload(imageID, targetKind)
	items := fieldsToItems(payload)
	program.Globals = append(program.Globals, LabelHeader, LabelState, LabelDebugImageID)
	program.Sections = append(program.Sections, machine.Section{Name: SectionName, Alignment: 8, Items: items})
	return program
}

func initialPayload(imageID [32]byte, targetKind uint32) []field {
	sectionCount := uint32(4)
	trapKind := uint32(TrapLocatorSectionOffset)
	if targetKind == TargetUEFI {
		trapKind = TrapLocatorPE32PlusRVA
	}
	return []field{
		{LabelHeader, magic[:]},
		{"", u16(Version)},
		{"", u16(HeaderSize)},
		{"", u16(WordBytes)},
		{"", u16(EndianLE)},
		{LabelState, u32(StateEmpty)},
		{"", u32(targetKind)},
		{"", u32(0)},
		{"", u32(SectionRecordSize)},
		{"", u32(HeaderSize)},
		{"", u32(sectionCount)},
		{LabelDebugImageID, imageID[:]},
		{"", u32(trapKind)},
		{"", u32(0)},
		{"", u64(0)},
		{"", u32(0)},
		{"", u32(trapKind)},
		{"", u64(0)},
		{"", u64(0)},
		{LabelRuntimeImageBase, u64(0)},
		{LabelRuntimeRegistryBaseLocator, u64(0)},
		{LabelRuntimeRegistryCountLocator, u64(0)},
		{LabelLoadGeneration, u64(0)},
		{LabelRuntimeTrapAddress, u64(0)},
		{"", u32(0)},
		{"", u32(0)},
		{"", u64(0)},
		{"", make([]byte, HeaderSize-offReserved)},
		{"", emptySectionRecord(1, ".text")},
		{"", emptySectionRecord(2, ".data")},
		{"", emptySectionRecord(3, ".bss")},
		{"", emptySectionRecord(4, SectionName)},
	}
}

type field struct {
	label string
	data  []byte
}

func fieldsToItems(fields []field) []machine.Item {
	items := make([]machine.Item, 0, len(fields))
	for _, f := range fields {
		items = append(items, machine.Item{Label: f.label, Data: append([]byte(nil), f.data...), DataUnit: 1})
	}
	return items
}

func emptySectionRecord(index uint32, name string) []byte {
	buf := make([]byte, SectionRecordSize)
	binary.LittleEndian.PutUint32(buf[recIndex:], index)
	nameBytes := []byte(name)
	if len(nameBytes) > 15 {
		nameBytes = nameBytes[:15]
	}
	copy(buf[recName:recName+16], nameBytes)
	return buf
}

func Parse(raw []byte) (*Payload, error) {
	if len(raw) < HeaderSize {
		return nil, fmt.Errorf("truncated system debug mapping header")
	}
	if !bytes.Equal(raw[offMagic:offMagic+8], magic[:]) {
		return nil, fmt.Errorf("bad system debug mapping magic")
	}
	h := Header{
		Version:                     le16(raw, offVersion),
		HeaderSize:                  le16(raw, offHeaderSize),
		WordBytes:                   le16(raw, offWordBytes),
		Endian:                      le16(raw, offEndian),
		State:                       le32(raw, offState),
		TargetKind:                  le32(raw, offTargetKind),
		Flags:                       le32(raw, offFlags),
		SectionRecordSize:           le32(raw, offSectionRecordSize),
		SectionRecordOffset:         le32(raw, offSectionRecordOffset),
		SectionRecordCount:          le32(raw, offSectionRecordCount),
		TrapLocatorKind:             le32(raw, offTrapLocatorKind),
		TrapSectionIndex:            le32(raw, offTrapSectionIndex),
		TrapStaticOffset:            le64(raw, offTrapStaticOffset),
		RendezvousSectionIndex:      le32(raw, offRendezvousSectionIndex),
		RegistryLocatorKind:         le32(raw, offRegistryLocatorKind),
		RegistryBaseStatic:          le64(raw, offRegistryBaseStatic),
		RegistryCountStatic:         le64(raw, offRegistryCountStatic),
		RuntimeImageBase:            le64(raw, offRuntimeImageBase),
		RuntimeRegistryBaseLocator:  le64(raw, offRuntimeRegistryBaseLocator),
		RuntimeRegistryCountLocator: le64(raw, offRuntimeRegistryCountLocator),
		LoadGeneration:              le64(raw, offLoadGeneration),
		RuntimeTrapAddress:          le64(raw, offRuntimeTrapAddress),
		RegistryBaseSectionIndex:    le32(raw, offRegistryBaseSectionIndex),
		RegistryCountSectionIndex:   le32(raw, offRegistryCountSectionIndex),
		ValidationFlags:             le64(raw, offValidationFlags),
	}
	copy(h.DebugImageID[:], raw[offDebugImageID:offDebugImageID+32])
	if h.Version != Version || h.HeaderSize != HeaderSize || h.WordBytes != WordBytes || h.Endian != EndianLE {
		return nil, fmt.Errorf("unsupported system debug mapping ABI")
	}
	if h.TargetKind != TargetUEFI && h.TargetKind != TargetFreestanding {
		return nil, fmt.Errorf("unsupported system debug target kind %d", h.TargetKind)
	}
	if h.State != StateEmpty && h.State != StateInitializing && h.State != StateReady && h.State != StateConsumed {
		return nil, fmt.Errorf("invalid system debug state %d", h.State)
	}
	if h.SectionRecordSize != SectionRecordSize {
		return nil, fmt.Errorf("unsupported section record size %d", h.SectionRecordSize)
	}
	if h.SectionRecordCount == 0 || h.SectionRecordCount > 4096 {
		return nil, fmt.Errorf("invalid section record count %d", h.SectionRecordCount)
	}
	recordBytes, err := artifact.CheckedMul(uint64(h.SectionRecordCount), uint64(h.SectionRecordSize))
	if err != nil {
		return nil, fmt.Errorf("section record table overflow: %w", err)
	}
	recordsBytes, err := table(raw, uint64(h.SectionRecordOffset), recordBytes)
	if err != nil {
		return nil, fmt.Errorf("section records: %w", err)
	}
	payload := &Payload{Header: h}
	seen := map[uint32]bool{}
	for i := uint32(0); i < h.SectionRecordCount; i++ {
		recRaw := recordsBytes[i*SectionRecordSize : (i+1)*SectionRecordSize]
		name := string(bytes.TrimRight(recRaw[recName:recName+16], "\x00"))
		rec := SectionRecord{
			Index:       le32(recRaw, recIndex),
			Flags:       le32(recRaw, recFlags),
			Name:        name,
			StaticBase:  le64(recRaw, recStaticBase),
			StaticSize:  le64(recRaw, recStaticSize),
			RuntimeBase: le64(recRaw, recRuntimeBase),
			RuntimeSize: le64(recRaw, recRuntimeSize),
		}
		if rec.Index == 0 || seen[rec.Index] {
			return nil, fmt.Errorf("duplicate or zero section index %d", rec.Index)
		}
		seen[rec.Index] = true
		if rec.Name == "" {
			return nil, fmt.Errorf("section record %d has empty name", i)
		}
		payload.Sections = append(payload.Sections, rec)
	}
	return payload, nil
}

func FinalizePESectionBytes(sectionBytes map[string][]byte, symbols map[string]artifact.Symbol, placements []artifact.SectionPlacement, imageBase uint64) error {
	bytes := sectionBytes[SectionName]
	if len(bytes) == 0 {
		return nil
	}
	placementByName := map[string]artifact.SectionPlacement{}
	for _, p := range placements {
		placementByName[p.Name] = p
	}
	return finalize(bytes, symbols, placementByName, imageBase, true)
}

func FinalizeSectionOffsetBytes(sectionBytes map[string][]byte, symbols map[string]artifact.Symbol, placements []artifact.SectionPlacement) error {
	bytes := sectionBytes[SectionName]
	if len(bytes) == 0 {
		return nil
	}
	placementByName := map[string]artifact.SectionPlacement{}
	for _, p := range placements {
		placementByName[p.Name] = p
	}
	return finalize(bytes, symbols, placementByName, 0, false)
}

func FinalizeEncodedSectionOffsets(program *machine.EncodedProgram) error {
	sections := make([]artifact.SectionPlacement, 0, len(program.Sections))
	for i, section := range program.Sections {
		sections = append(sections, artifact.SectionPlacement{
			Name:     section.Name,
			Bytes:    section.Bytes,
			BSSSize:  section.BSSSize,
			Align:    artifact.DefaultSectionAlign(section),
			Index:    i + 1,
			FileSize: uint64(len(section.Bytes)),
			VirtSize: sectionVirtualSize(section),
		})
	}
	symbols, err := artifact.BuildSymbols(*program, sections)
	if err != nil {
		return err
	}
	sectionBytes := map[string][]byte{}
	for i, section := range program.Sections {
		if section.Name == SectionName {
			sectionBytes[SectionName] = program.Sections[i].Bytes
		}
	}
	if err := FinalizeSectionOffsetBytes(sectionBytes, symbols, sections); err != nil {
		return err
	}
	return nil
}

func finalize(bytes []byte, symbols map[string]artifact.Symbol, placements map[string]artifact.SectionPlacement, imageBase uint64, peRVA bool) error {
	payload, err := Parse(bytes)
	if err != nil {
		return err
	}
	isUEFI := payload.Header.TargetKind == TargetUEFI
	if isUEFI != peRVA {
		return fmt.Errorf("system debug target/address model mismatch")
	}
	trapSym, trap, err := symbolStatic(symbols, LabelTrap, imageBase, peRVA)
	if err != nil {
		return err
	}
	regBaseSym, regBase, err := symbolStatic(symbols, "wbl_display_registry_base", imageBase, peRVA)
	if err != nil {
		return err
	}
	regCountSym, regCount, err := symbolStatic(symbols, "wbl_display_registry_count", imageBase, peRVA)
	if err != nil {
		return err
	}
	trapSectionIndex, err := requireSectionIndex(payload.Sections, trapSym.Section)
	if err != nil {
		return err
	}
	regBaseSectionIndex, err := requireSectionIndex(payload.Sections, regBaseSym.Section)
	if err != nil {
		return err
	}
	regCountSectionIndex, err := requireSectionIndex(payload.Sections, regCountSym.Section)
	if err != nil {
		return err
	}
	rdvSectionIndex := 0
	if rdv, ok := symbols[LabelHeader]; ok {
		rdvSectionIndex, err = requireSectionIndex(payload.Sections, rdv.Section)
		if err != nil {
			return err
		}
	}
	put32(bytes, offTrapSectionIndex, uint32(trapSectionIndex))
	put64(bytes, offTrapStaticOffset, trap)
	put32(bytes, offRegistryBaseSectionIndex, uint32(regBaseSectionIndex))
	put64(bytes, offRegistryBaseStatic, regBase)
	put32(bytes, offRegistryCountSectionIndex, uint32(regCountSectionIndex))
	put64(bytes, offRegistryCountStatic, regCount)
	for i, rec := range payload.Sections {
		p, ok := placements[rec.Name]
		if !ok {
			continue
		}
		base := p.Addr
		if peRVA {
			if base < imageBase {
				return fmt.Errorf("section %s below image base", rec.Name)
			}
			base -= imageBase
		}
		off := int(payload.Header.SectionRecordOffset) + i*SectionRecordSize
		put32(bytes, off+recIndex, uint32(i+1))
		put64(bytes, off+recStaticBase, base)
		put64(bytes, off+recStaticSize, p.VirtSize)
	}
	put32(bytes, offRendezvousSectionIndex, uint32(rdvSectionIndex))
	return nil
}

func requireSectionIndex(records []SectionRecord, name string) (int, error) {
	for _, rec := range records {
		if rec.Name == name {
			return int(rec.Index), nil
		}
	}
	return 0, fmt.Errorf("section %s is not represented in system debug mapping", name)
}

func symbolStatic(symbols map[string]artifact.Symbol, name string, imageBase uint64, peRVA bool) (artifact.Symbol, uint64, error) {
	sym, ok := symbols[name]
	if !ok || !sym.Defined {
		return artifact.Symbol{}, 0, fmt.Errorf("system debug symbol %s unavailable", name)
	}
	if peRVA {
		if sym.Addr < imageBase {
			return artifact.Symbol{}, 0, fmt.Errorf("symbol %s below image base", name)
		}
		return sym, sym.Addr - imageBase, nil
	}
	return sym, sym.Offset, nil
}

func ValidateReady(raw []byte, imageID [32]byte) (*Payload, error) {
	payload, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	if payload.Header.State != StateReady {
		return nil, fmt.Errorf("system debug rendezvous is not READY")
	}
	if payload.Header.DebugImageID != imageID {
		return nil, fmt.Errorf("system debug image ID mismatch")
	}
	return payload, nil
}

func PopulateSyntheticFreestanding(raw []byte, imageID [32]byte, bases map[string]uint64, registryBase uint64, registryCount uint64, trap uint64) ([]byte, error) {
	out := append([]byte(nil), raw...)
	payload, err := Parse(out)
	if err != nil {
		return nil, err
	}
	if payload.Header.TargetKind != TargetFreestanding {
		return nil, fmt.Errorf("not a freestanding rendezvous payload")
	}
	if payload.Header.DebugImageID != imageID {
		return nil, fmt.Errorf("debug image ID mismatch")
	}
	for i, rec := range payload.Sections {
		base, ok := bases[rec.Name]
		if !ok {
			continue
		}
		off := int(payload.Header.SectionRecordOffset) + i*SectionRecordSize
		put64(out, off+recRuntimeBase, base)
		put64(out, off+recRuntimeSize, rec.StaticSize)
	}
	put64(out, offRuntimeRegistryBaseLocator, registryBase)
	put64(out, offRuntimeRegistryCountLocator, registryCount)
	put64(out, offRuntimeTrapAddress, trap)
	put64(out, offLoadGeneration, 1)
	put32(out, offState, StateReady)
	return out, nil
}

func table(raw []byte, off uint64, size uint64) ([]byte, error) {
	if off > uint64(len(raw)) || size > uint64(len(raw))-off {
		return nil, fmt.Errorf("offset/size outside payload")
	}
	return raw[off : off+size], nil
}

func sectionVirtualSize(section machine.EncodedSection) uint64 {
	if section.BSSSize > 0 && len(section.Bytes) == 0 {
		return section.BSSSize
	}
	return uint64(len(section.Bytes))
}

func u16(v uint16) []byte {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	return b[:]
}

func u32(v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return b[:]
}

func u64(v uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return b[:]
}

func le16(raw []byte, off int) uint16 { return binary.LittleEndian.Uint16(raw[off:]) }
func le32(raw []byte, off int) uint32 { return binary.LittleEndian.Uint32(raw[off:]) }
func le64(raw []byte, off int) uint64 { return binary.LittleEndian.Uint64(raw[off:]) }

func put32(raw []byte, off int, v uint32) { binary.LittleEndian.PutUint32(raw[off:], v) }
func put64(raw []byte, off int, v uint64) { binary.LittleEndian.PutUint64(raw[off:], v) }
