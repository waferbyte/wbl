package coff

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"waferbyte/wbl/compiler-v3/systemdebugmap"
	"waferbyte/wbl/compiler-v3/target/x86_64/artifact"
	"waferbyte/wbl/compiler-v3/target/x86_64/machine"
)

const (
	imageFileMachineAMD64 = 0x8664

	imageScnCntCode              = 0x00000020
	imageScnCntInitializedData   = 0x00000040
	imageScnCntUninitializedData = 0x00000080
	imageScnAlign16Bytes         = 0x00500000
	imageScnAlign8Bytes          = 0x00400000
	imageScnMemExecute           = 0x20000000
	imageScnMemRead              = 0x40000000
	imageScnMemWrite             = 0x80000000
	imageSymClassExternal        = 2
	imageSymClassStatic          = 3
	imageRelAMD64Addr64          = 0x0001
	imageRelAMD64Addr32          = 0x0002
	imageRelAMD64Rel32           = 0x0004
)

type section struct {
	name       string
	bytes      []byte
	bssSize    uint64
	rawOffset  uint32
	relocOff   uint32
	relocs     []relocation
	character  uint32
	sectionNum int16
}

type relocation struct {
	offset uint32
	symbol string
	typ    uint16
	addend int64
}

type symbol struct {
	name     string
	value    uint32
	section  int16
	class    uint8
	external bool
}

func WriteRelocatable(program machine.EncodedProgram) ([]byte, error) {
	sections, err := coffSections(program)
	if err != nil {
		return nil, err
	}
	symbols, symIndex, err := coffSymbols(program, sections)
	if err != nil {
		return nil, err
	}
	if err := assignRelocations(program, sections, symIndex); err != nil {
		return nil, err
	}

	sectionCount := len(sections)
	if sectionCount > 0xffff {
		return nil, fmt.Errorf("too many COFF sections")
	}
	headerSize, err := checkedCOFFUint32(uint64(20)+uint64(sectionCount)*40, "COFF header size")
	if err != nil {
		return nil, err
	}
	fileOffset := headerSize
	for i := range sections {
		if len(sections[i].bytes) > 0 {
			sections[i].rawOffset = fileOffset
			fileOffset, err = checkedCOFFAdd(fileOffset, uint64(len(sections[i].bytes)), "COFF section data")
			if err != nil {
				return nil, err
			}
		}
	}
	for i := range sections {
		if len(sections[i].relocs) > 0 {
			sections[i].relocOff = fileOffset
			relocBytes, err := artifact.CheckedMul(uint64(len(sections[i].relocs)), 10)
			if err != nil {
				return nil, fmt.Errorf("COFF relocation table overflow: %w", err)
			}
			fileOffset, err = checkedCOFFAdd(fileOffset, relocBytes, "COFF relocation table")
			if err != nil {
				return nil, err
			}
		}
	}
	symbolTableOffset := fileOffset
	if len(symbols) > 0xffffffff {
		return nil, fmt.Errorf("too many COFF symbols")
	}
	strtab := coffStringTable{}
	symtab, err := encodeSymbols(symbols, &strtab)
	if err != nil {
		return nil, err
	}
	fileOffset, err = checkedCOFFAdd(fileOffset, uint64(len(symtab)), "COFF symbol table")
	if err != nil {
		return nil, err
	}
	strtabBytes, err := strtab.bytes()
	if err != nil {
		return nil, err
	}
	fileOffset, err = checkedCOFFAdd(fileOffset, uint64(len(strtabBytes)), "COFF string table")
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	binary.Write(&out, binary.LittleEndian, uint16(imageFileMachineAMD64))
	binary.Write(&out, binary.LittleEndian, uint16(sectionCount))
	binary.Write(&out, binary.LittleEndian, uint32(0))
	binary.Write(&out, binary.LittleEndian, symbolTableOffset)
	binary.Write(&out, binary.LittleEndian, uint32(len(symbols)))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	binary.Write(&out, binary.LittleEndian, uint16(0))
	for _, section := range sections {
		writeSectionHeader(&out, section)
	}
	for _, section := range sections {
		if len(section.bytes) == 0 {
			continue
		}
		padTo(&out, uint64(section.rawOffset))
		out.Write(section.bytes)
	}
	for _, section := range sections {
		if len(section.relocs) == 0 {
			continue
		}
		padTo(&out, uint64(section.relocOff))
		for _, rel := range section.relocs {
			idx, ok := symIndex[rel.symbol]
			if !ok {
				return nil, fmt.Errorf("missing relocation symbol %s", rel.symbol)
			}
			binary.Write(&out, binary.LittleEndian, rel.offset)
			binary.Write(&out, binary.LittleEndian, uint32(idx))
			binary.Write(&out, binary.LittleEndian, rel.typ)
		}
	}
	padTo(&out, uint64(symbolTableOffset))
	out.Write(symtab)
	out.Write(strtabBytes)
	_ = fileOffset
	return out.Bytes(), nil
}

func coffSections(program machine.EncodedProgram) ([]section, error) {
	out := make([]section, 0, len(program.Sections))
	for i, encoded := range program.Sections {
		if i >= 32767 {
			return nil, fmt.Errorf("too many COFF sections")
		}
		out = append(out, section{
			name:       coffSectionName(encoded.Name),
			bytes:      append([]byte(nil), encoded.Bytes...),
			bssSize:    encoded.BSSSize,
			character:  sectionCharacteristics(encoded),
			sectionNum: int16(i + 1),
		})
	}
	return out, nil
}

func coffSymbols(program machine.EncodedProgram, sections []section) ([]symbol, map[string]int, error) {
	sectionNumByName := map[string]int16{}
	for i, encoded := range program.Sections {
		sectionNumByName[encoded.Name] = sections[i].sectionNum
	}
	defined := map[string]machine.SymbolInfo{}
	for _, sym := range program.Symbols {
		if _, exists := defined[sym.Name]; exists {
			return nil, nil, fmt.Errorf("duplicate symbol %q", sym.Name)
		}
		defined[sym.Name] = sym
	}
	needed := map[string]bool{}
	for _, fixup := range program.Fixups {
		needed[fixup.Target] = true
	}
	var names []string
	for name := range defined {
		names = append(names, name)
	}
	for name := range needed {
		if _, ok := defined[name]; !ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]symbol, 0, len(names))
	index := map[string]int{}
	for _, name := range names {
		info, ok := defined[name]
		s := symbol{name: name, class: imageSymClassExternal, external: true}
		if ok {
			section, ok := sectionNumByName[info.Section]
			if !ok {
				return nil, nil, fmt.Errorf("symbol %s references missing section %s", name, info.Section)
			}
			if info.Offset < 0 {
				return nil, nil, fmt.Errorf("negative symbol offset for %s", name)
			}
			if uint64(info.Offset) > 0xffffffff {
				return nil, nil, fmt.Errorf("COFF symbol offset overflow for %s", name)
			}
			s.value = uint32(info.Offset)
			s.section = section
			if !info.Global {
				s.class = imageSymClassStatic
				s.external = false
			}
		}
		index[name] = len(out)
		out = append(out, s)
	}
	return out, index, nil
}

func assignRelocations(program machine.EncodedProgram, sections []section, symIndex map[string]int) error {
	sectionByName := map[string]int{}
	for i, encoded := range program.Sections {
		sectionByName[encoded.Name] = i
	}
	for _, fixup := range program.Fixups {
		i, ok := sectionByName[fixup.Section]
		if !ok {
			return fmt.Errorf("fixup references missing section %s", fixup.Section)
		}
		if _, ok := symIndex[fixup.Target]; !ok {
			return fmt.Errorf("fixup references missing symbol %s", fixup.Target)
		}
		var typ uint16
		switch fixup.Kind {
		case machine.FixupRel32:
			typ = imageRelAMD64Rel32
			if err := writeRelocationAddend(sections[i].bytes, fixup, fixup.Addend+4); err != nil {
				return err
			}
		case machine.FixupAbs64:
			typ = imageRelAMD64Addr64
		case machine.FixupAbs32:
			typ = imageRelAMD64Addr32
		default:
			return fmt.Errorf("unknown fixup kind %s", fixup.Kind)
		}
		if fixup.Offset < 0 || uint64(fixup.Offset) > 0xffffffff {
			return fmt.Errorf("COFF fixup offset overflow")
		}
		sections[i].relocs = append(sections[i].relocs, relocation{offset: uint32(fixup.Offset), symbol: fixup.Target, typ: typ, addend: fixup.Addend})
	}
	for _, section := range sections {
		if len(section.relocs) > 0xffff {
			return fmt.Errorf("too many COFF relocations in section %s", section.name)
		}
	}
	return nil
}

func writeRelocationAddend(section []byte, fixup machine.Fixup, value int64) error {
	if fixup.Offset < 0 || fixup.Offset+4 > len(section) {
		return fmt.Errorf("fixup at %s+%d outside section", fixup.Section, fixup.Offset)
	}
	if value < -2147483648 || value > 2147483647 {
		return fmt.Errorf("relocation addend overflow for %s", fixup.Target)
	}
	binary.LittleEndian.PutUint32(section[fixup.Offset:], uint32(int32(value)))
	return nil
}

func writeSectionHeader(out *bytes.Buffer, section section) {
	_ = writeCOFFName(out, section.name, nil)
	binary.Write(out, binary.LittleEndian, uint32(section.bssSize))
	binary.Write(out, binary.LittleEndian, uint32(0))
	binary.Write(out, binary.LittleEndian, uint32(len(section.bytes)))
	binary.Write(out, binary.LittleEndian, section.rawOffset)
	binary.Write(out, binary.LittleEndian, section.relocOff)
	binary.Write(out, binary.LittleEndian, uint32(0))
	binary.Write(out, binary.LittleEndian, uint16(len(section.relocs)))
	binary.Write(out, binary.LittleEndian, uint16(0))
	binary.Write(out, binary.LittleEndian, section.character)
}

func encodeSymbols(symbols []symbol, strtab *coffStringTable) ([]byte, error) {
	var out bytes.Buffer
	for _, sym := range symbols {
		if err := writeCOFFName(&out, sym.name, strtab); err != nil {
			return nil, err
		}
		binary.Write(&out, binary.LittleEndian, sym.value)
		binary.Write(&out, binary.LittleEndian, sym.section)
		binary.Write(&out, binary.LittleEndian, uint16(0))
		out.WriteByte(sym.class)
		out.WriteByte(0)
	}
	return out.Bytes(), nil
}

func writeCOFFName(out *bytes.Buffer, name string, strtab *coffStringTable) error {
	raw := []byte(name)
	if len(raw) <= 8 {
		out.Write(raw)
		for i := len(raw); i < 8; i++ {
			out.WriteByte(0)
		}
		return nil
	}
	binary.Write(out, binary.LittleEndian, uint32(0))
	off := uint32(0)
	if strtab != nil {
		var err error
		off, err = strtab.add(name)
		if err != nil {
			return err
		}
	}
	binary.Write(out, binary.LittleEndian, off)
	return nil
}

func sectionCharacteristics(section machine.EncodedSection) uint32 {
	align := uint32(imageScnAlign8Bytes)
	if artifact.DefaultSectionAlign(section) >= 16 {
		align = imageScnAlign16Bytes
	}
	switch section.Name {
	case ".text":
		return imageScnCntCode | imageScnMemExecute | imageScnMemRead | align
	case ".bss":
		return imageScnCntUninitializedData | imageScnMemRead | imageScnMemWrite | align
	case ".wbldbg":
		return imageScnCntInitializedData | imageScnMemRead | align
	case systemdebugmap.SectionName:
		return imageScnCntInitializedData | imageScnMemRead | imageScnMemWrite | align
	default:
		return imageScnCntInitializedData | imageScnMemRead | imageScnMemWrite | align
	}
}

func coffSectionName(name string) string {
	if name == ".rodata" {
		return ".rdata"
	}
	return name
}

func padTo(out *bytes.Buffer, off uint64) {
	for uint64(out.Len()) < off {
		out.WriteByte(0)
	}
}

type coffStringTable struct {
	data []byte
	seen map[string]uint32
}

func (s *coffStringTable) add(value string) (uint32, error) {
	if s.seen == nil {
		s.seen = map[string]uint32{}
		s.data = []byte{}
	}
	if off, ok := s.seen[value]; ok {
		return off, nil
	}
	off, err := checkedCOFFUint32(uint64(len(s.data))+4, "COFF string offset")
	if err != nil {
		return 0, err
	}
	next, err := artifact.CheckedAdd(uint64(len(s.data)), uint64(len(value)))
	if err != nil {
		return 0, fmt.Errorf("COFF string table overflow: %w", err)
	}
	next, err = artifact.CheckedAdd(next, 1)
	if err != nil {
		return 0, fmt.Errorf("COFF string table overflow: %w", err)
	}
	if _, err := checkedCOFFUint32(next+4, "COFF string table size"); err != nil {
		return 0, err
	}
	s.data = append(s.data, []byte(value)...)
	s.data = append(s.data, 0)
	s.seen[value] = off
	return off, nil
}

func (s *coffStringTable) bytes() ([]byte, error) {
	size, err := checkedCOFFUint32(uint64(len(s.data))+4, "COFF string table size")
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	binary.Write(&out, binary.LittleEndian, size)
	out.Write(s.data)
	return out.Bytes(), nil
}

func checkedCOFFAdd(base uint32, add uint64, what string) (uint32, error) {
	value, err := artifact.CheckedAdd(uint64(base), add)
	if err != nil {
		return 0, fmt.Errorf("%s overflow: %w", what, err)
	}
	return checkedCOFFUint32(value, what)
}

func checkedCOFFUint32(value uint64, what string) (uint32, error) {
	if value > 0xffffffff {
		return 0, fmt.Errorf("%s overflow", what)
	}
	return uint32(value), nil
}
