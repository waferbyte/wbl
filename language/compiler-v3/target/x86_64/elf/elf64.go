package elf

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
	etRel  = 1
	etExec = 2

	emX8664 = 62

	shNull     = 0
	shProgbits = 1
	shSymtab   = 2
	shStrtab   = 3
	shRela     = 4
	shNobits   = 8

	shfWrite     = 0x1
	shfAlloc     = 0x2
	shfExecInstr = 0x4

	ptLoad = 1

	pfX = 1
	pfW = 2
	pfR = 4

	stbLocal   = 0
	stbGlobal  = 1
	sttNoType  = 0
	sttObject  = 1
	sttFunc    = 2
	sttSection = 3

	rX8664_64  = 1
	rX8664PC32 = 2
	rX8664_32  = 10
)

func WriteRelocatable(program machine.EncodedProgram) ([]byte, error) {
	builder := relBuilder{program: program}
	return builder.build()
}

func WriteExecutable(program machine.EncodedProgram, entry string) ([]byte, error) {
	builder := execBuilder{program: program, entry: entry, base: 0x400000, page: 0x1000}
	return builder.build()
}

func WriteExecutableWithDebug(program machine.EncodedProgram, entry string, debug *DebugInfo) ([]byte, error) {
	builder := execBuilder{program: program, entry: entry, base: 0x400000, page: 0x1000, debug: debug}
	return builder.build()
}

type sectionHeader struct {
	name      string
	nameOff   uint32
	typ       uint32
	flags     uint64
	addr      uint64
	offset    uint64
	size      uint64
	link      uint32
	info      uint32
	addralign uint64
	entsize   uint64
}

type sectionPayload struct {
	header sectionHeader
	data   []byte
}

type relBuilder struct {
	program machine.EncodedProgram
}

func (b relBuilder) build() ([]byte, error) {
	sections := b.objectSections()
	symbols, err := buildELFSymbols(b.program, sections, false)
	if err != nil {
		return nil, err
	}
	symtabBytes, strtabBytes, firstGlobal, symIndex, err := encodeELFSymtab(symbols, false)
	if err != nil {
		return nil, err
	}
	relaBySection, err := b.encodeRelocations(symIndex)
	if err != nil {
		return nil, err
	}

	payloads := []sectionPayload{{header: sectionHeader{name: "", typ: shNull}}}
	var relaPayloads []sectionPayload
	for _, section := range sections {
		typ := shProgbits
		size := uint64(len(section.Bytes))
		if section.BSSSize > 0 && len(section.Bytes) == 0 {
			typ = shNobits
			size = section.BSSSize
		}
		payloads = append(payloads, sectionPayload{
			header: sectionHeader{
				name:      section.Name,
				typ:       uint32(typ),
				flags:     elfSectionFlags(section.Name),
				size:      size,
				addralign: section.Align,
			},
			data: section.Bytes,
		})
		if rela, ok := relaBySection[section.Name]; ok && len(rela) > 0 {
			relaPayloads = append(relaPayloads, sectionPayload{
				header: sectionHeader{name: ".rela" + section.Name, typ: shRela, addralign: 8, entsize: 24},
				data:   rela,
			})
		}
	}
	payloads = append(payloads, relaPayloads...)
	symtabIndex := len(payloads)
	payloads = append(payloads, sectionPayload{header: sectionHeader{name: ".symtab", typ: shSymtab, addralign: 8, entsize: 24, info: uint32(firstGlobal)}, data: symtabBytes})
	strtabIndex := len(payloads)
	payloads = append(payloads, sectionPayload{header: sectionHeader{name: ".strtab", typ: shStrtab, addralign: 1}, data: strtabBytes})
	for i := range payloads {
		if payloads[i].header.typ == shRela {
			target := stringsTrimRela(payloads[i].header.name)
			payloads[i].header.link = uint32(symtabIndex)
			payloads[i].header.info = uint32(sectionIndexByName(payloads, target))
		}
		if payloads[i].header.typ == shSymtab {
			payloads[i].header.link = uint32(strtabIndex)
		}
	}
	shstrtabIndex := len(payloads)
	shstr := stringTable{}
	for i := range payloads {
		payloads[i].header.nameOff = shstr.add(payloads[i].header.name)
	}
	shstrName := shstr.add(".shstrtab")
	shstrBytes := shstr.bytes()
	payloads = append(payloads, sectionPayload{header: sectionHeader{name: ".shstrtab", nameOff: shstrName, typ: shStrtab, addralign: 1}, data: shstrBytes})

	fileOff := uint64(64)
	for i := range payloads {
		if i == 0 || payloads[i].header.typ == shNobits {
			continue
		}
		fileOff, err = artifact.AlignUp(fileOff, payloads[i].header.addralign)
		if err != nil {
			return nil, err
		}
		payloads[i].header.offset = fileOff
		payloads[i].header.size = uint64(len(payloads[i].data))
		fileOff += uint64(len(payloads[i].data))
	}
	shoff, err := artifact.AlignUp(fileOff, 8)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	writeELFHeader(&out, etRel, 0, 0, shoff, 0, uint16(len(payloads)), uint16(shstrtabIndex))
	writePayloads(&out, payloads, shoff)
	for _, payload := range payloads {
		writeSectionHeader(&out, payload.header)
	}
	return out.Bytes(), nil
}

func (b relBuilder) objectSections() []artifact.SectionPlacement {
	out := make([]artifact.SectionPlacement, 0, len(b.program.Sections))
	for i, section := range b.program.Sections {
		out = append(out, artifact.SectionPlacement{
			Name:     section.Name,
			Bytes:    append([]byte(nil), section.Bytes...),
			BSSSize:  section.BSSSize,
			Align:    artifact.DefaultSectionAlign(section),
			Index:    i + 1,
			FileSize: uint64(len(section.Bytes)),
			VirtSize: uint64(len(section.Bytes)) + section.BSSSize,
		})
	}
	return out
}

func (b relBuilder) encodeRelocations(symIndex map[string]int) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, fixup := range b.program.Fixups {
		idx, ok := symIndex[fixup.Target]
		if !ok {
			return nil, fmt.Errorf("missing ELF relocation symbol %s", fixup.Target)
		}
		var typ uint32
		switch fixup.Kind {
		case machine.FixupRel32:
			typ = rX8664PC32
		case machine.FixupAbs64:
			typ = rX8664_64
		case machine.FixupAbs32:
			typ = rX8664_32
		default:
			return nil, fmt.Errorf("unknown fixup kind %s", fixup.Kind)
		}
		var buf bytes.Buffer
		if existing := out[fixup.Section]; len(existing) > 0 {
			buf.Write(existing)
		}
		binary.Write(&buf, binary.LittleEndian, uint64(fixup.Offset))
		binary.Write(&buf, binary.LittleEndian, uint64(uint64(idx)<<32|uint64(typ)))
		binary.Write(&buf, binary.LittleEndian, int64(fixup.Addend))
		out[fixup.Section] = buf.Bytes()
	}
	return out, nil
}

type execBuilder struct {
	program machine.EncodedProgram
	entry   string
	base    uint64
	page    uint64
	debug   *DebugInfo
}

func (b execBuilder) build() ([]byte, error) {
	sections, err := b.layoutSections()
	if err != nil {
		return nil, err
	}
	symbols, err := artifact.BuildSymbols(b.program, sections)
	if err != nil {
		return nil, err
	}
	for _, symbol := range symbols {
		if !symbol.Defined {
			return nil, fmt.Errorf("unresolved symbol %q in executable", symbol.Name)
		}
	}
	entrySym, ok := symbols[b.entry]
	if !ok || !entrySym.Defined {
		return nil, fmt.Errorf("entry symbol %q not found", b.entry)
	}
	sectionBytes := map[string][]byte{}
	for _, section := range sections {
		sectionBytes[section.Name] = append([]byte(nil), section.Bytes...)
	}
	if _, err := artifact.ApplyFixups(sectionBytes, artifact.SectionAddrs(sections), symbols, b.program.Fixups, false); err != nil {
		return nil, err
	}

	text := mustSection(sections, ".text")
	data := mustSection(sections, ".data")
	bss := mustSection(sections, ".bss")
	textBytes := sectionBytes[".text"]
	dataBytes := sectionBytes[".data"]
	phnum := uint16(2)
	elfSymbols, err := buildELFSymbols(b.program, sections, true)
	if err != nil {
		return nil, err
	}
	symtabBytes, strtabBytes, firstGlobal, _, err := encodeELFSymtab(elfSymbols, true)
	if err != nil {
		return nil, err
	}

	payloads := []sectionPayload{
		{header: sectionHeader{name: "", typ: shNull}},
		{header: sectionHeader{name: ".text", typ: shProgbits, flags: shfAlloc | shfExecInstr, addr: text.Addr, offset: text.FileOff, size: uint64(len(textBytes)), addralign: text.Align}, data: textBytes},
		{header: sectionHeader{name: ".data", typ: shProgbits, flags: shfAlloc | shfWrite, addr: data.Addr, offset: data.FileOff, size: uint64(len(dataBytes)), addralign: data.Align}, data: dataBytes},
		{header: sectionHeader{name: ".bss", typ: shNobits, flags: shfAlloc | shfWrite, addr: bss.Addr, offset: bss.FileOff, size: bss.BSSSize, addralign: bss.Align}},
	}
	symtabIndex := len(payloads)
	payloads = append(payloads, sectionPayload{header: sectionHeader{name: ".symtab", typ: shSymtab, addralign: 8, entsize: 24, info: uint32(firstGlobal)}, data: symtabBytes})
	strtabIndex := len(payloads)
	payloads = append(payloads, sectionPayload{header: sectionHeader{name: ".strtab", typ: shStrtab, addralign: 1}, data: strtabBytes})
	payloads[symtabIndex].header.link = uint32(strtabIndex)
	payloads = append(payloads, buildDebugPayloads(b.debug, sections)...)
	payloads = append(payloads, b.metadataPayloads()...)

	fileOff, err := artifact.CheckedAdd(data.FileOff, uint64(len(dataBytes)))
	if err != nil {
		return nil, err
	}
	for i := symtabIndex; i < len(payloads); i++ {
		fileOff, err = artifact.AlignUp(fileOff, payloads[i].header.addralign)
		if err != nil {
			return nil, err
		}
		payloads[i].header.offset = fileOff
		payloads[i].header.size = uint64(len(payloads[i].data))
		fileOff, err = artifact.CheckedAdd(fileOff, uint64(len(payloads[i].data)))
		if err != nil {
			return nil, err
		}
	}
	shstrtabIndex := len(payloads)
	shstr := stringTable{}
	for i := range payloads {
		payloads[i].header.nameOff = shstr.add(payloads[i].header.name)
	}
	shstrName := shstr.add(".shstrtab")
	shstrBytes := shstr.bytes()
	fileOff, err = artifact.AlignUp(fileOff, 1)
	if err != nil {
		return nil, err
	}
	payloads = append(payloads, sectionPayload{header: sectionHeader{name: ".shstrtab", nameOff: shstrName, typ: shStrtab, offset: fileOff, size: uint64(len(shstrBytes)), addralign: 1}, data: shstrBytes})
	fileOff, err = artifact.CheckedAdd(fileOff, uint64(len(shstrBytes)))
	if err != nil {
		return nil, err
	}
	shoff, err := artifact.AlignUp(fileOff, 8)
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	writeELFHeader(&out, etExec, entrySym.Addr, 64, shoff, phnum, uint16(len(payloads)), uint16(shstrtabIndex))
	writeProgramHeader(&out, ptLoad, pfR|pfX, text.FileOff, text.Addr, text.Addr, uint64(len(textBytes)), uint64(len(textBytes)), b.page)
	writeProgramHeader(&out, ptLoad, pfR|pfW, data.FileOff, data.Addr, data.Addr, uint64(len(dataBytes)), bss.Addr-data.Addr+bss.BSSSize, b.page)
	writePayloads(&out, payloads, shoff)
	for _, payload := range payloads {
		writeSectionHeader(&out, payload.header)
	}
	return out.Bytes(), nil
}

func (b execBuilder) layoutSections() ([]artifact.SectionPlacement, error) {
	byName := map[string]machine.EncodedSection{}
	for _, section := range b.program.Sections {
		byName[section.Name] = section
	}
	textSec := byName[".text"]
	dataSec := byName[".data"]
	bssSec := byName[".bss"]
	textOff := uint64(0x1000)
	textAddr := b.base + textOff
	textSize := uint64(len(textSec.Bytes))
	dataOff, err := artifact.AlignUp(textOff+textSize, b.page)
	if err != nil {
		return nil, err
	}
	dataAddr := b.base + dataOff
	dataSize := uint64(len(dataSec.Bytes))
	bssAddr, err := artifact.AlignUp(dataAddr+dataSize, artifact.DefaultSectionAlign(bssSec))
	if err != nil {
		return nil, err
	}
	return []artifact.SectionPlacement{
		{Name: ".text", Bytes: append([]byte(nil), textSec.Bytes...), Align: artifact.DefaultSectionAlign(textSec), FileOff: textOff, Addr: textAddr, Index: 1, FileSize: textSize, VirtSize: textSize, Exec: true},
		{Name: ".data", Bytes: append([]byte(nil), dataSec.Bytes...), Align: artifact.DefaultSectionAlign(dataSec), FileOff: dataOff, Addr: dataAddr, Index: 2, FileSize: dataSize, VirtSize: dataSize, Writeable: true},
		{Name: ".bss", BSSSize: bssSec.BSSSize, Align: artifact.DefaultSectionAlign(bssSec), FileOff: dataOff + bssAddr - dataAddr, Addr: bssAddr, Index: 3, VirtSize: bssSec.BSSSize, Writeable: true},
	}, nil
}

func (b execBuilder) metadataPayloads() []sectionPayload {
	var out []sectionPayload
	for _, section := range b.program.Sections {
		switch section.Name {
		case ".text", ".data", ".bss":
			continue
		}
		if len(section.Bytes) == 0 {
			continue
		}
		out = append(out, sectionPayload{
			header: sectionHeader{name: section.Name, typ: shProgbits, addralign: artifact.DefaultSectionAlign(section)},
			data:   append([]byte(nil), section.Bytes...),
		})
	}
	return out
}

func buildELFSymbols(program machine.EncodedProgram, sections []artifact.SectionPlacement, exec bool) ([]elfSymbol, error) {
	symbols, err := artifact.BuildSymbols(program, sections)
	if err != nil {
		return nil, err
	}
	var out []elfSymbol
	out = append(out, elfSymbol{})
	for _, section := range sections {
		out = append(out, elfSymbol{Name: "", Info: stInfo(stbLocal, sttSection), Shndx: uint16(section.Index), Value: 0})
	}
	names := make([]string, 0, len(symbols))
	for name, sym := range symbols {
		if !sym.Global && sym.Defined {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		sym := symbols[name]
		out = append(out, elfSymbol{Name: name, Info: stInfo(stbLocal, elfSymbolType(sym.Section)), Shndx: uint16(sectionNumber(sections, sym.Section)), Value: symbolValue(sym, exec)})
	}
	names = names[:0]
	for name, sym := range symbols {
		if sym.Global || !sym.Defined {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		sym := symbols[name]
		shndx := uint16(0)
		value := uint64(0)
		if sym.Defined {
			shndx = uint16(sectionNumber(sections, sym.Section))
			value = symbolValue(sym, exec)
		}
		out = append(out, elfSymbol{Name: name, Info: stInfo(stbGlobal, elfSymbolType(sym.Section)), Shndx: shndx, Value: value})
	}
	return out, nil
}

func elfSymbolType(section string) byte {
	if section == ".text" {
		return sttFunc
	}
	return sttObject
}

func encodeELFSymtab(symbols []elfSymbol, exec bool) ([]byte, []byte, int, map[string]int, error) {
	strtab := stringTable{}
	var buf bytes.Buffer
	firstGlobal := len(symbols)
	symIndex := map[string]int{}
	for i, sym := range symbols {
		if i > 0 && sym.Info>>4 == stbGlobal && firstGlobal == len(symbols) {
			firstGlobal = i
		}
		nameOff := strtab.add(sym.Name)
		binary.Write(&buf, binary.LittleEndian, nameOff)
		buf.WriteByte(sym.Info)
		buf.WriteByte(0)
		binary.Write(&buf, binary.LittleEndian, sym.Shndx)
		binary.Write(&buf, binary.LittleEndian, sym.Value)
		binary.Write(&buf, binary.LittleEndian, uint64(0))
		if sym.Name != "" {
			symIndex[sym.Name] = i
		}
	}
	return buf.Bytes(), strtab.bytes(), firstGlobal, symIndex, nil
}

type elfSymbol struct {
	Name  string
	Info  byte
	Shndx uint16
	Value uint64
}

func stInfo(bind, typ byte) byte { return bind<<4 | typ }

func symbolValue(sym artifact.Symbol, exec bool) uint64 {
	if exec {
		return sym.Addr
	}
	return sym.Offset
}

func sectionNumber(sections []artifact.SectionPlacement, name string) int {
	for i, section := range sections {
		if section.Name == name {
			return i + 1
		}
	}
	return 0
}

func writeELFHeader(out *bytes.Buffer, typ uint16, entry uint64, phoff uint64, shoff uint64, phnum uint16, shnum uint16, shstrndx uint16) {
	out.Write([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	binary.Write(out, binary.LittleEndian, typ)
	binary.Write(out, binary.LittleEndian, uint16(emX8664))
	binary.Write(out, binary.LittleEndian, uint32(1))
	binary.Write(out, binary.LittleEndian, entry)
	binary.Write(out, binary.LittleEndian, phoff)
	binary.Write(out, binary.LittleEndian, shoff)
	binary.Write(out, binary.LittleEndian, uint32(0))
	binary.Write(out, binary.LittleEndian, uint16(64))
	binary.Write(out, binary.LittleEndian, uint16(56))
	binary.Write(out, binary.LittleEndian, phnum)
	binary.Write(out, binary.LittleEndian, uint16(64))
	binary.Write(out, binary.LittleEndian, shnum)
	binary.Write(out, binary.LittleEndian, shstrndx)
}

func writeProgramHeader(out *bytes.Buffer, typ uint32, flags uint32, off uint64, vaddr uint64, paddr uint64, filesz uint64, memsz uint64, align uint64) {
	binary.Write(out, binary.LittleEndian, typ)
	binary.Write(out, binary.LittleEndian, flags)
	binary.Write(out, binary.LittleEndian, off)
	binary.Write(out, binary.LittleEndian, vaddr)
	binary.Write(out, binary.LittleEndian, paddr)
	binary.Write(out, binary.LittleEndian, filesz)
	binary.Write(out, binary.LittleEndian, memsz)
	binary.Write(out, binary.LittleEndian, align)
}

func writeSectionHeader(out *bytes.Buffer, sh sectionHeader) {
	binary.Write(out, binary.LittleEndian, sh.nameOff)
	binary.Write(out, binary.LittleEndian, sh.typ)
	binary.Write(out, binary.LittleEndian, sh.flags)
	binary.Write(out, binary.LittleEndian, sh.addr)
	binary.Write(out, binary.LittleEndian, sh.offset)
	binary.Write(out, binary.LittleEndian, sh.size)
	binary.Write(out, binary.LittleEndian, sh.link)
	binary.Write(out, binary.LittleEndian, sh.info)
	binary.Write(out, binary.LittleEndian, sh.addralign)
	binary.Write(out, binary.LittleEndian, sh.entsize)
}

func writePayloads(out *bytes.Buffer, payloads []sectionPayload, shoff uint64) {
	for _, payload := range payloads {
		if payload.header.offset == 0 || payload.header.typ == shNobits {
			continue
		}
		padTo(out, payload.header.offset)
		out.Write(payload.data)
	}
	padTo(out, shoff)
}

func padTo(out *bytes.Buffer, off uint64) {
	for uint64(out.Len()) < off {
		out.WriteByte(0)
	}
}

func elfSectionFlags(name string) uint64 {
	switch name {
	case ".text":
		return shfAlloc | shfExecInstr
	case ".data", ".bss":
		return shfAlloc | shfWrite
	case ".wbldbg":
		return 0
	case systemdebugmap.SectionName:
		return shfAlloc | shfWrite
	default:
		return shfAlloc
	}
}

func mustSection(sections []artifact.SectionPlacement, name string) artifact.SectionPlacement {
	for _, section := range sections {
		if section.Name == name {
			return section
		}
	}
	return artifact.SectionPlacement{Name: name, Align: 1}
}

func buildExecShstrtab() []byte {
	return []byte{0, '.', 't', 'e', 'x', 't', 0, '.', 'd', 'a', 't', 'a', 0, '.', 'b', 's', 's', 0, '.', 's', 'h', 's', 't', 'r', 't', 'a', 'b', 0}
}

type stringTable struct {
	data []byte
	seen map[string]uint32
}

func (s *stringTable) add(value string) uint32 {
	if s.seen == nil {
		s.seen = map[string]uint32{"": 0}
		s.data = []byte{0}
	}
	if off, ok := s.seen[value]; ok {
		return off
	}
	off := uint32(len(s.data))
	s.data = append(s.data, []byte(value)...)
	s.data = append(s.data, 0)
	s.seen[value] = off
	return off
}

func (s *stringTable) bytes() []byte {
	if s.seen == nil {
		s.add("")
	}
	return append([]byte(nil), s.data...)
}

func sectionIndexByName(payloads []sectionPayload, name string) int {
	for i, p := range payloads {
		if p.header.name == name {
			return i
		}
	}
	return 0
}

func stringsTrimRela(name string) string {
	if len(name) > len(".rela") && name[:5] == ".rela" {
		return name[5:]
	}
	return name
}
