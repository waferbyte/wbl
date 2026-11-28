package pe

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
	imageDOSHeaderSize = 0x80

	imageFileMachineAMD64        = 0x8664
	imageFileExecutableImage     = 0x0002
	imageFileLargeAddressAware   = 0x0020
	imageFileDebugStripped       = 0x0200
	imageSubsystemEFIApplication = 10

	imageScnCntCode              = 0x00000020
	imageScnCntInitializedData   = 0x00000040
	imageScnCntUninitializedData = 0x00000080
	imageScnMemExecute           = 0x20000000
	imageScnMemRead              = 0x40000000
	imageScnMemWrite             = 0x80000000

	imageNumberOfDirectoryEntries = 16
	imageDirectoryEntryBaseReloc  = 5
	imageRelBasedDir64            = 10
)

type Options struct {
	EntrySymbol string
	ImageBase   uint64
}

type section struct {
	name       string
	bytes      []byte
	virtual    uint64
	rva        uint32
	rawOff     uint32
	rawSize    uint32
	character  uint32
	executable bool
	writable   bool
}

func WriteEFI(program machine.EncodedProgram, options Options) ([]byte, error) {
	entry := options.EntrySymbol
	if entry == "" {
		entry = "wbl_uefi_entry"
	}
	imageBase := options.ImageBase
	if imageBase == 0 {
		imageBase = 0x140000000
	}
	builder := imageBuilder{
		program:          program,
		entry:            entry,
		imageBase:        imageBase,
		sectionAlignment: 0x1000,
		fileAlignment:    0x200,
	}
	return builder.build()
}

type imageBuilder struct {
	program          machine.EncodedProgram
	entry            string
	imageBase        uint64
	sectionAlignment uint64
	fileAlignment    uint64
}

func (b imageBuilder) build() ([]byte, error) {
	sections, err := b.layoutSections(nil)
	if err != nil {
		return nil, err
	}
	symbols, err := artifact.BuildSymbols(b.program, b.placements(sections))
	if err != nil {
		return nil, err
	}
	for _, symbol := range symbols {
		if !symbol.Defined {
			return nil, fmt.Errorf("unresolved symbol %q in PE image", symbol.Name)
		}
	}
	entry, ok := symbols[b.entry]
	if !ok || !entry.Defined {
		return nil, fmt.Errorf("entry symbol %q not found", b.entry)
	}
	sectionBytes := map[string][]byte{}
	for _, s := range sections {
		sectionBytes[programSectionName(s.name)] = append([]byte(nil), s.bytes...)
	}
	if err := systemdebugmap.FinalizePESectionBytes(sectionBytes, symbols, b.placements(sections), b.imageBase); err != nil {
		return nil, err
	}
	abs64Locations, err := artifact.ApplyFixups(sectionBytes, b.sectionAddrs(sections), symbols, b.program.Fixups, false)
	if err != nil {
		return nil, err
	}
	for i := range sections {
		sections[i].bytes = sectionBytes[programSectionName(sections[i].name)]
	}
	relocBytes, err := b.encodeBaseRelocations(abs64Locations)
	if err != nil {
		return nil, err
	}
	if len(relocBytes) > 0 {
		sections, err = b.layoutSections(relocBytes)
		if err != nil {
			return nil, err
		}
		sectionBytes = map[string][]byte{}
		for _, s := range sections {
			sectionBytes[programSectionName(s.name)] = append([]byte(nil), s.bytes...)
		}
		symbols, err = artifact.BuildSymbols(b.program, b.placements(sections))
		if err != nil {
			return nil, err
		}
		if err := systemdebugmap.FinalizePESectionBytes(sectionBytes, symbols, b.placements(sections), b.imageBase); err != nil {
			return nil, err
		}
		abs64Locations, err = artifact.ApplyFixups(sectionBytes, b.sectionAddrs(sections), symbols, b.program.Fixups, false)
		if err != nil {
			return nil, err
		}
		relocBytes, err = b.encodeBaseRelocations(abs64Locations)
		if err != nil {
			return nil, err
		}
		for i := range sections {
			if sections[i].name == ".reloc" {
				sections[i].bytes = relocBytes
				sections[i].virtual = uint64(len(relocBytes))
				sections[i].rawSize = align32(uint64(len(relocBytes)), b.fileAlignment)
			} else {
				sections[i].bytes = sectionBytes[programSectionName(sections[i].name)]
			}
		}
		entry = symbols[b.entry]
	}
	sizeOfHeaders, err := b.sizeOfHeaders(len(sections))
	if err != nil {
		return nil, err
	}
	sizeOfImage, err := b.sizeOfImage(sections)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	writeDOSHeader(&out)
	out.Write([]byte{'P', 'E', 0, 0})
	writeFileHeader(&out, uint16(len(sections)))
	writeOptionalHeader(&out, b, entry.Addr-b.imageBase, sizeOfImage, sizeOfHeaders, sections)
	for _, section := range sections {
		writeSectionHeader(&out, section)
	}
	padTo(&out, uint64(sizeOfHeaders))
	for _, section := range sections {
		if len(section.bytes) == 0 {
			continue
		}
		padTo(&out, uint64(section.rawOff))
		out.Write(section.bytes)
		padTo(&out, uint64(section.rawOff+section.rawSize))
	}
	return out.Bytes(), nil
}

func (b imageBuilder) layoutSections(relocBytes []byte) ([]section, error) {
	byName := map[string]machine.EncodedSection{}
	for _, s := range b.program.Sections {
		byName[s.Name] = s
	}
	var sections []section
	if text, ok := byName[".text"]; ok {
		sections = append(sections, section{
			name:       ".text",
			bytes:      append([]byte(nil), text.Bytes...),
			virtual:    uint64(len(text.Bytes)),
			character:  imageScnCntCode | imageScnMemExecute | imageScnMemRead,
			executable: true,
		})
	}
	data := byName[".data"]
	bss := byName[".bss"]
	if len(data.Bytes) > 0 {
		sections = append(sections, section{
			name:      ".data",
			bytes:     append([]byte(nil), data.Bytes...),
			virtual:   uint64(len(data.Bytes)),
			character: imageScnCntInitializedData | imageScnMemRead | imageScnMemWrite,
			writable:  true,
		})
	}
	if bss.BSSSize > 0 {
		sections = append(sections, section{
			name:      ".bss",
			virtual:   bss.BSSSize,
			character: imageScnCntUninitializedData | imageScnMemRead | imageScnMemWrite,
			writable:  true,
		})
	}
	if dbg, ok := byName[".wbldbg"]; ok && len(dbg.Bytes) > 0 {
		sections = append(sections, section{
			name:      ".wbldbg",
			bytes:     append([]byte(nil), dbg.Bytes...),
			virtual:   uint64(len(dbg.Bytes)),
			character: imageScnCntInitializedData | imageScnMemRead,
		})
	}
	if rdv, ok := byName[systemdebugmap.SectionName]; ok && len(rdv.Bytes) > 0 {
		sections = append(sections, section{
			name:      systemdebugmap.SectionName,
			bytes:     append([]byte(nil), rdv.Bytes...),
			virtual:   uint64(len(rdv.Bytes)),
			character: imageScnCntInitializedData | imageScnMemRead | imageScnMemWrite,
			writable:  true,
		})
	}
	if len(relocBytes) > 0 {
		sections = append(sections, section{
			name:      ".reloc",
			bytes:     append([]byte(nil), relocBytes...),
			virtual:   uint64(len(relocBytes)),
			character: imageScnCntInitializedData | imageScnMemRead,
		})
	}
	headers, err := b.sizeOfHeaders(len(sections))
	if err != nil {
		return nil, err
	}
	raw := uint64(headers)
	rva := b.sectionAlignment
	for i := range sections {
		rva, err = artifact.AlignUp(rva, b.sectionAlignment)
		if err != nil {
			return nil, err
		}
		sections[i].rva = uint32(rva)
		if len(sections[i].bytes) > 0 {
			raw, err = artifact.AlignUp(raw, b.fileAlignment)
			if err != nil {
				return nil, err
			}
			if raw > 0xffffffff {
				return nil, fmt.Errorf("PE raw offset overflow")
			}
			sections[i].rawOff = uint32(raw)
			sections[i].rawSize = align32(uint64(len(sections[i].bytes)), b.fileAlignment)
			raw += uint64(sections[i].rawSize)
		}
		vsize := sections[i].virtual
		if vsize == 0 {
			vsize = uint64(len(sections[i].bytes))
		}
		rva += vsize
	}
	return sections, nil
}

func (b imageBuilder) placements(sections []section) []artifact.SectionPlacement {
	var out []artifact.SectionPlacement
	for _, s := range sections {
		name := programSectionName(s.name)
		addr := b.imageBase + uint64(s.rva)
		out = append(out, artifact.SectionPlacement{
			Name:      name,
			Bytes:     append([]byte(nil), s.bytes...),
			BSSSize:   sectionBSSSize(s),
			Align:     8,
			FileOff:   uint64(s.rawOff),
			Addr:      addr,
			FileSize:  uint64(len(s.bytes)),
			VirtSize:  s.virtual,
			Writeable: s.writable,
			Exec:      s.executable,
		})
	}
	return out
}

func (b imageBuilder) sectionAddrs(sections []section) map[string]uint64 {
	out := map[string]uint64{}
	for _, s := range b.placements(sections) {
		out[s.Name] = s.Addr
	}
	return out
}

func (b imageBuilder) encodeBaseRelocations(abs64Locations []uint64) ([]byte, error) {
	if len(abs64Locations) == 0 {
		return nil, nil
	}
	rvas := make([]uint32, 0, len(abs64Locations))
	for _, va := range abs64Locations {
		if va < b.imageBase {
			return nil, fmt.Errorf("base relocation below image base")
		}
		rva := va - b.imageBase
		if rva > 0xffffffff {
			return nil, fmt.Errorf("base relocation RVA overflow")
		}
		rvas = append(rvas, uint32(rva))
	}
	sort.Slice(rvas, func(i, j int) bool { return rvas[i] < rvas[j] })
	var out bytes.Buffer
	for i := 0; i < len(rvas); {
		page := rvas[i] &^ 0xfff
		var entries []uint16
		for i < len(rvas) && rvas[i]&^0xfff == page {
			off := rvas[i] - page
			if off > 0xfff {
				return nil, fmt.Errorf("base relocation offset overflow")
			}
			entries = append(entries, uint16(imageRelBasedDir64<<12)|uint16(off))
			i++
		}
		blockSize := uint32(8 + len(entries)*2)
		if blockSize%4 != 0 {
			entries = append(entries, 0)
			blockSize += 2
		}
		binary.Write(&out, binary.LittleEndian, page)
		binary.Write(&out, binary.LittleEndian, blockSize)
		for _, entry := range entries {
			binary.Write(&out, binary.LittleEndian, entry)
		}
	}
	return out.Bytes(), nil
}

func (b imageBuilder) sizeOfHeaders(sectionCount int) (uint32, error) {
	size := uint64(imageDOSHeaderSize + 4 + 20 + 240 + sectionCount*40)
	aligned, err := artifact.AlignUp(size, b.fileAlignment)
	if err != nil {
		return 0, err
	}
	if aligned > 0xffffffff {
		return 0, fmt.Errorf("PE headers too large")
	}
	return uint32(aligned), nil
}

func (b imageBuilder) sizeOfImage(sections []section) (uint32, error) {
	size := uint64(0)
	for _, section := range sections {
		end := uint64(section.rva) + section.virtual
		if end > size {
			size = end
		}
	}
	size, err := artifact.AlignUp(size, b.sectionAlignment)
	if err != nil {
		return 0, err
	}
	if size > 0xffffffff {
		return 0, fmt.Errorf("PE image too large")
	}
	return uint32(size), nil
}

func writeDOSHeader(out *bytes.Buffer) {
	out.Write([]byte{'M', 'Z'})
	for out.Len() < 0x3c {
		out.WriteByte(0)
	}
	binary.Write(out, binary.LittleEndian, uint32(imageDOSHeaderSize))
	for out.Len() < imageDOSHeaderSize {
		out.WriteByte(0)
	}
}

func writeFileHeader(out *bytes.Buffer, sectionCount uint16) {
	binary.Write(out, binary.LittleEndian, uint16(imageFileMachineAMD64))
	binary.Write(out, binary.LittleEndian, sectionCount)
	binary.Write(out, binary.LittleEndian, uint32(0))
	binary.Write(out, binary.LittleEndian, uint32(0))
	binary.Write(out, binary.LittleEndian, uint32(0))
	binary.Write(out, binary.LittleEndian, uint16(240))
	binary.Write(out, binary.LittleEndian, uint16(imageFileExecutableImage|imageFileLargeAddressAware|imageFileDebugStripped))
}

func writeOptionalHeader(out *bytes.Buffer, b imageBuilder, entryRVA uint64, sizeOfImage uint32, sizeOfHeaders uint32, sections []section) {
	sizeOfCode, sizeOfInit, sizeOfUninit := peSectionSizes(sections)
	binary.Write(out, binary.LittleEndian, uint16(0x20b))
	out.WriteByte(0)
	out.WriteByte(0)
	binary.Write(out, binary.LittleEndian, sizeOfCode)
	binary.Write(out, binary.LittleEndian, sizeOfInit)
	binary.Write(out, binary.LittleEndian, sizeOfUninit)
	binary.Write(out, binary.LittleEndian, uint32(entryRVA))
	binary.Write(out, binary.LittleEndian, firstSectionRVA(sections, ".text"))
	binary.Write(out, binary.LittleEndian, b.imageBase)
	binary.Write(out, binary.LittleEndian, uint32(b.sectionAlignment))
	binary.Write(out, binary.LittleEndian, uint32(b.fileAlignment))
	binary.Write(out, binary.LittleEndian, uint16(0))
	binary.Write(out, binary.LittleEndian, uint16(0))
	binary.Write(out, binary.LittleEndian, uint16(0))
	binary.Write(out, binary.LittleEndian, uint16(0))
	binary.Write(out, binary.LittleEndian, uint16(0))
	binary.Write(out, binary.LittleEndian, uint16(0))
	binary.Write(out, binary.LittleEndian, uint32(0))
	binary.Write(out, binary.LittleEndian, sizeOfImage)
	binary.Write(out, binary.LittleEndian, sizeOfHeaders)
	binary.Write(out, binary.LittleEndian, uint32(0))
	binary.Write(out, binary.LittleEndian, uint16(imageSubsystemEFIApplication))
	binary.Write(out, binary.LittleEndian, uint16(0))
	binary.Write(out, binary.LittleEndian, uint64(0x100000))
	binary.Write(out, binary.LittleEndian, uint64(0x1000))
	binary.Write(out, binary.LittleEndian, uint64(0x100000))
	binary.Write(out, binary.LittleEndian, uint64(0x1000))
	binary.Write(out, binary.LittleEndian, uint32(0))
	binary.Write(out, binary.LittleEndian, uint32(imageNumberOfDirectoryEntries))
	for i := 0; i < imageNumberOfDirectoryEntries; i++ {
		if i == imageDirectoryEntryBaseReloc {
			rva, size := relocDirectory(sections)
			binary.Write(out, binary.LittleEndian, rva)
			binary.Write(out, binary.LittleEndian, size)
		} else {
			binary.Write(out, binary.LittleEndian, uint32(0))
			binary.Write(out, binary.LittleEndian, uint32(0))
		}
	}
}

func writeSectionHeader(out *bytes.Buffer, section section) {
	name := []byte(section.name)
	out.Write(name)
	for i := len(name); i < 8; i++ {
		out.WriteByte(0)
	}
	binary.Write(out, binary.LittleEndian, uint32(section.virtual))
	binary.Write(out, binary.LittleEndian, section.rva)
	binary.Write(out, binary.LittleEndian, section.rawSize)
	binary.Write(out, binary.LittleEndian, section.rawOff)
	binary.Write(out, binary.LittleEndian, uint32(0))
	binary.Write(out, binary.LittleEndian, uint32(0))
	binary.Write(out, binary.LittleEndian, uint16(0))
	binary.Write(out, binary.LittleEndian, uint16(0))
	binary.Write(out, binary.LittleEndian, section.character)
}

func peSectionSizes(sections []section) (uint32, uint32, uint32) {
	var code, init, uninit uint64
	for _, section := range sections {
		raw := uint64(section.rawSize)
		if section.executable {
			code += raw
			continue
		}
		if len(section.bytes) > 0 {
			init += raw
		}
		if section.virtual > uint64(len(section.bytes)) {
			uninit += section.virtual - uint64(len(section.bytes))
		}
	}
	return uint32(code), uint32(init), uint32(uninit)
}

func firstSectionRVA(sections []section, name string) uint32 {
	for _, section := range sections {
		if section.name == name {
			return section.rva
		}
	}
	return 0
}

func relocDirectory(sections []section) (uint32, uint32) {
	for _, section := range sections {
		if section.name == ".reloc" {
			return section.rva, uint32(len(section.bytes))
		}
	}
	return 0, 0
}

func align32(value uint64, align uint64) uint32 {
	aligned, _ := artifact.AlignUp(value, align)
	return uint32(aligned)
}

func sectionBSSSize(section section) uint64 {
	if section.virtual > uint64(len(section.bytes)) {
		return section.virtual - uint64(len(section.bytes))
	}
	return 0
}

func programSectionName(name string) string {
	if name == ".rdata" {
		return ".rodata"
	}
	return name
}

func padTo(out *bytes.Buffer, off uint64) {
	for uint64(out.Len()) < off {
		out.WriteByte(0)
	}
}
