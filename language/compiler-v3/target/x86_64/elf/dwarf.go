package elf

import (
	"bytes"
	"encoding/binary"
	"sort"

	"waferbyte/wbl/compiler-v3/target/x86_64/artifact"
	"waferbyte/wbl/compiler-v3/target/x86_64/machine"
)

const (
	dwTagCompileUnit = 0x11
	dwTagSubprogram  = 0x2e

	dwChildrenNo  = 0
	dwChildrenYes = 1

	dwAtName     = 0x03
	dwAtStmtList = 0x10
	dwAtLowPC    = 0x11
	dwAtHighPC   = 0x12
	dwAtLanguage = 0x13
	dwAtCompDir  = 0x1b
	dwAtProducer = 0x25
	dwAtDeclFile = 0x3a
	dwAtDeclLine = 0x3b

	dwFormAddr      = 0x01
	dwFormData2     = 0x05
	dwFormData4     = 0x06
	dwFormData8     = 0x07
	dwFormStrp      = 0x0e
	dwFormSecOffset = 0x17

	dwLangWBL = 0x8000

	dwLNSCopy        = 1
	dwLNSAdvanceLine = 3
	dwLNSSetFile     = 4
	dwLNSSetColumn   = 5

	dwLNEEndSequence = 1
	dwLNESetAddress  = 2
)

type DebugInfo struct {
	Enabled         bool
	Producer        string
	CompilationUnit string
	Ranges          []machine.SourceRange
}

type dwarfFunction struct {
	ID       string
	Name     string
	Path     string
	File     uint32
	Line     uint32
	Low      uint64
	High     uint64
	CallKind string
}

type dwarfLineRow struct {
	Address uint64
	Path    string
	File    uint32
	Line    int
	Column  int
	Size    int
}

func buildDebugPayloads(info *DebugInfo, sections []artifact.SectionPlacement) []sectionPayload {
	if info == nil || !info.Enabled {
		return nil
	}
	text := mustSection(sections, ".text")
	files := dwarfFiles(info.Ranges)
	fileIndex := map[string]uint32{}
	for i, file := range files {
		fileIndex[file] = uint32(i + 1)
	}
	functions := dwarfFunctions(info.Ranges, fileIndex, text.Addr)
	lines := dwarfLineRows(info.Ranges, fileIndex, text.Addr)
	strtab := stringTable{}
	debugStr := func(value string) uint32 { return strtab.add(value) }
	infoBytes := buildDebugInfo(info, functions, debugStr)
	debugStrBytes := strtab.bytes()
	return []sectionPayload{
		{header: sectionHeader{name: ".debug_abbrev", typ: shProgbits, addralign: 1}, data: buildDebugAbbrev()},
		{header: sectionHeader{name: ".debug_info", typ: shProgbits, addralign: 1}, data: infoBytes},
		{header: sectionHeader{name: ".debug_line", typ: shProgbits, addralign: 1}, data: buildDebugLine(files, lines)},
		{header: sectionHeader{name: ".debug_str", typ: shProgbits, addralign: 1}, data: debugStrBytes},
	}
}

func dwarfFiles(ranges []machine.SourceRange) []string {
	seen := map[string]bool{}
	for _, r := range ranges {
		if r.Section != ".text" || r.Source.ModulePath == "" || r.Source.StartLine == 0 {
			continue
		}
		seen[r.Source.ModulePath] = true
	}
	files := make([]string, 0, len(seen))
	for file := range seen {
		files = append(files, file)
	}
	sort.Strings(files)
	return files
}

func dwarfFunctions(ranges []machine.SourceRange, fileIndex map[string]uint32, textAddr uint64) []dwarfFunction {
	byID := map[string]*dwarfFunction{}
	for _, r := range ranges {
		if r.Section != ".text" || r.Source.FunctionID == "" || r.Source.StartLine == 0 {
			continue
		}
		low := textAddr + uint64(r.Offset)
		high := low + uint64(r.Size)
		fn := byID[r.Source.FunctionID]
		if fn == nil {
			name := r.Source.Function
			if r.Source.CallKind != "" {
				name = r.Source.CallKind + "." + name
			}
			fn = &dwarfFunction{ID: r.Source.FunctionID, Name: name, Path: r.Source.ModulePath, File: fileIndex[r.Source.ModulePath], Line: uint32(r.Source.StartLine), Low: low, High: high, CallKind: r.Source.CallKind}
			byID[r.Source.FunctionID] = fn
			continue
		}
		if low < fn.Low {
			fn.Low = low
			fn.Line = uint32(r.Source.StartLine)
			fn.File = fileIndex[r.Source.ModulePath]
			fn.Path = r.Source.ModulePath
		}
		if high > fn.High {
			fn.High = high
		}
	}
	functions := make([]dwarfFunction, 0, len(byID))
	for _, fn := range byID {
		functions = append(functions, *fn)
	}
	sort.Slice(functions, func(i, j int) bool {
		if functions[i].Low == functions[j].Low {
			return functions[i].Name < functions[j].Name
		}
		return functions[i].Low < functions[j].Low
	})
	return functions
}

func dwarfLineRows(ranges []machine.SourceRange, fileIndex map[string]uint32, textAddr uint64) []dwarfLineRow {
	rows := make([]dwarfLineRow, 0, len(ranges))
	for _, r := range ranges {
		if r.Section != ".text" || r.Source.ModulePath == "" || r.Source.StartLine == 0 {
			continue
		}
		rows = append(rows, dwarfLineRow{Address: textAddr + uint64(r.Offset), Path: r.Source.ModulePath, File: fileIndex[r.Source.ModulePath], Line: r.Source.StartLine, Column: r.Source.StartColumn, Size: r.Size})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Address == rows[j].Address {
			return rows[i].Line < rows[j].Line
		}
		return rows[i].Address < rows[j].Address
	})
	return rows
}

func buildDebugAbbrev() []byte {
	var out bytes.Buffer
	uleb(&out, 1)
	uleb(&out, dwTagCompileUnit)
	out.WriteByte(dwChildrenYes)
	abbrevAttr(&out, dwAtProducer, dwFormStrp)
	abbrevAttr(&out, dwAtLanguage, dwFormData2)
	abbrevAttr(&out, dwAtName, dwFormStrp)
	abbrevAttr(&out, dwAtCompDir, dwFormStrp)
	abbrevAttr(&out, dwAtLowPC, dwFormAddr)
	abbrevAttr(&out, dwAtHighPC, dwFormData8)
	abbrevAttr(&out, dwAtStmtList, dwFormSecOffset)
	abbrevAttr(&out, 0, 0)
	uleb(&out, 2)
	uleb(&out, dwTagSubprogram)
	out.WriteByte(dwChildrenNo)
	abbrevAttr(&out, dwAtName, dwFormStrp)
	abbrevAttr(&out, dwAtDeclFile, dwFormData4)
	abbrevAttr(&out, dwAtDeclLine, dwFormData4)
	abbrevAttr(&out, dwAtLowPC, dwFormAddr)
	abbrevAttr(&out, dwAtHighPC, dwFormData8)
	abbrevAttr(&out, 0, 0)
	uleb(&out, 0)
	return out.Bytes()
}

func abbrevAttr(out *bytes.Buffer, name uint64, form uint64) {
	uleb(out, name)
	uleb(out, form)
}

func buildDebugInfo(info *DebugInfo, functions []dwarfFunction, debugStr func(string) uint32) []byte {
	producer := debugStr(info.Producer)
	name := debugStr(info.CompilationUnit)
	compDir := debugStr(".")
	low, high := dwarfUnitRange(functions)
	var body bytes.Buffer
	uleb(&body, 1)
	binary.Write(&body, binary.LittleEndian, producer)
	binary.Write(&body, binary.LittleEndian, uint16(dwLangWBL))
	binary.Write(&body, binary.LittleEndian, name)
	binary.Write(&body, binary.LittleEndian, compDir)
	binary.Write(&body, binary.LittleEndian, low)
	binary.Write(&body, binary.LittleEndian, high-low)
	binary.Write(&body, binary.LittleEndian, uint32(0))
	for _, fn := range functions {
		uleb(&body, 2)
		binary.Write(&body, binary.LittleEndian, debugStr(fn.Name))
		binary.Write(&body, binary.LittleEndian, fn.File)
		binary.Write(&body, binary.LittleEndian, fn.Line)
		binary.Write(&body, binary.LittleEndian, fn.Low)
		binary.Write(&body, binary.LittleEndian, fn.High-fn.Low)
	}
	uleb(&body, 0)
	return dwarfUnit(body.Bytes(), 4, 8)
}

func dwarfUnitRange(functions []dwarfFunction) (uint64, uint64) {
	if len(functions) == 0 {
		return 0, 0
	}
	low := functions[0].Low
	high := functions[0].High
	for _, fn := range functions[1:] {
		if fn.Low < low {
			low = fn.Low
		}
		if fn.High > high {
			high = fn.High
		}
	}
	return low, high
}

func dwarfUnit(body []byte, version uint16, addressSize byte) []byte {
	var out bytes.Buffer
	length := uint32(2 + 4 + 1 + len(body))
	binary.Write(&out, binary.LittleEndian, length)
	binary.Write(&out, binary.LittleEndian, version)
	binary.Write(&out, binary.LittleEndian, uint32(0))
	out.WriteByte(addressSize)
	out.Write(body)
	return out.Bytes()
}

func buildDebugLine(files []string, rows []dwarfLineRow) []byte {
	const lineRange byte = 14
	const opcodeBase byte = 13
	lineBase := int8(-5)
	var header bytes.Buffer
	header.WriteByte(1)
	header.WriteByte(1)
	header.WriteByte(1)
	header.WriteByte(byte(lineBase))
	header.WriteByte(lineRange)
	header.WriteByte(opcodeBase)
	header.Write([]byte{0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1})
	header.WriteByte(0)
	for _, file := range files {
		header.WriteString(file)
		header.WriteByte(0)
		uleb(&header, 0)
		uleb(&header, 0)
		uleb(&header, 0)
	}
	header.WriteByte(0)

	var program bytes.Buffer
	line := 1
	column := 0
	file := uint32(1)
	for _, row := range rows {
		extendedSetAddress(&program, row.Address)
		if row.File != file {
			program.WriteByte(dwLNSSetFile)
			uleb(&program, uint64(row.File))
			file = row.File
		}
		if row.Line != line {
			program.WriteByte(dwLNSAdvanceLine)
			sleb(&program, int64(row.Line-line))
			line = row.Line
		}
		if row.Column != column {
			program.WriteByte(dwLNSSetColumn)
			uleb(&program, uint64(row.Column))
			column = row.Column
		}
		program.WriteByte(dwLNSCopy)
	}
	if len(rows) > 0 {
		last := rows[len(rows)-1]
		extendedSetAddress(&program, last.Address+uint64(last.Size))
	}
	program.WriteByte(0)
	uleb(&program, 1)
	program.WriteByte(dwLNEEndSequence)

	var out bytes.Buffer
	unitLength := uint32(2 + 4 + header.Len() + program.Len())
	binary.Write(&out, binary.LittleEndian, unitLength)
	binary.Write(&out, binary.LittleEndian, uint16(4))
	binary.Write(&out, binary.LittleEndian, uint32(header.Len()))
	out.Write(header.Bytes())
	out.Write(program.Bytes())
	return out.Bytes()
}

func extendedSetAddress(out *bytes.Buffer, address uint64) {
	out.WriteByte(0)
	uleb(out, 9)
	out.WriteByte(dwLNESetAddress)
	binary.Write(out, binary.LittleEndian, address)
}

func uleb(out *bytes.Buffer, value uint64) {
	for {
		b := byte(value & 0x7f)
		value >>= 7
		if value != 0 {
			b |= 0x80
		}
		out.WriteByte(b)
		if value == 0 {
			return
		}
	}
}

func sleb(out *bytes.Buffer, value int64) {
	more := true
	for more {
		b := byte(value & 0x7f)
		sign := b & 0x40
		value >>= 7
		if (value == 0 && sign == 0) || (value == -1 && sign != 0) {
			more = false
		} else {
			b |= 0x80
		}
		out.WriteByte(b)
	}
}
