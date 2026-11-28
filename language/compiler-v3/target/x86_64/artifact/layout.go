package artifact

import (
	"encoding/binary"
	"fmt"
	"sort"

	"waferbyte/wbl/compiler-v3/target/x86_64/machine"
)

type SectionPlacement struct {
	Name      string
	Bytes     []byte
	BSSSize   uint64
	Align     uint64
	FileOff   uint64
	Addr      uint64
	Index     int
	FileSize  uint64
	VirtSize  uint64
	Writeable bool
	Exec      bool
}

type Symbol struct {
	Name    string
	Section string
	Offset  uint64
	Addr    uint64
	Global  bool
	BSS     bool
	Index   int
	Defined bool
}

type Layout struct {
	Sections []SectionPlacement
	Symbols  map[string]Symbol
}

func AlignUp(value uint64, align uint64) (uint64, error) {
	if align == 0 {
		return 0, fmt.Errorf("invalid zero alignment")
	}
	if align == 1 {
		return value, nil
	}
	rem := value % align
	if rem == 0 {
		return value, nil
	}
	add := align - rem
	if value > ^uint64(0)-add {
		return 0, fmt.Errorf("alignment overflow")
	}
	return value + add, nil
}

func DefaultSectionAlign(section machine.EncodedSection) uint64 {
	if section.Alignment > 0 {
		return section.Alignment
	}
	switch section.Name {
	case ".text":
		return 16
	default:
		return 8
	}
}

func BuildSymbols(program machine.EncodedProgram, sections []SectionPlacement) (map[string]Symbol, error) {
	sectionByName := map[string]SectionPlacement{}
	for _, section := range sections {
		sectionByName[section.Name] = section
	}
	out := map[string]Symbol{}
	for _, sym := range program.Symbols {
		section, ok := sectionByName[sym.Section]
		if !ok {
			return nil, fmt.Errorf("symbol %s references missing section %s", sym.Name, sym.Section)
		}
		addr, err := CheckedAdd(section.Addr, uint64(sym.Offset))
		if err != nil {
			return nil, fmt.Errorf("symbol %s address overflow: %w", sym.Name, err)
		}
		if _, exists := out[sym.Name]; exists {
			return nil, fmt.Errorf("duplicate symbol %q", sym.Name)
		}
		out[sym.Name] = Symbol{Name: sym.Name, Section: sym.Section, Offset: uint64(sym.Offset), Addr: addr, Global: sym.Global, BSS: sym.BSS, Defined: true}
	}
	for _, fixup := range program.Fixups {
		if _, ok := out[fixup.Target]; !ok {
			out[fixup.Target] = Symbol{Name: fixup.Target, Global: true, Defined: false}
		}
	}
	return out, nil
}

func CheckedAdd(a uint64, b uint64) (uint64, error) {
	if a > ^uint64(0)-b {
		return 0, fmt.Errorf("addition overflow")
	}
	return a + b, nil
}

func CheckedMul(a uint64, b uint64) (uint64, error) {
	if a != 0 && b > ^uint64(0)/a {
		return 0, fmt.Errorf("multiplication overflow")
	}
	return a * b, nil
}

func ApplyFixups(sectionBytes map[string][]byte, sectionAddrs map[string]uint64, symbols map[string]Symbol, fixups []machine.Fixup, allowUndefined bool) ([]uint64, error) {
	var abs64Locations []uint64
	for _, fixup := range fixups {
		bytes, ok := sectionBytes[fixup.Section]
		if !ok {
			return nil, fmt.Errorf("fixup references missing section %s", fixup.Section)
		}
		fieldSize := fixupFieldSize(fixup.Kind)
		if fieldSize == 0 {
			return nil, fmt.Errorf("unknown fixup kind %s", fixup.Kind)
		}
		if fixup.Offset < 0 || fixup.Offset+fieldSize > len(bytes) {
			return nil, fmt.Errorf("fixup %s at %s+%d outside section", fixup.Kind, fixup.Section, fixup.Offset)
		}
		target, ok := symbols[fixup.Target]
		if !ok || !target.Defined {
			if allowUndefined {
				continue
			}
			return nil, fmt.Errorf("unresolved symbol %q", fixup.Target)
		}
		placeBase, ok := sectionAddrs[fixup.Section]
		if !ok {
			return nil, fmt.Errorf("missing address for section %s", fixup.Section)
		}
		place, err := CheckedAdd(placeBase, uint64(fixup.Offset))
		if err != nil {
			return nil, err
		}
		switch fixup.Kind {
		case machine.FixupRel32:
			value, err := ResolvedRel32Value(fixup, target.Addr, place)
			if err != nil {
				return nil, err
			}
			if value < 0 || value > 0xffffffff {
				if value >= -2147483648 && value <= 2147483647 {
					binary.LittleEndian.PutUint32(bytes[fixup.Offset:], uint32(int32(value)))
				} else {
					return nil, fmt.Errorf("%s relocation overflow for %s", fixup.Kind, fixup.Target)
				}
			} else {
				binary.LittleEndian.PutUint32(bytes[fixup.Offset:], uint32(value))
			}
		case machine.FixupAbs32:
			value, err := ResolvedAbsValue(fixup, target.Addr)
			if err != nil {
				return nil, err
			}
			if value > 0xffffffff {
				return nil, fmt.Errorf("%s relocation overflow for %s", fixup.Kind, fixup.Target)
			}
			binary.LittleEndian.PutUint32(bytes[fixup.Offset:], uint32(value))
		case machine.FixupAbs64:
			value, err := ResolvedAbsValue(fixup, target.Addr)
			if err != nil {
				return nil, err
			}
			binary.LittleEndian.PutUint64(bytes[fixup.Offset:], value)
			abs64Locations = append(abs64Locations, place)
		}
	}
	sort.Slice(abs64Locations, func(i, j int) bool { return abs64Locations[i] < abs64Locations[j] })
	return abs64Locations, nil
}

func fixupFieldSize(kind machine.FixupKind) int {
	switch kind {
	case machine.FixupRel32, machine.FixupAbs32:
		return 4
	case machine.FixupAbs64:
		return 8
	default:
		return 0
	}
}

func ResolvedRel32Value(fixup machine.Fixup, symbolAddr uint64, place uint64) (int64, error) {
	const maxInt64 = uint64(1<<63 - 1)
	if fixup.Kind != machine.FixupRel32 {
		return 0, fmt.Errorf("fixup kind %s is not PC_REL_32", fixup.Kind)
	}
	if symbolAddr > maxInt64 || place > maxInt64 {
		return 0, fmt.Errorf("PC_REL_32 address exceeds signed calculation range")
	}
	return int64(symbolAddr) + fixup.Addend - int64(place), nil
}

func ResolvedAbsValue(fixup machine.Fixup, symbolAddr uint64) (uint64, error) {
	switch fixup.Kind {
	case machine.FixupAbs64, machine.FixupAbs32:
	default:
		return 0, fmt.Errorf("fixup kind %s is not absolute", fixup.Kind)
	}
	return addSigned(symbolAddr, fixup.Addend)
}

func ResolvedFixupValue(fixup machine.Fixup, symbolAddr uint64, place uint64) (int64, error) {
	switch fixup.Kind {
	case machine.FixupRel32:
		return ResolvedRel32Value(fixup, symbolAddr, place)
	case machine.FixupAbs64, machine.FixupAbs32:
		value, err := ResolvedAbsValue(fixup, symbolAddr)
		if err != nil {
			return 0, err
		}
		if value > uint64(1<<63-1) {
			return 0, fmt.Errorf("absolute fixup exceeds signed compatibility range")
		}
		return int64(value), nil
	default:
		return 0, fmt.Errorf("unknown fixup kind %s", fixup.Kind)
	}
}

func addSigned(base uint64, addend int64) (uint64, error) {
	if addend >= 0 {
		return CheckedAdd(base, uint64(addend))
	}
	var magnitude uint64
	if addend == -1<<63 {
		magnitude = 1 << 63
	} else {
		magnitude = uint64(-addend)
	}
	if base < magnitude {
		return 0, fmt.Errorf("absolute fixup underflow")
	}
	return base - magnitude, nil
}

func CloneSectionBytes(program machine.EncodedProgram) map[string][]byte {
	out := map[string][]byte{}
	for _, section := range program.Sections {
		out[section.Name] = append([]byte(nil), section.Bytes...)
	}
	return out
}

func SectionAddrs(sections []SectionPlacement) map[string]uint64 {
	out := map[string]uint64{}
	for _, section := range sections {
		out[section.Name] = section.Addr
	}
	return out
}
