package position

import (
	"sort"
	"unicode/utf8"

	"waferbyte/sdk/developer-tools/wblls/protocol"
)

type Index struct {
	text      []byte
	lineStart []int
}

func NewIndex(text []byte) *Index {
	cp := append([]byte(nil), text...)
	idx := &Index{text: cp, lineStart: []int{0}}
	for i, b := range cp {
		if b == '\n' {
			idx.lineStart = append(idx.lineStart, i+1)
		}
	}
	return idx
}

func (i *Index) ByteOffset(pos protocol.Position) int {
	if i == nil || len(i.lineStart) == 0 {
		return 0
	}
	line := clamp(pos.Line, 0, len(i.lineStart)-1)
	start := i.lineStart[line]
	end := len(i.text)
	if line+1 < len(i.lineStart) {
		end = i.lineStart[line+1]
	}
	offset := start
	units := 0
	for offset < end {
		r, size := utf8.DecodeRune(i.text[offset:end])
		if r == '\n' {
			break
		}
		if size <= 0 {
			size = 1
		}
		width := 1
		if r == utf8.RuneError && size == 1 {
			width = 1
		} else if r > 0xFFFF {
			width = 2
		}
		if units+width > pos.Character {
			break
		}
		units += width
		offset += size
	}
	return offset
}

func (i *Index) Position(offset int) protocol.Position {
	if i == nil || len(i.lineStart) == 0 {
		return protocol.Position{}
	}
	offset = clamp(offset, 0, len(i.text))
	line := sort.Search(len(i.lineStart), func(n int) bool { return i.lineStart[n] > offset }) - 1
	if line < 0 {
		line = 0
	}
	start := i.lineStart[line]
	char := utf16Units(i.text[start:offset])
	return protocol.Position{Line: line, Character: char}
}

func (i *Index) Range(start, end int) protocol.Range {
	if end < start {
		end = start
	}
	return protocol.Range{Start: i.Position(start), End: i.Position(end)}
}

func (i *Index) UTF16Length(start, end int) int {
	if end < start {
		return 0
	}
	return utf16Units(i.text[clamp(start, 0, len(i.text)):clamp(end, 0, len(i.text))])
}

func (i *Index) LineEndByte(line int) int {
	if i == nil || len(i.lineStart) == 0 {
		return 0
	}
	line = clamp(line, 0, len(i.lineStart)-1)
	end := len(i.text)
	if line+1 < len(i.lineStart) {
		end = i.lineStart[line+1]
	}
	for end > i.lineStart[line] && (i.text[end-1] == '\n' || i.text[end-1] == '\r') {
		end--
	}
	return end
}

func utf16Units(raw []byte) int {
	units := 0
	for len(raw) > 0 {
		r, size := utf8.DecodeRune(raw)
		if size <= 0 {
			size = 1
		}
		if r > 0xFFFF {
			units += 2
		} else {
			units++
		}
		raw = raw[size:]
	}
	return units
}

func clamp(v, min, max int) int {
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}
