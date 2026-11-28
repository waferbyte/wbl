package server

import (
	"fmt"
	"waferbyte/sdk/developer-tools/wblls/position"
	"waferbyte/sdk/developer-tools/wblls/protocol"
)

type documentChange struct {
	Text  string          `json:"text"`
	Range *protocol.Range `json:"range,omitempty"`
}

// LSP changes are applied sequentially to a private candidate. The caller only
// publishes a revision after every range has validated. Full snapshots remain
// supported, including existing clients and diagnostic recovery fixtures.
func applyDocumentChanges(original []byte, changes []documentChange) ([]byte, error) {
	if len(changes) > 1 {
		// Editor replacement batches arrive in descending nonoverlapping order.
		// Their coordinates all refer to the original snapshot; apply in one
		// linear construction instead of rescanning/copying the file per token.
		idx := position.NewIndex(original)
		type replacement struct {
			a, b int
			text string
		}
		edits := make([]replacement, 0, len(changes))
		previous := len(original) + 1
		ordered := true
		size := len(original)
		for _, change := range changes {
			if change.Range == nil {
				ordered = false
				break
			}
			a, b := idx.ByteOffset(change.Range.Start), idx.ByteOffset(change.Range.End)
			valid := func(p protocol.Position, offset int) bool {
				return p.Line >= 0 && p.Character >= 0 && idx.Position(offset) == p && offset <= idx.LineEndByte(p.Line)
			}
			if b < a || b > previous || !valid(change.Range.Start, a) || !valid(change.Range.End, b) {
				ordered = false
				break
			}
			edits = append(edits, replacement{a, b, change.Text})
			previous = a
			size += len(change.Text) - (b - a)
		}
		if ordered {
			out := make([]byte, 0, size)
			cursor := 0
			for i := len(edits) - 1; i >= 0; i-- {
				e := edits[i]
				out = append(out, original[cursor:e.a]...)
				out = append(out, e.text...)
				cursor = e.b
			}
			out = append(out, original[cursor:]...)
			return out, nil
		}
	}
	text := original
	for _, change := range changes {
		if change.Range == nil {
			text = []byte(change.Text)
			continue
		}
		idx := position.NewIndex(text)
		a, b := idx.ByteOffset(change.Range.Start), idx.ByteOffset(change.Range.End)
		valid := func(p protocol.Position, offset int) bool {
			return p.Line >= 0 && p.Character >= 0 && idx.Position(offset) == p && offset <= idx.LineEndByte(p.Line)
		}
		if b < a || !valid(change.Range.Start, a) || !valid(change.Range.End, b) {
			return nil, fmt.Errorf("invalid UTF-16 document range")
		}
		next := make([]byte, 0, a+len(change.Text)+len(text)-b)
		next = append(next, text[:a]...)
		next = append(next, change.Text...)
		next = append(next, text[b:]...)
		text = next
	}
	return text, nil
}
