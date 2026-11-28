// Package radix plans editor-only radix entry replacements. WBL's grammar is
// unchanged: lexical ownership and expression positions come from its pinned
// frontend; only the temporary spelling of a numeric token is adapted here.
package radix

import (
	"context"
	"crypto/sha256"
	"fmt"
	"math/big"
	"reflect"
	"strings"

	"waferbyte/sdk/developer-tools/wblls/position"
	"waferbyte/sdk/developer-tools/wblls/protocol"
	"waferbyte/wbl/compiler-v3/ast"
	"waferbyte/wbl/compiler-v3/lexer"
	"waferbyte/wbl/compiler-v3/parser"
	"waferbyte/wbl/compiler-v3/source"
	"waferbyte/wbl/compiler-v3/token"
)

const MaxMagnitude = "18446744073709551615"

type Edit struct {
	Range  protocol.Range `json:"range"`
	Before string         `json:"before"`
	After  string         `json:"after"`
}
type Issue struct {
	Range   protocol.Range `json:"range"`
	Code    string         `json:"code"`
	Message string         `json:"message"`
}
type Plan struct {
	Schema  int     `json:"schema"`
	Version int     `json:"version"`
	SHA256  string  `json:"sha256"`
	Edits   []Edit  `json:"edits"`
	Issues  []Issue `json:"issues"`
}
type candidate struct{ start, end int }

// Analyze is read-only. Edits are independently bounded, in source order. Any
// lexical ambiguity prevents all edits. A malformed statement prevents edits in
// that statement; controlled Save refuses the whole plan when Issues is nonempty.
func Analyze(ctx context.Context, text []byte, version int) (Plan, error) {
	p := Plan{Schema: 1, Version: version, SHA256: fmt.Sprintf("%x", sha256.Sum256(text)), Edits: []Edit{}, Issues: []Issue{}}
	cs := candidates(text)
	if len(cs) == 0 {
		return p, ctx.Err()
	}
	idx := position.NewIndex(text)
	masked := append([]byte(nil), text...)
	for _, c := range cs {
		// 0b is also a legitimate zero-byte storage declaration, not a radix token.
		if c.end-c.start == 2 && text[c.start+1] == 'b' {
			continue
		}
		for i := c.start; i < c.end; i++ {
			masked[i] = '0'
		}
	}
	file := source.File{Name: "<radix-authoring>", Text: string(masked)}
	ts, diag := lexer.ScanAll(file)
	if diag != nil {
		p.Issues = append(p.Issues, Issue{Range: idx.Range(diag.Span.Start.Offset, diag.Span.End.Offset), Code: "E-RADIX-CONTEXT", Message: "Radix conversion deferred: fix the source lexical error first (" + diag.Message + ")."})
		return p, ctx.Err()
	}
	// Token grouping uses the frontend's logical newlines, including its comment
	// and continuation rules. Parse candidate statements only, allowing incomplete
	// surrounding function bodies during editing without guessing expression syntax.
	ci := 0
	for start := 0; start < len(ts); {
		end := start
		for end < len(ts) && ts[end].Kind != token.Newline && ts[end].Kind != token.EOF {
			end++
		}
		if end == start {
			start++
			continue
		}
		lo, hi := ts[start].Span.Start.Offset, ts[end-1].Span.End.Offset
		for ci < len(cs) && cs[ci].end <= lo {
			ci++
		}
		var eligible []candidate
		j := start
		for n := ci; n < len(cs) && cs[n].start < hi; n++ {
			c := cs[n]
			if c.start < lo || ts[start].Kind == token.KeywordImport {
				continue
			}
			// Merge ordered spans in linear time, including large pasted lists.
			// Comments have no token; strings/identifiers own their whole spans.
			for j < end && ts[j].Span.Start.Offset < c.start {
				j++
			}
			if j < end && ts[j].Span.Start.Offset == c.start && ts[j].Kind == token.DecimalInteger {
				eligible = append(eligible, c)
			}
		}
		if len(eligible) > 0 {
			if err := ctx.Err(); err != nil {
				return p, err
			}
			snippet := string(masked[lo:hi]) + "\n"
			switch ts[start].Kind {
			case token.KeywordIf:
				snippet += "end if\n"
			case token.KeywordDo:
				snippet += "loop\n"
			case token.KeywordGet, token.KeywordSet:
				if start+1 < end && (ts[start+1].Kind == token.KeywordFrom || ts[start+1].Kind == token.KeywordTo) {
					snippet += "done\n"
				}
			}
			sf := source.File{Name: file.Name, Text: snippet}
			st, sd := lexer.ScanAll(sf)
			var tree *ast.Program
			if sd == nil {
				tree, sd = parser.Parse(sf, st)
			}
			// Only DecimalLiteralExpr nodes authorize numeric replacement. Storage
			// amounts, declaration names and result names are not numeric expressions.
			expressions := map[int]int{}
			storage := map[int]int{}
			if sd == nil {
				collect(reflect.ValueOf(tree), lo, expressions, storage)
			}
			for _, c := range eligible {
				raw := string(text[c.start:c.end])
				if stop, ok := storage[c.start]; ok && c.end <= stop {
					continue
				}
				issue := func(code, msg string) {
					p.Issues = append(p.Issues, Issue{Range: idx.Range(c.start, c.end), Code: code, Message: msg})
				}
				if len(raw) == 2 {
					issue("E-RADIX-INCOMPLETE", "Complete the radix token with digits, or remove its prefix.")
					continue
				}
				base := 16
				if raw[1] == 'b' || raw[1] == 'B' {
					base = 2
				}
				value, ok := new(big.Int).SetString(raw[2:], base)
				if !ok || !digits(raw[2:], base) {
					issue("E-RADIX-DIGITS", "Invalid digits in radix entry; no prefix was converted.")
					continue
				}
				if !value.IsUint64() {
					issue("E-RADIX-RANGE", "Magnitude exceeds the supported native decimal literal maximum "+MaxMagnitude+"; value was not truncated.")
					continue
				}
				if sd != nil || expressions[c.start] != c.end {
					issue("E-RADIX-CONTEXT", "Radix entry is not in a complete ordinary binary-value expression; correct the statement before conversion.")
					continue
				}
				p.Edits = append(p.Edits, Edit{Range: idx.Range(c.start, c.end), Before: raw, After: value.String()})
			}
		}
		start = end + 1
	}
	return p, ctx.Err()
}

// collect traverses the authenticated AST structurally, so newly added AST
// containers do not require another grammar in this authoring adapter. Only the
// two explicitly recognized node types grant replacement/protection authority.
func collect(v reflect.Value, base int, expr, storage map[int]int) {
	if !v.IsValid() {
		return
	}
	if v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer {
		if !v.IsNil() {
			collect(v.Elem(), base, expr, storage)
		}
		return
	}
	if v.CanInterface() {
		switch n := v.Interface().(type) {
		case ast.AssignmentStmt:
			if n.View {
				return
			}
		case ast.DecimalLiteralExpr:
			expr[base+n.Span.Start.Offset] = base + n.Span.End.Offset
			return
		case ast.StorageSpec:
			storage[base+n.Span.Start.Offset] = base + n.Span.End.Offset
			return
		case source.Span, source.Position:
			return
		}
	}
	switch v.Kind() {
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			collect(v.Field(i), base, expr, storage)
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			collect(v.Index(i), base, expr, storage)
		}
	}
}
func candidates(text []byte) []candidate {
	var out []candidate
	for i := 0; i+1 < len(text); i++ {
		if text[i] != '0' || !strings.ContainsRune("xXbB", rune(text[i+1])) || (i > 0 && word(text[i-1])) {
			continue
		}
		end := i + 2
		for end < len(text) && word(text[end]) {
			end++
		}
		out = append(out, candidate{i, end})
		i = end - 1
	}
	return out
}
func word(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b >= 128
}
func digits(s string, base int) bool {
	for _, b := range []byte(s) {
		if b >= '0' && b <= '1' {
			continue
		}
		if base == 16 && (b >= '2' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F') {
			continue
		}
		return false
	}
	return len(s) > 0
}
