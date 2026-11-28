package lexer

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"waferbyte/wbl/compiler-v3/diagnostics"
	"waferbyte/wbl/compiler-v3/source"
	"waferbyte/wbl/compiler-v3/token"
)

// DecodeUTF8Literal never normalizes Unicode or appends a terminator.
// Token.Lexeme remains the exact quoted source, including escape spellings.
func DecodeUTF8Literal(raw string) (string, error) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", fmt.Errorf("unterminated UTF-8 literal")
	}
	var out strings.Builder
	for i := 1; i < len(raw)-1; {
		b := raw[i]
		if b == '\n' || b == '\r' {
			return "", fmt.Errorf("raw multiline UTF-8 literals are unsupported; use \\n or \\r")
		}
		if b == '"' {
			return "", fmt.Errorf("unescaped quotation mark in UTF-8 literal")
		}
		if b == '\\' {
			i++
			if i >= len(raw)-1 {
				return "", fmt.Errorf("unterminated escape in UTF-8 literal")
			}
			decoded, ok := decodeLiteralEscape(raw[i])
			if !ok {
				return "", fmt.Errorf("invalid UTF-8 literal escape \\%c", raw[i])
			}
			out.WriteByte(decoded)
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(raw[i : len(raw)-1])
		if r == utf8.RuneError && n == 1 {
			return "", fmt.Errorf("invalid UTF-8 inside quoted literal")
		}
		if b < 32 {
			return "", fmt.Errorf("raw control byte in UTF-8 literal; use an escape")
		}
		out.WriteString(raw[i : i+n])
		i += n
	}
	return out.String(), nil
}

type literalRegion struct {
	Span   source.Span
	Closed bool
}

func decodeLiteralEscape(b byte) (byte, bool) {
	switch b {
	case '"', '\\':
		return b, true
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case '0':
		return 0, true
	}
	return 0, false
}

func (s *Scanner) scanUTF8Literal() (token.Token, *diagnostics.Diagnostic) {
	start, offset := s.position(), s.offset
	closed := false
	defer func() {
		s.literalSpans = append(s.literalSpans, literalRegion{
			Span: source.Span{Start: start, End: s.position()}, Closed: closed,
		})
	}()
	var first *diagnostics.Diagnostic
	mark := func(pos source.Position, message string) {
		if first == nil {
			first = s.diagAt(pos, message)
		}
	}
	s.advanceRune()
	for !s.atEnd() {
		b := s.peekByte(0)
		if b == '\n' || b == '\r' {
			if first != nil {
				return token.Token{}, first
			}
			return token.Token{}, s.diagAt(start, "unterminated UTF-8 literal; raw multiline literals are unsupported")
		}
		r, n := utf8.DecodeRuneInString(s.text[s.offset:])
		if r == utf8.RuneError && n == 1 {
			mark(s.position(), "invalid UTF-8 inside quoted literal")
			s.advanceRune()
			continue
		}
		if b == '"' {
			s.advanceRune()
			closed = true
			if first != nil {
				return token.Token{}, first
			}
			raw := s.text[offset:s.offset]
			if _, err := DecodeUTF8Literal(raw); err != nil {
				return token.Token{}, s.diagAt(start, err.Error())
			}
			return token.Token{Kind: token.UTF8Literal, Lexeme: raw,
				Span: source.Span{Start: start, End: s.position()}}, nil
		}
		if b == '\\' {
			escape := s.position()
			s.advanceRune()
			if s.atEnd() {
				break
			}
			if s.peekByte(0) == '\n' || s.peekByte(0) == '\r' {
				mark(escape, "line continuation inside UTF-8 literal is unsupported")
				return token.Token{}, first
			}
			r, n = utf8.DecodeRuneInString(s.text[s.offset:])
			if r == utf8.RuneError && n == 1 {
				mark(s.position(), "invalid UTF-8 inside quoted literal")
			} else if _, ok := decodeLiteralEscape(s.peekByte(0)); !ok {
				mark(escape, fmt.Sprintf("invalid UTF-8 literal escape \\%c", r))
			}
			s.advanceRune()
			continue
		}
		if b < 32 {
			mark(s.position(), "raw control byte in UTF-8 literal; use an escape")
		}
		s.advanceRune()
	}
	if first != nil {
		return token.Token{}, first
	}
	return token.Token{}, s.diagAt(start, "unterminated UTF-8 literal")
}

// WithinUTF8Literal reuses the real scanner and its recovery boundaries. It
// never accepts invalid source: only the editing context survives a diagnostic.
func WithinUTF8Literal(file source.File, byteOffset int) bool {
	s := Scanner{file: file, text: file.Text, line: 1, column: 1}
	for !s.atEnd() {
		before := s.offset
		_, d := s.scanAll()
		if d == nil || s.atEnd() {
			break
		}
		if s.offset == before {
			s.advanceRune()
		}
	}
	for _, region := range s.literalSpans {
		span := region.Span
		if byteOffset > span.Start.Offset &&
			(byteOffset < span.End.Offset || (!region.Closed && byteOffset == span.End.Offset)) {
			return true
		}
	}
	return false
}
