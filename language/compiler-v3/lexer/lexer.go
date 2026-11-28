package lexer

import (
	"fmt"
	"unicode/utf8"

	"waferbyte/wbl/compiler-v3/diagnostics"
	"waferbyte/wbl/compiler-v3/source"
	"waferbyte/wbl/compiler-v3/token"
)

const categoryLex = "E-LEX"

// Scanner converts V3 source text into deterministic tokens.
type Scanner struct {
	file         source.File
	text         string
	offset       int
	line         int
	column       int
	literalSpans []literalRegion
}

// ScanAll lexes a complete file and returns either tokens or one diagnostic.
func ScanAll(file source.File) ([]token.Token, *diagnostics.Diagnostic) {
	scanner := Scanner{
		file:   file,
		text:   file.Text,
		line:   1,
		column: 1,
	}
	return scanner.scanAll()
}

func (s *Scanner) scanAll() ([]token.Token, *diagnostics.Diagnostic) {
	var tokens []token.Token
	for {
		if s.atEnd() {
			pos := s.position()
			tokens = append(tokens, token.Token{Kind: token.EOF, Span: source.Span{Start: pos, End: pos}})
			return tokens, nil
		}
		if s.column == 1 && s.startsWith("..") {
			if diag := s.skipBlockComment(); diag != nil {
				return nil, diag
			}
			continue
		}
		if s.column == 1 && s.peekByte(0) == '.' {
			s.skipLineComment(false)
			continue
		}
		if isHorizontalSpace(s.peekByte(0)) {
			s.advanceRune()
			continue
		}
		if s.peekByte(0) == '\n' || s.peekByte(0) == '\r' {
			tok, diag := s.scanNewline()
			if diag != nil {
				return nil, diag
			}
			tokens = append(tokens, tok)
			continue
		}
		if s.peekByte(0) == '~' {
			tok, ok, diag := s.scanLineContinuation()
			if diag != nil {
				return nil, diag
			}
			if ok {
				tokens = append(tokens, tok)
				continue
			}
		}
		if s.peekByte(0) == '.' {
			if s.isInlineCommentDot() {
				// Preserve a code line's terminator. Comment-only lines keep
				// their historical elision, including after an explicit '~'.
				hasCode := len(tokens) > 0 && tokens[len(tokens)-1].Span.Start.Line == s.line
				s.skipLineComment(hasCode)
				continue
			}
		}
		ch, _ := s.peekRune(0)
		if s.peekByte(0) == '"' {
			tok, diag := s.scanUTF8Literal()
			if diag != nil {
				return nil, diag
			}
			tokens = append(tokens, tok)
			continue
		}
		if isHexDigit(ch) && s.hasSHA256AtCurrent() {
			tokens = append(tokens, s.scanSHA256())
			continue
		}
		if isDigit(ch) {
			tok, diag := s.scanDecimal()
			if diag != nil {
				return nil, diag
			}
			tokens = append(tokens, tok)
			continue
		}
		if isIdentifierStart(ch) {
			tokens = append(tokens, s.scanIdentifier())
			continue
		}
		tok, ok, diag := s.scanPunctuation()
		if diag != nil {
			return nil, diag
		}
		if ok {
			tokens = append(tokens, tok)
			continue
		}
		return nil, s.diagAtCurrent(fmt.Sprintf("invalid WBL source byte 0x%02x", s.peekByte(0)))
	}
}

func (s *Scanner) scanIdentifier() token.Token {
	start := s.position()
	startOffset := s.offset
	for !s.atEnd() {
		ch, _ := s.peekRune(0)
		if !isIdentifierPart(ch) {
			break
		}
		s.advanceRune()
	}
	lexeme := s.text[startOffset:s.offset]
	kind := token.Identifier
	if keyword, ok := token.Keywords[lexeme]; ok {
		kind = keyword
	} else if IsHardwareName(lexeme) {
		kind = token.HardwareIdentifier
	}
	return token.Token{Kind: kind, Lexeme: lexeme, Span: source.Span{Start: start, End: s.position()}}
}

func (s *Scanner) scanDecimal() (token.Token, *diagnostics.Diagnostic) {
	start := s.position()
	startOffset := s.offset
	if s.peekByte(0) == '0' && (s.peekByte(1) == 'x' || s.peekByte(1) == 'X') {
		return token.Token{}, s.diagAt(start, "persistent hexadecimal numeric source is not canonical WBL; use decimal")
	}
	// A zero byte-storage amount followed by the existing b suffix is not
	// a binary numeric literal. Binary-prefixed digit sequences remain invalid;
	// bare 0b in an expression is still rejected by the expression grammar.
	if s.peekByte(0) == '0' && (s.peekByte(1) == 'b' || s.peekByte(1) == 'B') && isDigit(rune(s.peekByte(2))) {
		return token.Token{}, s.diagAt(start, "persistent binary numeric source is not canonical WBL; use decimal")
	}
	for !s.atEnd() {
		ch, _ := s.peekRune(0)
		if !isDigit(ch) {
			break
		}
		s.advanceRune()
	}
	if !s.atEnd() {
		ch, _ := s.peekRune(0)
		if isIdentifierStart(ch) && !s.hasStorageSuffixAtCurrent() {
			return token.Token{}, s.diagAtCurrent("malformed numeric literal")
		}
	}
	return token.Token{Kind: token.DecimalInteger, Lexeme: s.text[startOffset:s.offset], Span: source.Span{Start: start, End: s.position()}}, nil
}

func (s *Scanner) scanSHA256() token.Token {
	start := s.position()
	startOffset := s.offset
	for i := 0; i < 64; i++ {
		s.advanceRune()
	}
	return token.Token{Kind: token.SHA256, Lexeme: s.text[startOffset:s.offset], Span: source.Span{Start: start, End: s.position()}}
}

func (s *Scanner) scanPunctuation() (token.Token, bool, *diagnostics.Diagnostic) {
	start := s.position()
	startOffset := s.offset
	kind := token.EOF
	width := 1
	switch s.peekByte(0) {
	case '(':
		kind = token.LeftParen
	case ')':
		kind = token.RightParen
	case ',':
		kind = token.Comma
	case '.':
		kind = token.Dot
	case '+':
		kind = token.Plus
	case '-':
		kind = token.Minus
	case '*':
		kind = token.Star
	case '/':
		kind = token.Slash
	case '%':
		kind = token.Percent
	case '=':
		kind = token.Equal
	case '!':
		kind = token.Bang
	case '>':
		if s.peekByte(1) == '=' {
			kind = token.GreaterEqual
			width = 2
		} else {
			kind = token.Greater
		}
	case '<':
		if s.peekByte(1) == '=' {
			kind = token.LessEqual
			width = 2
		} else {
			kind = token.Less
		}
	default:
		return token.Token{}, false, nil
	}
	for i := 0; i < width; i++ {
		s.advanceRune()
	}
	return token.Token{Kind: kind, Lexeme: s.text[startOffset:s.offset], Span: source.Span{Start: start, End: s.position()}}, true, nil
}

func (s *Scanner) scanNewline() (token.Token, *diagnostics.Diagnostic) {
	start := s.position()
	startOffset := s.offset
	if s.peekByte(0) == '\r' && s.peekByte(1) != '\n' {
		return token.Token{}, s.diagAt(start, "bare carriage return is not a valid WBL newline")
	}
	if s.peekByte(0) == '\r' {
		s.advanceNewline(2)
	} else {
		s.advanceNewline(1)
	}
	return token.Token{Kind: token.Newline, Lexeme: s.text[startOffset:s.offset], Span: source.Span{Start: start, End: s.position()}}, nil
}

func (s *Scanner) scanLineContinuation() (token.Token, bool, *diagnostics.Diagnostic) {
	start := s.position()
	startOffset := s.offset
	if s.peekByte(1) == '\n' {
		s.advanceRune()
		s.advanceNewline(1)
		return token.Token{Kind: token.LineContinuation, Lexeme: s.text[startOffset:s.offset], Span: source.Span{Start: start, End: s.position()}}, true, nil
	}
	if s.peekByte(1) == '\r' && s.peekByte(2) == '\n' {
		s.advanceRune()
		s.advanceNewline(2)
		return token.Token{Kind: token.LineContinuation, Lexeme: s.text[startOffset:s.offset], Span: source.Span{Start: start, End: s.position()}}, true, nil
	}
	return token.Token{}, false, s.diagAt(start, "line continuation marker must appear at absolute end of line")
}

func (s *Scanner) skipLineComment(preserveNewline bool) {
	for !s.atEnd() && s.peekByte(0) != '\n' && s.peekByte(0) != '\r' {
		s.advanceRune()
	}
	if !preserveNewline && !s.atEnd() {
		if s.peekByte(0) == '\r' && s.peekByte(1) == '\n' {
			s.advanceNewline(2)
		} else if s.peekByte(0) == '\n' {
			s.advanceNewline(1)
		}
	}
}

func (s *Scanner) skipBlockComment() *diagnostics.Diagnostic {
	start := s.position()
	s.advanceRune()
	s.advanceRune()
	for !s.atEnd() && s.peekByte(0) != '\n' && s.peekByte(0) != '\r' {
		s.advanceRune()
	}
	if !s.atEnd() {
		if s.peekByte(0) == '\r' && s.peekByte(1) == '\n' {
			s.advanceNewline(2)
		} else if s.peekByte(0) == '\n' {
			s.advanceNewline(1)
		} else {
			return s.diagAtCurrent("bare carriage return is not a valid WBL newline")
		}
	}
	for !s.atEnd() {
		if s.column == 1 && s.startsWith("..") {
			s.advanceRune()
			s.advanceRune()
			for !s.atEnd() && s.peekByte(0) != '\n' && s.peekByte(0) != '\r' {
				s.advanceRune()
			}
			if !s.atEnd() {
				if s.peekByte(0) == '\r' && s.peekByte(1) == '\n' {
					s.advanceNewline(2)
				} else if s.peekByte(0) == '\n' {
					s.advanceNewline(1)
				} else {
					return s.diagAtCurrent("bare carriage return is not a valid WBL newline")
				}
			}
			return nil
		}
		if s.peekByte(0) == '\r' && s.peekByte(1) != '\n' {
			return s.diagAtCurrent("bare carriage return is not a valid WBL newline")
		}
		if s.peekByte(0) == '\n' {
			s.advanceNewline(1)
		} else if s.peekByte(0) == '\r' {
			s.advanceNewline(2)
		} else {
			s.advanceRune()
		}
	}
	return s.diagAt(start, "unterminated block comment")
}

func (s *Scanner) isInlineCommentDot() bool {
	if s.offset == 0 {
		return true
	}
	prev := s.text[s.offset-1]
	next := s.peekByte(1)
	return isHorizontalSpace(prev) && (next == 0 || isHorizontalSpace(next) || next == '\n' || next == '\r')
}

func (s *Scanner) atEnd() bool {
	return s.offset >= len(s.text)
}

func (s *Scanner) startsWith(prefix string) bool {
	return len(s.text)-s.offset >= len(prefix) && s.text[s.offset:s.offset+len(prefix)] == prefix
}

func (s *Scanner) position() source.Position {
	return source.Position{Offset: s.offset, Line: s.line, Column: s.column}
}

func (s *Scanner) peekByte(ahead int) byte {
	index := s.offset + ahead
	if index < 0 || index >= len(s.text) {
		return 0
	}
	return s.text[index]
}

func (s *Scanner) peekRune(ahead int) (rune, int) {
	index := s.offset + ahead
	if index >= len(s.text) {
		return 0, 0
	}
	r, width := utf8.DecodeRuneInString(s.text[index:])
	if r == utf8.RuneError && width == 1 {
		return rune(s.text[index]), 1
	}
	return r, width
}

func (s *Scanner) advanceRune() {
	if s.atEnd() {
		return
	}
	_, width := s.peekRune(0)
	if width <= 0 {
		width = 1
	}
	s.offset += width
	s.column++
}

func (s *Scanner) advanceNewline(width int) {
	s.offset += width
	s.line++
	s.column = 1
}

func (s *Scanner) diagAtCurrent(message string) *diagnostics.Diagnostic {
	return s.diagAt(s.position(), message)
}

func (s *Scanner) diagAt(position source.Position, message string) *diagnostics.Diagnostic {
	return &diagnostics.Diagnostic{
		Category: categoryLex,
		File:     s.file.Name,
		Span:     source.Span{Start: position, End: position},
		Message:  message,
	}
}

func isHorizontalSpace(b byte) bool {
	return b == ' ' || b == '\t'
}

func isDigit(r rune) bool {
	return r >= '0' && r <= '9'
}

func isHexDigit(r rune) bool {
	return isDigit(r) || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func isIdentifierStart(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_'
}

func isIdentifierPart(r rune) bool {
	return isIdentifierStart(r) || isDigit(r)
}

func (s *Scanner) hasSHA256AtCurrent() bool {
	if len(s.text)-s.offset < 64 {
		return false
	}
	sawHexLetter := false
	for i := 0; i < 64; i++ {
		ch := rune(s.text[s.offset+i])
		if !isHexDigit(ch) {
			return false
		}
		if (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F') {
			sawHexLetter = true
		}
	}
	if !sawHexLetter {
		return false
	}
	if len(s.text) == s.offset+64 {
		return true
	}
	next := rune(s.text[s.offset+64])
	return !isIdentifierPart(next)
}

func (s *Scanner) hasStorageSuffixAtCurrent() bool {
	for _, suffix := range []string{"kb", "mb", "gb", "b"} {
		if len(s.text)-s.offset < len(suffix) {
			continue
		}
		if s.text[s.offset:s.offset+len(suffix)] != suffix {
			continue
		}
		nextOffset := s.offset + len(suffix)
		if nextOffset >= len(s.text) {
			return true
		}
		next := rune(s.text[nextOffset])
		return !isIdentifierPart(next)
	}
	return false
}

// IsHardwareName recognizes the V3 reserved direct-hardware casing class.
// It intentionally does not know any target's concrete register catalog.
func IsHardwareName(name string) bool {
	if len(name) < 2 {
		return false
	}
	first := name[0]
	if first < 'a' || first > 'z' {
		return false
	}
	sawUpper := false
	for i := 1; i < len(name); i++ {
		ch := name[i]
		if ch >= '0' && ch <= '9' {
			continue
		}
		if ch >= 'A' && ch <= 'Z' {
			sawUpper = true
			continue
		}
		return false
	}
	return sawUpper
}
