package gdbmi

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

func ParseRecord(line string) (Record, error) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return Record{}, fmt.Errorf("empty MI record")
	}
	p := parser{s: line}
	token := p.readToken()
	if p.eof() {
		return Record{}, fmt.Errorf("missing MI record prefix")
	}
	prefix := p.next()
	rec := Record{Token: token, Raw: line}
	switch prefix {
	case '^':
		rec.Kind = ResultRecord
	case '*':
		rec.Kind = ExecRecord
	case '+':
		rec.Kind = StatusRecord
	case '=':
		rec.Kind = NotifyRecord
	case '~':
		rec.Kind = Console
		text, err := p.parseCString()
		rec.Text = text
		return rec, err
	case '@':
		rec.Kind = Target
		text, err := p.parseCString()
		rec.Text = text
		return rec, err
	case '&':
		rec.Kind = Log
		text, err := p.parseCString()
		rec.Text = text
		return rec, err
	default:
		return Record{}, fmt.Errorf("unsupported MI record prefix %q", prefix)
	}
	rec.Class = p.readBare()
	rec.Results = map[string]Value{}
	for !p.eof() {
		if err := p.expect(','); err != nil {
			return Record{}, err
		}
		name, value, err := p.parseResult()
		if err != nil {
			return Record{}, err
		}
		rec.Results[name] = value
	}
	return rec, nil
}

type parser struct {
	s string
	i int
}

func (p *parser) eof() bool {
	return p.i >= len(p.s)
}

func (p *parser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.s[p.i]
}

func (p *parser) next() byte {
	ch := p.peek()
	if ch != 0 {
		p.i++
	}
	return ch
}

func (p *parser) readToken() int {
	start := p.i
	for !p.eof() && p.peek() >= '0' && p.peek() <= '9' {
		p.i++
	}
	if p.i == start {
		return 0
	}
	n, _ := strconv.Atoi(p.s[start:p.i])
	return n
}

func (p *parser) readBare() string {
	start := p.i
	for !p.eof() {
		ch := p.peek()
		if ch == ',' || ch == '=' || ch == '}' || ch == ']' {
			break
		}
		p.i++
	}
	return p.s[start:p.i]
}

func (p *parser) expect(ch byte) error {
	if p.eof() || p.peek() != ch {
		return fmt.Errorf("expected %q at byte %d in %q", ch, p.i, p.s)
	}
	p.i++
	return nil
}

func (p *parser) parseResult() (string, Value, error) {
	name := p.readBare()
	if name == "" {
		return "", Value{}, fmt.Errorf("missing result name at byte %d", p.i)
	}
	if err := p.expect('='); err != nil {
		return "", Value{}, err
	}
	value, err := p.parseValue()
	return name, value, err
}

func (p *parser) parseValue() (Value, error) {
	if p.eof() {
		return Value{}, fmt.Errorf("missing value at end of record")
	}
	switch p.peek() {
	case '"':
		s, err := p.parseCString()
		return Const(s), err
	case '{':
		return p.parseTuple()
	case '[':
		return p.parseList()
	default:
		return Const(p.readBare()), nil
	}
}

func (p *parser) parseTuple() (Value, error) {
	if err := p.expect('{'); err != nil {
		return Value{}, err
	}
	fields := map[string]Value{}
	for !p.eof() && p.peek() != '}' {
		name, value, err := p.parseResult()
		if err != nil {
			return Value{}, err
		}
		fields[name] = value
		if p.peek() == ',' {
			p.i++
		} else if p.peek() != '}' {
			return Value{}, fmt.Errorf("expected tuple separator at byte %d", p.i)
		}
	}
	if err := p.expect('}'); err != nil {
		return Value{}, err
	}
	return Tuple(fields), nil
}

func (p *parser) parseList() (Value, error) {
	if err := p.expect('['); err != nil {
		return Value{}, err
	}
	var values []Value
	for !p.eof() && p.peek() != ']' {
		start := p.i
		name := p.readBare()
		if name != "" && !p.eof() && p.peek() == '=' && validResultName(name) {
			p.i = start
			k, v, err := p.parseResult()
			if err != nil {
				return Value{}, err
			}
			values = append(values, Tuple(map[string]Value{k: v}))
		} else {
			p.i = start
			v, err := p.parseValue()
			if err != nil {
				return Value{}, err
			}
			values = append(values, v)
		}
		if p.peek() == ',' {
			p.i++
		} else if p.peek() != ']' {
			return Value{}, fmt.Errorf("expected list separator at byte %d", p.i)
		}
	}
	if err := p.expect(']'); err != nil {
		return Value{}, err
	}
	return List(values), nil
}

func validResultName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func (p *parser) parseCString() (string, error) {
	if err := p.expect('"'); err != nil {
		return "", err
	}
	var b strings.Builder
	for !p.eof() {
		ch := p.next()
		if ch == '"' {
			return b.String(), nil
		}
		if ch != '\\' {
			b.WriteByte(ch)
			continue
		}
		if p.eof() {
			return "", fmt.Errorf("unterminated escape in MI string")
		}
		esc := p.next()
		switch esc {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case '\\', '"':
			b.WriteByte(esc)
		default:
			if esc >= '0' && esc <= '7' {
				oct := []byte{esc}
				for len(oct) < 3 && !p.eof() && p.peek() >= '0' && p.peek() <= '7' {
					oct = append(oct, p.next())
				}
				n, _ := strconv.ParseUint(string(oct), 8, 8)
				b.WriteByte(byte(n))
			} else {
				b.WriteByte(esc)
			}
		}
	}
	return "", fmt.Errorf("unterminated MI string")
}

