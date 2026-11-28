package gdbmi

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type RecordKind string

const (
	ResultRecord RecordKind = "result"
	ExecRecord   RecordKind = "exec"
	StatusRecord RecordKind = "status"
	NotifyRecord RecordKind = "notify"
	Console      RecordKind = "console"
	Target       RecordKind = "target"
	Log          RecordKind = "log"
)

type Record struct {
	Token   int
	Kind    RecordKind
	Class   string
	Results map[string]Value
	Text    string
	Raw     string
}

func (r Record) Result(name string) (Value, bool) {
	if r.Results == nil {
		return Value{}, false
	}
	got, ok := r.Results[name]
	return got, ok
}

func (r Record) String() string {
	if r.Kind == Console || r.Kind == Target || r.Kind == Log {
		return fmt.Sprintf("%s %q", r.Kind, r.Text)
	}
	keys := make([]string, 0, len(r.Results))
	for key := range r.Results {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "%s:%s", r.Kind, r.Class)
	for _, key := range keys {
		fmt.Fprintf(&b, " %s=%s", key, r.Results[key])
	}
	return b.String()
}

type ValueKind int

const (
	ConstValue ValueKind = iota
	TupleValue
	ListValue
)

type Value struct {
	Kind  ValueKind
	Const string
	Tuple map[string]Value
	List  []Value
}

func Const(s string) Value {
	return Value{Kind: ConstValue, Const: s}
}

func Tuple(fields map[string]Value) Value {
	if fields == nil {
		fields = map[string]Value{}
	}
	return Value{Kind: TupleValue, Tuple: fields}
}

func List(items []Value) Value {
	return Value{Kind: ListValue, List: items}
}

func (v Value) String() string {
	switch v.Kind {
	case ConstValue:
		return strconv.Quote(v.Const)
	case TupleValue:
		keys := make([]string, 0, len(v.Tuple))
		for key := range v.Tuple {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			parts = append(parts, key+"="+v.Tuple[key].String())
		}
		return "{" + strings.Join(parts, ",") + "}"
	case ListValue:
		parts := make([]string, 0, len(v.List))
		for _, item := range v.List {
			parts = append(parts, item.String())
		}
		return "[" + strings.Join(parts, ",") + "]"
	default:
		return "<invalid>"
	}
}

func (v Value) AsString() (string, bool) {
	if v.Kind != ConstValue {
		return "", false
	}
	return v.Const, true
}

func (v Value) Field(name string) (Value, bool) {
	if v.Kind != TupleValue {
		return Value{}, false
	}
	got, ok := v.Tuple[name]
	return got, ok
}

func (v Value) FieldString(name string) (string, bool) {
	got, ok := v.Field(name)
	if !ok {
		return "", false
	}
	return got.AsString()
}

func (v Value) Elements() []Value {
	if v.Kind != ListValue {
		return nil
	}
	return v.List
}

