// Package ast defines the target-neutral WBL V3 syntax tree.
package ast

import "waferbyte/wbl/compiler-v3/source"

type Node interface {
	node()
	NodeSpan() source.Span
}

type Statement interface {
	Node
	statement()
}

type Expr interface {
	Node
	expr()
}

type Program struct {
	Span       source.Span
	Statements []Statement
}

func (*Program) node()                   {}
func (p *Program) NodeSpan() source.Span { return p.Span }

type ImportMode string

const (
	ImportSystem   ImportMode = "system"
	ImportInternal ImportMode = "internal"
	ImportExternal ImportMode = "external"
)

type ImportDecl struct {
	Span   source.Span
	Path   string
	SHA256 string
	Mode   ImportMode
	Alias  string
}

func (*ImportDecl) node()                   {}
func (*ImportDecl) statement()              {}
func (n *ImportDecl) NodeSpan() source.Span { return n.Span }

type StorageUnit string

const (
	StorageByte    StorageUnit = "b"
	StorageKB      StorageUnit = "kb"
	StorageMB      StorageUnit = "mb"
	StorageGB      StorageUnit = "gb"
	StorageDynamic StorageUnit = "__"
)

type StorageSpec struct {
	Span   source.Span
	Amount string
	Unit   StorageUnit
}

type VariableDecl struct {
	Span        source.Span
	Name        string
	Storage     *StorageSpec
	Initializer Expr
}

func (*VariableDecl) node()                   {}
func (*VariableDecl) statement()              {}
func (n *VariableDecl) NodeSpan() source.Span { return n.Span }

type AssignmentStmt struct {
	View     bool         `json:"view,omitempty"`
	ViewSpan *source.Span `json:"viewSpan,omitempty"`
	Span     source.Span
	Target   Expr
	Value    Expr
}

func (*AssignmentStmt) node()                   {}
func (*AssignmentStmt) statement()              {}
func (n *AssignmentStmt) NodeSpan() source.Span { return n.Span }

type IdentifierExpr struct {
	Span source.Span
	Name string
}

func (*IdentifierExpr) node()                   {}
func (*IdentifierExpr) expr()                   {}
func (n *IdentifierExpr) NodeSpan() source.Span { return n.Span }

type QualifiedName struct {
	Span   source.Span
	Alias  string
	Member string
}

type QualifiedExpr struct {
	Span source.Span
	Name QualifiedName
}

func (*QualifiedExpr) node()                   {}
func (*QualifiedExpr) expr()                   {}
func (n *QualifiedExpr) NodeSpan() source.Span { return n.Span }

type HardwareExpr struct {
	Span source.Span
	Name string
}

func (*HardwareExpr) node()                   {}
func (*HardwareExpr) expr()                   {}
func (n *HardwareExpr) NodeSpan() source.Span { return n.Span }

type DecimalLiteralExpr struct {
	Span  source.Span
	Value string
}

// UTF8LiteralExpr carries decoded bytes and the unmodified quoted spelling.
type UTF8LiteralExpr struct {
	Span  source.Span
	Raw   string
	Bytes string
}

func (*UTF8LiteralExpr) node()                   {}
func (*UTF8LiteralExpr) expr()                   {}
func (n *UTF8LiteralExpr) NodeSpan() source.Span { return n.Span }

func (*DecimalLiteralExpr) node()                   {}
func (*DecimalLiteralExpr) expr()                   {}
func (n *DecimalLiteralExpr) NodeSpan() source.Span { return n.Span }

type UnaryExpr struct {
	Span     source.Span
	Operator string
	Operand  Expr
}

func (*UnaryExpr) node()                   {}
func (*UnaryExpr) expr()                   {}
func (n *UnaryExpr) NodeSpan() source.Span { return n.Span }

type BinaryExpr struct {
	Span         source.Span
	OperatorSpan *source.Span `json:"operatorSpan,omitempty"`
	Operator     string
	Left         Expr
	Right        Expr
}

func (*BinaryExpr) node()                   {}
func (*BinaryExpr) expr()                   {}
func (n *BinaryExpr) NodeSpan() source.Span { return n.Span }

type ATExpr struct {
	Span    source.Span
	Address Expr
}

func (*ATExpr) node()                   {}
func (*ATExpr) expr()                   {}
func (n *ATExpr) NodeSpan() source.Span { return n.Span }

type AddressATExpr struct {
	Span  source.Span
	Value Expr
}

func (*AddressATExpr) node()                   {}
func (*AddressATExpr) expr()                   {}
func (n *AddressATExpr) NodeSpan() source.Span { return n.Span }

type INExpr struct {
	Span   source.Span
	Source Expr
	Offset Expr
	Length Expr
	Unit   string
}

func (*INExpr) node()                   {}
func (*INExpr) expr()                   {}
func (n *INExpr) NodeSpan() source.Span { return n.Span }

type SizeOfExpr struct {
	Span  source.Span
	Value Expr
}

func (*SizeOfExpr) node()                   {}
func (*SizeOfExpr) expr()                   {}
func (n *SizeOfExpr) NodeSpan() source.Span { return n.Span }

type DirectAddressExpr struct {
	Span    source.Span
	Address Expr
}

func (*DirectAddressExpr) node()                   {}
func (*DirectAddressExpr) expr()                   {}
func (n *DirectAddressExpr) NodeSpan() source.Span { return n.Span }

type NaturalPathExpr struct {
	Span     source.Span
	Segments []NaturalPathSegment
}

type NaturalPathSegment struct {
	Span     source.Span
	Name     string
	Selector Expr
}

func (*NaturalPathExpr) node()                   {}
func (*NaturalPathExpr) expr()                   {}
func (n *NaturalPathExpr) NodeSpan() source.Span { return n.Span }

type IfStmt struct {
	Span      source.Span
	Condition Expr
	Then      []Statement
	Else      []Statement
}

func (*IfStmt) node()                   {}
func (*IfStmt) statement()              {}
func (n *IfStmt) NodeSpan() source.Span { return n.Span }

type DoWhileStmt struct {
	Span      source.Span
	Condition Expr
	Body      []Statement
}

func (*DoWhileStmt) node()                   {}
func (*DoWhileStmt) statement()              {}
func (n *DoWhileStmt) NodeSpan() source.Span { return n.Span }

type ContinueStmt struct {
	Span source.Span
}

func (*ContinueStmt) node()                   {}
func (*ContinueStmt) statement()              {}
func (n *ContinueStmt) NodeSpan() source.Span { return n.Span }

type ExitLoopStmt struct {
	Span source.Span
}

func (*ExitLoopStmt) node()                   {}
func (*ExitLoopStmt) statement()              {}
func (n *ExitLoopStmt) NodeSpan() source.Span { return n.Span }

type Name struct {
	Span  source.Span
	Text  string
	Alias string
}

type GetFunctionDecl struct {
	Span    source.Span
	Name    Name
	Params  []Name
	Results []Name
	Body    []Statement
}

func (*GetFunctionDecl) node()                   {}
func (*GetFunctionDecl) statement()              {}
func (n *GetFunctionDecl) NodeSpan() source.Span { return n.Span }

type SetFunctionDecl struct {
	Span   source.Span
	Name   Name
	Params []Name
	Body   []Statement
}

func (*SetFunctionDecl) node()                   {}
func (*SetFunctionDecl) statement()              {}
func (n *SetFunctionDecl) NodeSpan() source.Span { return n.Span }

type GetCallStmt struct {
	Span    source.Span
	Name    Name
	Args    []Expr
	Results []Name
}

func (*GetCallStmt) node()                   {}
func (*GetCallStmt) statement()              {}
func (n *GetCallStmt) NodeSpan() source.Span { return n.Span }

type SetCallStmt struct {
	Span source.Span
	Name Name
	Args []Expr
}

func (*SetCallStmt) node()                   {}
func (*SetCallStmt) statement()              {}
func (n *SetCallStmt) NodeSpan() source.Span { return n.Span }

type CompletionKind string

const (
	CompletionSuccess CompletionKind = "success"
	CompletionFail    CompletionKind = "fail"
	CompletionReturn  CompletionKind = "return"
)

type CompletionStmt struct {
	Span  source.Span
	Kind  CompletionKind
	Value Expr
}

func (*CompletionStmt) node()                   {}
func (*CompletionStmt) statement()              {}
func (n *CompletionStmt) NodeSpan() source.Span { return n.Span }

type BreakupDecl struct {
	Span    source.Span
	Name    string
	Storage StorageSpec
	Members []*BreakupMember
}

func (*BreakupDecl) node()                   {}
func (*BreakupDecl) statement()              {}
func (n *BreakupDecl) NodeSpan() source.Span { return n.Span }

type BreakupMember struct {
	Span         source.Span
	Name         string
	IndentColumn int
	RawIndent    string
	Children     []*BreakupMember
}

func SpanBetween(start source.Span, end source.Span) source.Span {
	return source.Span{Start: start.Start, End: end.End}
}
