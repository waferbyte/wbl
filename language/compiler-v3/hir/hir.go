// Package hir defines the target-neutral WBL V3 high-level semantic
// representation. It is intentionally still source-shaped; WBL Core IR,
// PAER runtime lowering, and target backends are later compiler stages.
package hir

import "waferbyte/wbl/compiler-v3/source"

type Program struct {
	Kind        string    `json:"kind"`
	RootModule  string    `json:"rootModule"`
	ModuleAlias string    `json:"moduleAlias"`
	Modules     []*Module `json:"modules"`
	Totals      Totals    `json:"totals"`
}

type Totals struct {
	Modules        int `json:"modules"`
	Variables      int `json:"variables"`
	GetFunctions   int `json:"getFunctions"`
	SetFunctions   int `json:"setFunctions"`
	HiddenLiterals int `json:"hiddenLiterals"`
	Imports        int `json:"imports"`
	Breakups       int `json:"breakups"`
}

type Module struct {
	Kind           string           `json:"kind"`
	ID             string           `json:"id"`
	Aliases        []string         `json:"aliases"`
	Path           string           `json:"path"`
	SourceSHA256   string           `json:"sourceSHA256"`
	Imports        []*Import        `json:"imports"`
	Variables      []*Variable      `json:"variables"`
	HiddenLiterals []*HiddenLiteral `json:"hiddenLiterals"`
	GetFunctions   []*Function      `json:"getFunctions"`
	SetFunctions   []*Function      `json:"setFunctions"`
	Breakups       []*Breakup       `json:"breakups"`
	Statements     []*Stmt          `json:"statements"`
}

type Import struct {
	Kind             string      `json:"kind"`
	Alias            string      `json:"alias"`
	Mode             string      `json:"mode"`
	DeclaredPath     string      `json:"declaredPath"`
	ResolvedPath     string      `json:"resolvedPath"`
	ModuleID         string      `json:"moduleID"`
	DeclaredSHA256   string      `json:"declaredSHA256"`
	ActualSHA256     string      `json:"actualSHA256"`
	DeclarationSpan  source.Span `json:"declarationSpan"`
	ImportedFileSpan source.Span `json:"importedFileSpan"`
}

type Storage struct {
	Amount string      `json:"amount"`
	Unit   string      `json:"unit"`
	Span   source.Span `json:"span"`
}

type Variable struct {
	Kind            string       `json:"kind"`
	ID              string       `json:"id"`
	Name            string       `json:"name"`
	ExplicitStorage bool         `json:"explicitStorage"`
	Storage         *Storage     `json:"storage"`
	FirstSpan       source.Span  `json:"firstSpan"`
	StorageSpan     *source.Span `json:"storageSpan,omitempty"`
}

type HiddenLiteral struct {
	Kind       string      `json:"kind"`
	ID         string      `json:"id"`
	Label      string      `json:"label"`
	Decimal    string      `json:"decimal"`
	ExactBytes bool        `json:"exactBytes,omitempty"`
	Bytes      string      `json:"bytes,omitempty"`
	Span       source.Span `json:"span"`
}

type Function struct {
	Kind     string      `json:"kind"`
	ID       string      `json:"id"`
	CallKind string      `json:"callKind"`
	Name     string      `json:"name"`
	Bindings []*Binding  `json:"bindings"`
	Locals   []*Variable `json:"locals,omitempty"`
	Params   []string    `json:"params"`
	Results  []string    `json:"results"`
	Body     []*Stmt     `json:"body"`
	Span     source.Span `json:"span"`
}

type Binding struct {
	Kind        string      `json:"kind"`
	Name        string      `json:"name"`
	Input       bool        `json:"input"`
	Return      bool        `json:"return"`
	ParamIndex  int         `json:"paramIndex,omitempty"`
	ResultIndex int         `json:"resultIndex,omitempty"`
	Span        source.Span `json:"span"`
}

type Breakup struct {
	Kind    string           `json:"kind"`
	Name    string           `json:"name"`
	Storage Storage          `json:"storage"`
	Members []*BreakupMember `json:"members"`
	Span    source.Span      `json:"span"`
}

type BreakupMember struct {
	Kind         string           `json:"kind"`
	Name         string           `json:"name"`
	IndentColumn int              `json:"indentColumn"`
	RawIndent    string           `json:"rawIndent"`
	Children     []*BreakupMember `json:"children"`
	Span         source.Span      `json:"span"`
}

type Stmt struct {
	ViewSpan   *source.Span `json:"viewSpan,omitempty"`
	Kind       string       `json:"kind"`
	Span       source.Span  `json:"span"`
	VariableID string       `json:"variableID,omitempty"`
	Target     *Expr        `json:"target,omitempty"`
	Value      *Expr        `json:"value,omitempty"`
	Condition  *Expr        `json:"condition,omitempty"`
	Then       []*Stmt      `json:"then,omitempty"`
	Else       []*Stmt      `json:"else,omitempty"`
	Body       []*Stmt      `json:"body,omitempty"`
	Call       *Call        `json:"call,omitempty"`
	Completion string       `json:"completion,omitempty"`
}

type Call struct {
	Kind               string  `json:"kind"`
	Name               string  `json:"name"`
	Alias              string  `json:"alias,omitempty"`
	ModuleID           string  `json:"moduleID,omitempty"`
	Resolution         string  `json:"resolution"`
	ResolvedFunctionID string  `json:"resolvedFunctionID,omitempty"`
	Args               []*Expr `json:"args"`
	Results            []*Expr `json:"results,omitempty"`
}

type Expr struct {
	Kind         string        `json:"kind"`
	Span         source.Span   `json:"span"`
	Name         string        `json:"name,omitempty"`
	Alias        string        `json:"alias,omitempty"`
	ModuleID     string        `json:"moduleID,omitempty"`
	VariableID   string        `json:"variableID,omitempty"`
	Binding      string        `json:"binding,omitempty"`
	HardwareName string        `json:"hardwareName,omitempty"`
	LiteralID    string        `json:"literalID,omitempty"`
	LiteralLabel string        `json:"literalLabel,omitempty"`
	Operator     string        `json:"operator,omitempty"`
	OperatorSpan *source.Span  `json:"operatorSpan,omitempty"`
	Left         *Expr         `json:"left,omitempty"`
	Right        *Expr         `json:"right,omitempty"`
	Operand      *Expr         `json:"operand,omitempty"`
	Address      *Expr         `json:"address,omitempty"`
	Value        *Expr         `json:"value,omitempty"`
	Source       *Expr         `json:"source,omitempty"`
	Offset       *Expr         `json:"offset,omitempty"`
	Length       *Expr         `json:"length,omitempty"`
	Unit         string        `json:"unit,omitempty"`
	Segments     []PathSegment `json:"segments,omitempty"`
	Layout       *LayoutRegion `json:"layout,omitempty"`
}

type PathSegment struct {
	Name     string `json:"name"`
	Selector *Expr  `json:"selector,omitempty"`
}

type LayoutRegion struct {
	SourceVariableID string `json:"sourceVariableID"`
	Offset           string `json:"offset"`
	Length           string `json:"length"`
	Unit             string `json:"unit"`
}
