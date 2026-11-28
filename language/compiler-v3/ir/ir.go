// Package ir defines the target-neutral WBL Core IR. It records WBL semantics,
// descriptor obligations, PAER barriers, and module/call structure without
// choosing processor instructions, physical descriptor widths, or image formats.
package ir

import "waferbyte/wbl/compiler-v3/source"

const (
	DescriptorUnitWidthTargetDefined = "TARGET_DEFINED"
	DescriptorEndianTargetDefined    = "TARGET_DEFINED"

	DescriptorFieldStart   = "Start Address"
	DescriptorFieldSize    = "Size"
	DescriptorFieldLeft    = "Left Link"
	DescriptorFieldRight   = "Right Link"
	DescriptorFieldDisplay = "Display Link"
)

func FrozenDescriptorFields() []string {
	return []string{
		DescriptorFieldStart,
		DescriptorFieldSize,
		DescriptorFieldLeft,
		DescriptorFieldRight,
		DescriptorFieldDisplay,
	}
}

type Program struct {
	Kind             string            `json:"kind"`
	RootModule       string            `json:"rootModule"`
	ModuleAlias      string            `json:"moduleAlias"`
	DescriptorLayout DescriptorLayout  `json:"descriptorLayout"`
	Representation   Representation    `json:"representation"`
	Modules          []*Module         `json:"modules"`
	Functions        []*Function       `json:"functions"`
	Totals           Totals            `json:"totals"`
	Invariants       ProgramInvariants `json:"invariants"`
}

type DescriptorLayout struct {
	UnitWidth string   `json:"unitWidth"`
	Endian    string   `json:"endian"`
	Fields    []string `json:"fields"`
}

type Representation struct {
	InlineSelector         string `json:"inlineSelector"`
	InlinePayloadRule      string `json:"inlinePayloadRule"`
	ExternalSelector       string `json:"externalSelector"`
	ExternalSizeRule       string `json:"externalSizeRule"`
	StartAddressPrecedence bool   `json:"startAddressPrecedence"`
	AllocatorDeferred      bool   `json:"allocatorDeferred"`
}

type ProgramInvariants struct {
	NoProgrammerTypes          bool   `json:"noProgrammerTypes"`
	NoExecutableDataImmediate  bool   `json:"noExecutableDataImmediate"`
	PAERRuntimeDeferred        bool   `json:"paerRuntimeDeferred"`
	DisplayControllerDeferred  bool   `json:"displayControllerDeferred"`
	TargetLoweringDeferred     bool   `json:"targetLoweringDeferred"`
	CompileTimeMetadataComment string `json:"compileTimeMetadataComment"`
}

type Totals struct {
	Modules        int `json:"modules"`
	Variables      int `json:"variables"`
	HiddenLiterals int `json:"hiddenLiterals"`
	Functions      int `json:"functions"`
	Blocks         int `json:"blocks"`
	Operations     int `json:"operations"`
}

type Module struct {
	Kind         string      `json:"kind"`
	ID           string      `json:"id"`
	Aliases      []string    `json:"aliases"`
	Path         string      `json:"path"`
	SourceSHA256 string      `json:"sourceSHA256"`
	Imports      []*Import   `json:"imports"`
	Variables    []*Variable `json:"variables"`
	Breakups     []*Breakup  `json:"breakups"`
	Init         *Block      `json:"init,omitempty"`
	InitBlocks   []*Block    `json:"initBlocks,omitempty"`
}

type Import struct {
	Alias          string      `json:"alias"`
	Mode           string      `json:"mode"`
	DeclaredPath   string      `json:"declaredPath"`
	ResolvedPath   string      `json:"resolvedPath"`
	ModuleID       string      `json:"moduleID"`
	DeclaredSHA256 string      `json:"declaredSHA256"`
	ActualSHA256   string      `json:"actualSHA256"`
	Span           source.Span `json:"span"`
}

type Storage struct {
	Amount  string      `json:"amount"`
	Unit    string      `json:"unit"`
	Dynamic bool        `json:"dynamic"`
	Span    source.Span `json:"span"`
}

type Variable struct {
	Kind                 string            `json:"kind"`
	ID                   string            `json:"id"`
	ModuleID             string            `json:"moduleID"`
	FunctionID           string            `json:"functionID,omitempty"`
	VariableKind         string            `json:"variableKind"`
	Name                 string            `json:"name,omitempty"`
	ProgrammerVisible    bool              `json:"programmerVisible"`
	SourceName           string            `json:"sourceName,omitempty"`
	ExplicitStorage      bool              `json:"explicitStorage"`
	Storage              *Storage          `json:"storage,omitempty"`
	HiddenLiteralDecimal string            `json:"hiddenLiteralDecimal,omitempty"`
	ExactBytes           bool              `json:"exactBytes,omitempty"`
	HiddenLiteralBytes   string            `json:"hiddenLiteralBytes,omitempty"`
	IsWBLDataVariable    bool              `json:"isWBLDataVariable"`
	DisplayLinkRequired  bool              `json:"displayLinkRequired"`
	DescriptorFields     []string          `json:"descriptorFields"`
	RepresentationNotes  map[string]string `json:"representationNotes"`
	Span                 source.Span       `json:"span"`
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

type Function struct {
	Kind       string      `json:"kind"`
	ID         string      `json:"id"`
	ModuleID   string      `json:"moduleID"`
	CallKind   string      `json:"callKind"`
	Name       string      `json:"name"`
	Bindings   []*Binding  `json:"bindings"`
	Locals     []*Variable `json:"locals,omitempty"`
	InputIDs   []string    `json:"inputBindingIDs"`
	ReturnIDs  []string    `json:"returnBindingIDs"`
	Blocks     []*Block    `json:"blocks"`
	EntryBlock string      `json:"entryBlock"`
	Epilogue   string      `json:"epilogueBlock"`
	Span       source.Span `json:"span"`
}

type Binding struct {
	Kind        string      `json:"kind"`
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Input       bool        `json:"input"`
	Return      bool        `json:"return"`
	ParamIndex  int         `json:"paramIndex"`
	ResultIndex int         `json:"resultIndex"`
	Span        source.Span `json:"span"`
}

type Block struct {
	Kind       string       `json:"kind"`
	ID         string       `json:"id"`
	Label      string       `json:"label"`
	Operations []*Operation `json:"operations"`
	Terminator Terminator   `json:"terminator"`
	Span       source.Span  `json:"span"`
}

type Operation struct {
	ID         string       `json:"id"`
	Kind       string       `json:"kind"`
	Result     string       `json:"result,omitempty"`
	Target     *Reference   `json:"target,omitempty"`
	Source     *Reference   `json:"source,omitempty"`
	Left       *Reference   `json:"left,omitempty"`
	Right      *Reference   `json:"right,omitempty"`
	Operand    *Reference   `json:"operand,omitempty"`
	Args       []*Reference `json:"args,omitempty"`
	Results    []*Reference `json:"results,omitempty"`
	Operator   string       `json:"operator,omitempty"`
	CalleeID   string       `json:"calleeID,omitempty"`
	CallKind   string       `json:"callKind,omitempty"`
	Resolution string       `json:"resolution,omitempty"`
	CallName   string       `json:"callName,omitempty"`
	Unit       string       `json:"unit,omitempty"`
	ReturnIDs  []string     `json:"returnBindingIDs,omitempty"`
	Completion string       `json:"completion,omitempty"`
	Span       source.Span  `json:"span"`

	// ForbiddenApplicationImmediate exists only so the verifier can reject a
	// malformed IR object that smuggles source application data into an
	// executable operation. The lowering path never sets it.
	ForbiddenApplicationImmediate string `json:"forbiddenApplicationImmediate,omitempty"`
}

type Reference struct {
	Kind         string `json:"kind"`
	ID           string `json:"id,omitempty"`
	Name         string `json:"name,omitempty"`
	HardwareName string `json:"hardwareName,omitempty"`
}

type Terminator struct {
	Kind       string     `json:"kind"`
	Condition  *Reference `json:"condition,omitempty"`
	TrueBlock  string     `json:"trueBlock,omitempty"`
	FalseBlock string     `json:"falseBlock,omitempty"`
	Target     string     `json:"target,omitempty"`
}
