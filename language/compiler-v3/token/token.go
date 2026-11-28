package token

import "waferbyte/wbl/compiler-v3/source"

// Kind is a deterministic lexical category for V3 source.
type Kind int

const (
	EOF Kind = iota
	Newline
	LineContinuation
	Identifier
	HardwareIdentifier
	DecimalInteger
	SHA256
	LeftParen
	RightParen
	Comma
	Dot
	Plus
	Minus
	Star
	Slash
	Percent
	Equal
	Bang
	Greater
	Less
	GreaterEqual
	LessEqual
	KeywordAnd
	KeywordOr
	KeywordXor
	KeywordNot
	KeywordShiftLeft
	KeywordShr
	KeywordGet
	KeywordFrom
	KeywordCall
	KeywordSet
	KeywordTo
	KeywordFor
	KeywordDone
	KeywordIf
	KeywordElse
	KeywordEnd
	KeywordDo
	KeywordWhile
	KeywordLoop
	KeywordContinue
	KeywordExit
	KeywordReturn
	KeywordSuccess
	KeywordFail
	KeywordImport
	KeywordAs
	KeywordSystem
	KeywordInternal
	KeywordExternal
	KeywordBreakup
	KeywordOf
	KeywordAT
	KeywordAddressAT
	KeywordIN
	KeywordSizeOF
	KeywordAddress
	KeywordTRAP
	UTF8Literal
)

var kindNames = map[Kind]string{
	EOF:                "EOF",
	Newline:            "NEWLINE",
	LineContinuation:   "LINE_CONTINUATION",
	Identifier:         "IDENTIFIER",
	HardwareIdentifier: "HARDWARE_IDENTIFIER",
	DecimalInteger:     "DECIMAL_INTEGER",
	SHA256:             "SHA256",
	UTF8Literal:        "UTF8_LITERAL",
	LeftParen:          "LEFT_PAREN",
	RightParen:         "RIGHT_PAREN",
	Comma:              "COMMA",
	Dot:                "DOT",
	Plus:               "PLUS",
	Minus:              "MINUS",
	Star:               "STAR",
	Slash:              "SLASH",
	Percent:            "PERCENT",
	Equal:              "EQUAL",
	Bang:               "BANG",
	Greater:            "GREATER",
	Less:               "LESS",
	GreaterEqual:       "GREATER_EQUAL",
	LessEqual:          "LESS_EQUAL",
	KeywordAnd:         "KW_AND",
	KeywordOr:          "KW_OR",
	KeywordXor:         "KW_XOR",
	KeywordNot:         "KW_NOT",
	KeywordShiftLeft:   "KW_SHIFT_LEFT",
	KeywordShr:         "KW_SHR",
	KeywordGet:         "KW_GET",
	KeywordFrom:        "KW_FROM",
	KeywordCall:        "KW_CALL",
	KeywordSet:         "KW_SET",
	KeywordTo:          "KW_TO",
	KeywordFor:         "KW_FOR",
	KeywordDone:        "KW_DONE",
	KeywordIf:          "KW_IF",
	KeywordElse:        "KW_ELSE",
	KeywordEnd:         "KW_END",
	KeywordDo:          "KW_DO",
	KeywordWhile:       "KW_WHILE",
	KeywordLoop:        "KW_LOOP",
	KeywordContinue:    "KW_CONTINUE",
	KeywordExit:        "KW_EXIT",
	KeywordReturn:      "KW_RETURN",
	KeywordSuccess:     "KW_SUCCESS",
	KeywordFail:        "KW_FAIL",
	KeywordImport:      "KW_IMPORT",
	KeywordAs:          "KW_AS",
	KeywordSystem:      "KW_SYSTEM",
	KeywordInternal:    "KW_INTERNAL",
	KeywordExternal:    "KW_EXTERNAL",
	KeywordBreakup:     "KW_BREAKUP",
	KeywordOf:          "KW_OF",
	KeywordAT:          "KW_AT",
	KeywordAddressAT:   "KW_ADDRESS_AT",
	KeywordIN:          "KW_IN",
	KeywordSizeOF:      "KW_SIZE_OF",
	KeywordAddress:     "KW_ADDRESS",
	KeywordTRAP:        "KW_TRAP",
}

// String returns the stable token kind name used by token dumps.
func (k Kind) String() string {
	if name, ok := kindNames[k]; ok {
		return name
	}
	return "UNKNOWN"
}

// Token is one deterministic lexical item with exact source span.
type Token struct {
	Kind   Kind
	Lexeme string
	Span   source.Span
}

var Keywords = map[string]Kind{
	"and":       KeywordAnd,
	"or":        KeywordOr,
	"xor":       KeywordXor,
	"not":       KeywordNot,
	"shl":       KeywordShiftLeft,
	"shr":       KeywordShr,
	"get":       KeywordGet,
	"from":      KeywordFrom,
	"call":      KeywordCall,
	"set":       KeywordSet,
	"to":        KeywordTo,
	"for":       KeywordFor,
	"done":      KeywordDone,
	"if":        KeywordIf,
	"else":      KeywordElse,
	"end":       KeywordEnd,
	"do":        KeywordDo,
	"while":     KeywordWhile,
	"loop":      KeywordLoop,
	"continue":  KeywordContinue,
	"exit":      KeywordExit,
	"return":    KeywordReturn,
	"success":   KeywordSuccess,
	"fail":      KeywordFail,
	"import":    KeywordImport,
	"as":        KeywordAs,
	"system":    KeywordSystem,
	"internal":  KeywordInternal,
	"external":  KeywordExternal,
	"breakup":   KeywordBreakup,
	"of":        KeywordOf,
	"AT":        KeywordAT,
	"addressAT": KeywordAddressAT,
	"IN":        KeywordIN,
	"sizeOF":    KeywordSizeOF,
	"aDDRESS":   KeywordAddress,
	"TRAP":      KeywordTRAP,
}
