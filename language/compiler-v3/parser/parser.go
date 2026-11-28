// Package parser contains the target-neutral WBL V3 parser.
package parser

import (
	"fmt"
	"strings"

	"waferbyte/wbl/compiler-v3/ast"
	"waferbyte/wbl/compiler-v3/diagnostics"
	"waferbyte/wbl/compiler-v3/lexer"
	"waferbyte/wbl/compiler-v3/source"
	"waferbyte/wbl/compiler-v3/token"
)

const categoryParse = "E-PARSE"

type Parser struct {
	file   source.File
	tokens []token.Token
	index  int
}

func Parse(file source.File, tokens []token.Token) (*ast.Program, *diagnostics.Diagnostic) {
	p := &Parser{file: file, tokens: tokens}
	return p.parseProgram()
}

func (p *Parser) parseProgram() (*ast.Program, *diagnostics.Diagnostic) {
	p.skipBlankLines()
	var statements []ast.Statement
	for !p.at(token.EOF) {
		statement, diag := p.parseStatement()
		if diag != nil {
			return nil, diag
		}
		statements = append(statements, statement)
		p.skipBlankLines()
	}
	span := source.Span{}
	if len(statements) > 0 {
		span = source.Span{Start: statements[0].NodeSpan().Start, End: statements[len(statements)-1].NodeSpan().End}
	} else if len(p.tokens) > 0 {
		span = source.Span{Start: p.tokens[0].Span.Start, End: p.tokens[0].Span.End}
	}
	return &ast.Program{Span: span, Statements: statements}, nil
}

func (p *Parser) parseStatement() (ast.Statement, *diagnostics.Diagnostic) {
	p.skipContinuations()
	switch p.current().Kind {
	case token.KeywordImport:
		return p.parseImport()
	case token.KeywordBreakup:
		return p.parseBreakup()
	case token.KeywordIf:
		return p.parseIf()
	case token.KeywordDo:
		return p.parseDoWhile()
	case token.KeywordContinue:
		return p.parseContinue()
	case token.KeywordExit:
		return p.parseExitLoop()
	case token.KeywordGet:
		if p.peekKind(1) == token.KeywordFrom {
			return p.parseGetFunction()
		}
		if p.peekKind(1) == token.KeywordCall {
			return p.parseGetCall()
		}
		return nil, p.diagCurrent("expected 'from' or 'call' after 'get'")
	case token.KeywordSet:
		if p.peekKind(1) == token.KeywordTo {
			return p.parseSetFunction()
		}
		if p.peekKind(1) == token.KeywordCall {
			return p.parseSetCall()
		}
		return nil, p.diagCurrent("expected 'to' or 'call' after 'set'")
	case token.KeywordSuccess, token.KeywordFail, token.KeywordReturn:
		return p.parseCompletion()
	case token.KeywordDone:
		return nil, p.diagCurrent("unexpected 'done' without active function")
	case token.KeywordLoop:
		return nil, p.diagCurrent("unexpected 'loop' without active loop")
	case token.KeywordElse:
		return nil, p.diagCurrent("unexpected 'else' without active if")
	case token.KeywordEnd:
		if p.peekKind(1) == token.KeywordIf {
			return nil, p.diagCurrent("unexpected 'end if' without active if")
		}
		if p.peekKind(1) == token.KeywordBreakup {
			return nil, p.diagCurrent("unexpected 'end breakup' without active breakup")
		}
		return nil, p.diagCurrent("unexpected 'end'")
	case token.Identifier:
		// Contextual declaration: preserve the existing identifier named view,
		// its qualified paths and explicit storage spellings (view __, view 8b).
		if p.current().Lexeme == "view" && p.peekKind(1) == token.Identifier && !p.isStorageStartAt(p.index+1) {
			return p.parseViewBinding()
		}
		if p.isNaturalPathStartAt(p.index) || p.peekKind(1) == token.Dot {
			return p.parseAssignment()
		}
		if p.isStorageStartAt(p.index + 1) {
			return p.parseVariableDecl()
		}
		return p.parseAssignment()
	case token.HardwareIdentifier:
		if p.isStorageStartAt(p.index + 1) {
			return p.parseVariableDecl()
		}
		return p.parseAssignment()
	case token.KeywordAddress:
		return p.parseAssignment()
	default:
		return nil, p.diagCurrent(fmt.Sprintf("expected statement, got %s", p.current().Kind.String()))
	}
}

func (p *Parser) parseImport() (ast.Statement, *diagnostics.Diagnostic) {
	start := p.advance()
	pathStart := p.current()
	for !p.isHashToken(p.current()) && !p.at(token.Newline) && !p.at(token.EOF) {
		if p.at(token.UTF8Literal) {
			return nil, p.diagCurrent("import paths remain unquoted; UTF-8 literals are value expressions")
		}
		p.advance()
	}
	if p.at(token.Newline) || p.at(token.EOF) {
		return nil, p.diagAt(pathStart, "expected SHA-256 after import path")
	}
	pathEnd := p.previous()
	path := strings.TrimSpace(p.file.Text[pathStart.Span.Start.Offset:pathEnd.Span.End.Offset])
	sha := p.advance()
	if _, diag := p.expect(token.KeywordAs, "expected first 'as' before import mode"); diag != nil {
		return nil, diag
	}
	modeTok := p.current()
	mode := ast.ImportMode("")
	switch modeTok.Kind {
	case token.KeywordSystem:
		mode = ast.ImportSystem
	case token.KeywordInternal:
		mode = ast.ImportInternal
	case token.KeywordExternal:
		mode = ast.ImportExternal
	default:
		return nil, p.diagAt(modeTok, "expected import mode system, internal, or external")
	}
	p.advance()
	if _, diag := p.expect(token.KeywordAs, "expected second 'as' before import alias"); diag != nil {
		return nil, diag
	}
	alias, diag := p.expectName("expected import alias after second 'as'")
	if diag != nil {
		return nil, diag
	}
	end, diag := p.consumeStatementEnd("expected end of import declaration")
	if diag != nil {
		return nil, diag
	}
	return &ast.ImportDecl{Span: source.Span{Start: start.Span.Start, End: end.End}, Path: path, SHA256: sha.Lexeme, Mode: mode, Alias: alias.Text}, nil
}

func (p *Parser) parseVariableDecl() (ast.Statement, *diagnostics.Diagnostic) {
	nameTok := p.advance()
	storage, diag := p.parseStorageSpec()
	if diag != nil {
		return nil, diag
	}
	var initializer ast.Expr
	if p.match(token.Equal) {
		initializer, diag = p.parseExpression(0)
		if diag != nil {
			return nil, diag
		}
	}
	end, diag := p.consumeStatementEnd("expected end of variable declaration")
	if diag != nil {
		return nil, diag
	}
	return &ast.VariableDecl{Span: source.Span{Start: nameTok.Span.Start, End: end.End}, Name: nameTok.Lexeme, Storage: storage, Initializer: initializer}, nil
}

func (p *Parser) parseViewBinding() (ast.Statement, *diagnostics.Diagnostic) {
	start := p.advance()
	name := p.advance()
	target := &ast.IdentifierExpr{Span: name.Span, Name: name.Lexeme}
	var value ast.Expr
	var d *diagnostics.Diagnostic
	if p.match(token.Equal) {
		value, d = p.parseExpression(0)
		if d != nil {
			return nil, d
		}
	}
	end, d := p.consumeStatementEnd("expected end of view binding")
	if d != nil {
		return nil, d
	}
	span := start.Span
	return &ast.AssignmentStmt{View: true, ViewSpan: &span, Span: source.Span{Start: start.Span.Start, End: end.End}, Target: target, Value: value}, nil
}

func (p *Parser) parseAssignment() (ast.Statement, *diagnostics.Diagnostic) {
	target, diag := p.parseAssignmentTarget()
	if diag != nil {
		return nil, diag
	}
	if _, diag := p.expect(token.Equal, "expected '=' in assignment"); diag != nil {
		return nil, diag
	}
	value, diag := p.parseExpression(0)
	if diag != nil {
		return nil, diag
	}
	end, diag := p.consumeStatementEnd("expected end of assignment")
	if diag != nil {
		return nil, diag
	}
	return &ast.AssignmentStmt{Span: source.Span{Start: target.NodeSpan().Start, End: end.End}, Target: target, Value: value}, nil
}

func (p *Parser) parseAssignmentTarget() (ast.Expr, *diagnostics.Diagnostic) {
	switch p.current().Kind {
	case token.Identifier:
		return p.parseIdentifierLikeExpr()
	case token.HardwareIdentifier:
		tok := p.advance()
		return &ast.HardwareExpr{Span: tok.Span, Name: tok.Lexeme}, nil
	case token.KeywordAddress:
		return p.parseDirectAddress()
	default:
		return nil, p.diagCurrent("expected assignment target")
	}
}

func (p *Parser) parseIf() (ast.Statement, *diagnostics.Diagnostic) {
	start := p.advance()
	condition, diag := p.parseExpression(0)
	if diag != nil {
		return nil, diag
	}
	if _, diag := p.consumeRequiredStatementEnd("expected newline after if condition"); diag != nil {
		return nil, diag
	}
	thenBody, diag := p.parseBlock(blockIfThen)
	if diag != nil {
		return nil, diag
	}
	var elseBody []ast.Statement
	if p.match(token.KeywordElse) {
		if _, diag := p.consumeRequiredStatementEnd("expected newline after else"); diag != nil {
			return nil, diag
		}
		elseBody, diag = p.parseBlock(blockIfElse)
		if diag != nil {
			return nil, diag
		}
	}
	endSpan, diag := p.consumeEndIf()
	if diag != nil {
		return nil, diag
	}
	return &ast.IfStmt{Span: source.Span{Start: start.Span.Start, End: endSpan.End}, Condition: condition, Then: thenBody, Else: elseBody}, nil
}

func (p *Parser) parseDoWhile() (ast.Statement, *diagnostics.Diagnostic) {
	start := p.advance()
	if _, diag := p.expect(token.KeywordWhile, "expected 'while' after 'do'"); diag != nil {
		return nil, diag
	}
	condition, diag := p.parseExpression(0)
	if diag != nil {
		return nil, diag
	}
	if _, diag := p.consumeRequiredStatementEnd("expected newline after do while condition"); diag != nil {
		return nil, diag
	}
	body, diag := p.parseBlock(blockLoop)
	if diag != nil {
		return nil, diag
	}
	loopTok, diag := p.expect(token.KeywordLoop, "expected 'loop' to close do while")
	if diag != nil {
		return nil, diag
	}
	end, diag := p.consumeStatementEnd("expected end after loop")
	if diag != nil {
		return nil, diag
	}
	return &ast.DoWhileStmt{Span: source.Span{Start: start.Span.Start, End: spanEnd(loopTok, end)}, Condition: condition, Body: body}, nil
}

func (p *Parser) parseContinue() (ast.Statement, *diagnostics.Diagnostic) {
	tok := p.advance()
	end, diag := p.consumeStatementEnd("expected end after continue")
	if diag != nil {
		return nil, diag
	}
	return &ast.ContinueStmt{Span: source.Span{Start: tok.Span.Start, End: end.End}}, nil
}

func (p *Parser) parseExitLoop() (ast.Statement, *diagnostics.Diagnostic) {
	start := p.advance()
	if _, diag := p.expect(token.KeywordLoop, "expected 'loop' after 'exit'"); diag != nil {
		return nil, diag
	}
	end, diag := p.consumeStatementEnd("expected end after exit loop")
	if diag != nil {
		return nil, diag
	}
	return &ast.ExitLoopStmt{Span: source.Span{Start: start.Span.Start, End: end.End}}, nil
}

func (p *Parser) parseGetFunction() (ast.Statement, *diagnostics.Diagnostic) {
	start := p.advance()
	p.advance()
	name, diag := p.expectName("expected function name after 'get from'")
	if diag != nil {
		return nil, diag
	}
	var params []ast.Name
	if p.match(token.KeywordFor) {
		params, diag = p.parseNameListUntil(token.KeywordTo, "expected parameter name or 'to'")
		if diag != nil {
			return nil, diag
		}
	} else {
		p.skipContinuations()
		if !p.at(token.KeywordTo) {
			return nil, p.diagCurrent("expected 'for' in get-from definition, got " + p.current().Kind.String())
		}
	}
	if _, diag := p.expect(token.KeywordTo, "expected 'to' before get-from results"); diag != nil {
		return nil, diag
	}
	results, diag := p.parseNameListUntil(token.Newline, "expected result name or newline")
	if diag != nil {
		return nil, diag
	}
	if _, diag := p.consumeRequiredStatementEnd("expected newline after get-from header"); diag != nil {
		return nil, diag
	}
	body, diag := p.parseBlock(blockFunction)
	if diag != nil {
		return nil, diag
	}
	done, diag := p.expect(token.KeywordDone, "expected 'done' to close get-from definition")
	if diag != nil {
		return nil, diag
	}
	end, diag := p.consumeStatementEnd("expected end after done")
	if diag != nil {
		return nil, diag
	}
	return &ast.GetFunctionDecl{Span: source.Span{Start: start.Span.Start, End: spanEnd(done, end)}, Name: name, Params: params, Results: results, Body: body}, nil
}

func (p *Parser) parseSetFunction() (ast.Statement, *diagnostics.Diagnostic) {
	start := p.advance()
	p.advance()
	name, diag := p.expectName("expected function name after 'set to'")
	if diag != nil {
		return nil, diag
	}
	var params []ast.Name
	if p.match(token.KeywordFor) {
		params, diag = p.parseNameListUntil(token.Newline, "expected parameter name or newline")
		if diag != nil {
			return nil, diag
		}
	} else {
		p.skipContinuations()
		if !p.at(token.Newline) {
			return nil, p.diagCurrent("expected 'for' in set-to definition, got " + p.current().Kind.String())
		}
	}
	if _, diag := p.consumeRequiredStatementEnd("expected newline after set-to header"); diag != nil {
		return nil, diag
	}
	body, diag := p.parseBlock(blockFunction)
	if diag != nil {
		return nil, diag
	}
	done, diag := p.expect(token.KeywordDone, "expected 'done' to close set-to definition")
	if diag != nil {
		return nil, diag
	}
	end, diag := p.consumeStatementEnd("expected end after done")
	if diag != nil {
		return nil, diag
	}
	return &ast.SetFunctionDecl{Span: source.Span{Start: start.Span.Start, End: spanEnd(done, end)}, Name: name, Params: params, Body: body}, nil
}

func (p *Parser) parseGetCall() (ast.Statement, *diagnostics.Diagnostic) {
	start := p.advance()
	p.advance()
	name, diag := p.expectQualifiedName("expected callable name after 'get call'")
	if diag != nil {
		return nil, diag
	}
	var args []ast.Expr
	if p.match(token.KeywordFor) {
		args, diag = p.parseExprListUntil(token.KeywordTo)
		if diag != nil {
			return nil, diag
		}
	} else {
		p.skipContinuations()
		if !p.at(token.KeywordTo) {
			return nil, p.diagCurrent("expected 'for' in get-call, got " + p.current().Kind.String())
		}
	}
	if _, diag := p.expect(token.KeywordTo, "expected 'to' before get-call results"); diag != nil {
		return nil, diag
	}
	results, diag := p.parseQualifiedNameListUntil(token.Newline, "expected result name or newline")
	if diag != nil {
		return nil, diag
	}
	end, diag := p.consumeStatementEnd("expected end after get-call")
	if diag != nil {
		return nil, diag
	}
	return &ast.GetCallStmt{Span: source.Span{Start: start.Span.Start, End: end.End}, Name: name, Args: args, Results: results}, nil
}

func (p *Parser) parseSetCall() (ast.Statement, *diagnostics.Diagnostic) {
	start := p.advance()
	p.advance()
	name, diag := p.expectQualifiedName("expected callable name after 'set call'")
	if diag != nil {
		return nil, diag
	}
	var args []ast.Expr
	if p.match(token.KeywordFor) {
		args, diag = p.parseExprListUntil(token.Newline)
		if diag != nil {
			return nil, diag
		}
	} else if !p.atStatementEnd() {
		return nil, p.diagCurrent("expected 'for' in set-call, got " + p.current().Kind.String())
	}
	end, diag := p.consumeStatementEnd("expected end after set-call")
	if diag != nil {
		return nil, diag
	}
	return &ast.SetCallStmt{Span: source.Span{Start: start.Span.Start, End: end.End}, Name: name, Args: args}, nil
}

func (p *Parser) parseCompletion() (ast.Statement, *diagnostics.Diagnostic) {
	tok := p.advance()
	kind := ast.CompletionSuccess
	if tok.Kind == token.KeywordFail {
		kind = ast.CompletionFail
	} else if tok.Kind == token.KeywordReturn {
		kind = ast.CompletionReturn
	}
	var value ast.Expr
	var diag *diagnostics.Diagnostic
	if !p.atStatementEnd() {
		value, diag = p.parseExpression(0)
		if diag != nil {
			return nil, diag
		}
	}
	end, diag := p.consumeStatementEnd("expected end after completion statement")
	if diag != nil {
		return nil, diag
	}
	return &ast.CompletionStmt{Span: source.Span{Start: tok.Span.Start, End: end.End}, Kind: kind, Value: value}, nil
}

func (p *Parser) parseBreakup() (ast.Statement, *diagnostics.Diagnostic) {
	start := p.advance()
	name, diag := p.expectName("expected breakup name")
	if diag != nil {
		return nil, diag
	}
	storage, diag := p.parseStorageSpec()
	if diag != nil {
		return nil, diag
	}
	if storage == nil || storage.Unit == ast.StorageDynamic {
		return nil, p.diagCurrent("expected fixed storage size in breakup header")
	}
	if _, diag := p.consumeRequiredStatementEnd("expected newline after breakup header"); diag != nil {
		return nil, diag
	}
	members, endSpan, diag := p.parseBreakupMembers()
	if diag != nil {
		return nil, diag
	}
	return &ast.BreakupDecl{Span: source.Span{Start: start.Span.Start, End: endSpan.End}, Name: name.Text, Storage: *storage, Members: members}, nil
}

func (p *Parser) parseBreakupMembers() ([]*ast.BreakupMember, source.Span, *diagnostics.Diagnostic) {
	var roots []*ast.BreakupMember
	stack := []*ast.BreakupMember{}
	for {
		p.skipBlankLines()
		if p.atEndBreakup() {
			start := p.advance()
			endWord := p.advance()
			end, diag := p.consumeStatementEnd("expected end after end breakup")
			if diag != nil {
				return nil, source.Span{}, diag
			}
			return roots, source.Span{Start: start.Span.Start, End: spanEnd(endWord, end)}, nil
		}
		if p.at(token.EOF) {
			return nil, source.Span{}, p.diagCurrent("unterminated breakup; expected 'end breakup'")
		}
		if p.at(token.KeywordEnd) {
			return nil, source.Span{}, p.diagCurrent("expected 'breakup' after 'end'")
		}
		nameTok, diag := p.expect(token.Identifier, "expected breakup member name")
		if diag != nil {
			return nil, source.Span{}, diag
		}
		member := &ast.BreakupMember{Span: nameTok.Span, Name: nameTok.Lexeme, IndentColumn: nameTok.Span.Start.Column, RawIndent: p.rawIndentFor(nameTok)}
		if len(stack) == 0 {
			roots = append(roots, member)
			stack = append(stack, member)
		} else {
			for len(stack) > 0 && member.IndentColumn <= stack[len(stack)-1].IndentColumn {
				stack = stack[:len(stack)-1]
			}
			if len(stack) == 0 {
				roots = append(roots, member)
			} else {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, member)
			}
			stack = append(stack, member)
		}
		if _, diag := p.consumeRequiredStatementEnd("expected newline after breakup member"); diag != nil {
			return nil, source.Span{}, diag
		}
	}
}

type blockKind int

const (
	blockIfThen blockKind = iota
	blockIfElse
	blockLoop
	blockFunction
)

func (p *Parser) parseBlock(kind blockKind) ([]ast.Statement, *diagnostics.Diagnostic) {
	var statements []ast.Statement
	for {
		p.skipBlankLines()
		switch kind {
		case blockIfThen:
			if p.at(token.KeywordElse) || p.atEndIf() {
				return statements, nil
			}
			if p.at(token.KeywordLoop) {
				return nil, p.diagCurrent("expected 'end if' before 'loop'")
			}
		case blockIfElse:
			if p.atEndIf() {
				return statements, nil
			}
			if p.at(token.KeywordLoop) {
				return nil, p.diagCurrent("expected 'end if' before 'loop'")
			}
		case blockLoop:
			if p.at(token.KeywordLoop) {
				return statements, nil
			}
			if p.atEndIf() {
				return nil, p.diagCurrent("expected 'loop' before 'end if'")
			}
		case blockFunction:
			if p.at(token.KeywordDone) {
				return statements, nil
			}
		}
		if p.at(token.EOF) {
			switch kind {
			case blockIfThen, blockIfElse:
				return nil, p.diagCurrent("unterminated if; expected 'end if'")
			case blockLoop:
				return nil, p.diagCurrent("unterminated do while; expected 'loop'")
			case blockFunction:
				return nil, p.diagCurrent("unterminated function; expected 'done'")
			}
		}
		statement, diag := p.parseStatement()
		if diag != nil {
			return nil, diag
		}
		statements = append(statements, statement)
	}
}

func (p *Parser) parseStorageSpec() (*ast.StorageSpec, *diagnostics.Diagnostic) {
	if p.at(token.Identifier) && p.current().Lexeme == "__" {
		tok := p.advance()
		return &ast.StorageSpec{Span: tok.Span, Unit: ast.StorageDynamic}, nil
	}
	if !p.at(token.DecimalInteger) {
		return nil, p.diagCurrent("expected storage size or '__'")
	}
	amount := p.advance()
	if !p.at(token.Identifier) {
		return nil, p.diagCurrent("expected storage unit b, kb, mb, or gb")
	}
	unitTok := p.current()
	unit := ast.StorageUnit(unitTok.Lexeme)
	if unit != ast.StorageByte && unit != ast.StorageKB && unit != ast.StorageMB && unit != ast.StorageGB {
		return nil, p.diagAt(unitTok, "expected storage unit b, kb, mb, or gb")
	}
	p.advance()
	return &ast.StorageSpec{Span: source.Span{Start: amount.Span.Start, End: unitTok.Span.End}, Amount: amount.Lexeme, Unit: unit}, nil
}

func (p *Parser) parseNameListUntil(end token.Kind, message string) ([]ast.Name, *diagnostics.Diagnostic) {
	var names []ast.Name
	if p.at(end) || p.atStatementEnd() {
		return names, nil
	}
	for {
		name, diag := p.expectName(message)
		if diag != nil {
			return nil, diag
		}
		names = append(names, name)
		if !p.match(token.Comma) {
			break
		}
		if p.at(end) || p.atStatementEnd() {
			return nil, p.diagCurrent("expected name after comma")
		}
	}
	return names, nil
}

func (p *Parser) parseQualifiedNameListUntil(end token.Kind, message string) ([]ast.Name, *diagnostics.Diagnostic) {
	var names []ast.Name
	if p.at(end) || p.atStatementEnd() {
		return names, nil
	}
	for {
		name, diag := p.expectQualifiedName(message)
		if diag != nil {
			return nil, diag
		}
		names = append(names, name)
		if !p.match(token.Comma) {
			break
		}
		if p.at(end) || p.atStatementEnd() {
			return nil, p.diagCurrent("expected name after comma")
		}
	}
	return names, nil
}

func (p *Parser) parseExprListUntil(end token.Kind) ([]ast.Expr, *diagnostics.Diagnostic) {
	var exprs []ast.Expr
	if p.at(end) || p.atStatementEnd() {
		return exprs, nil
	}
	for {
		expr, diag := p.parseExpression(0)
		if diag != nil {
			return nil, diag
		}
		exprs = append(exprs, expr)
		if !p.match(token.Comma) {
			break
		}
		if p.at(end) || p.atStatementEnd() {
			return nil, p.diagCurrent("expected expression after comma")
		}
	}
	return exprs, nil
}

const (
	precStructural = iota + 1
	precOr
	precXor
	precAnd
	precCompare
	precShift
	precAdd
	precMul
	precPrefix
)

func (p *Parser) parseExpression(minPrec int) (ast.Expr, *diagnostics.Diagnostic) {
	p.skipContinuations()
	left, diag := p.parsePrefix()
	if diag != nil {
		return nil, diag
	}
	for {
		p.skipContinuations()
		op, prec, ok := p.currentBinaryOperator()
		if !ok || prec < minPrec {
			break
		}
		operatorToken := p.advance()
		right, diag := p.parseExpression(prec + 1)
		if diag != nil {
			return nil, diag
		}
		binary := &ast.BinaryExpr{Span: source.Span{Start: left.NodeSpan().Start, End: right.NodeSpan().End}, Operator: op, Left: left, Right: right}
		if op == "_" {
			binary.OperatorSpan = &operatorToken.Span
		}
		left = binary
	}
	return left, nil
}

func (p *Parser) parsePrefix() (ast.Expr, *diagnostics.Diagnostic) {
	p.skipContinuations()
	tok := p.current()
	switch tok.Kind {
	case token.Identifier:
		return p.parseIdentifierLikeExpr()
	case token.HardwareIdentifier:
		p.advance()
		return &ast.HardwareExpr{Span: tok.Span, Name: tok.Lexeme}, nil
	case token.DecimalInteger:
		p.advance()
		return &ast.DecimalLiteralExpr{Span: tok.Span, Value: tok.Lexeme}, nil
	case token.UTF8Literal:
		p.advance()
		bytes, err := lexer.DecodeUTF8Literal(tok.Lexeme)
		if err != nil {
			return nil, p.diagAt(tok, err.Error())
		}
		return &ast.UTF8LiteralExpr{Span: tok.Span, Raw: tok.Lexeme, Bytes: bytes}, nil
	case token.Minus, token.KeywordNot:
		p.advance()
		operand, diag := p.parseExpression(precPrefix)
		if diag != nil {
			return nil, diag
		}
		return &ast.UnaryExpr{Span: source.Span{Start: tok.Span.Start, End: operand.NodeSpan().End}, Operator: tok.Lexeme, Operand: operand}, nil
	case token.LeftParen:
		p.advance()
		expr, diag := p.parseExpression(0)
		if diag != nil {
			return nil, diag
		}
		if _, diag := p.expect(token.RightParen, "expected ')' after expression"); diag != nil {
			return nil, diag
		}
		return expr, nil
	case token.KeywordAT:
		return p.parseAT()
	case token.KeywordAddressAT:
		return p.parseAddressAT()
	case token.KeywordIN:
		return p.parseIN()
	case token.KeywordSizeOF:
		return p.parseSizeOF()
	case token.KeywordAddress:
		return p.parseDirectAddress()
	default:
		return nil, p.diagAt(tok, fmt.Sprintf("expected expression, got %s", tok.Kind.String()))
	}
}

func (p *Parser) parseIdentifierLikeExpr() (ast.Expr, *diagnostics.Diagnostic) {
	if p.isNaturalPathStartAt(p.index) {
		return p.parseNaturalPath()
	}
	tok := p.advance()
	if p.match(token.Dot) {
		member, diag := p.expect(token.Identifier, "expected member name after '.'")
		if diag != nil {
			return nil, diag
		}
		span := source.Span{Start: tok.Span.Start, End: member.Span.End}
		return &ast.QualifiedExpr{
			Span: span,
			Name: ast.QualifiedName{Span: span, Alias: tok.Lexeme, Member: member.Lexeme},
		}, nil
	}
	return &ast.IdentifierExpr{Span: tok.Span, Name: tok.Lexeme}, nil
}

func (p *Parser) parseNaturalPath() (ast.Expr, *diagnostics.Diagnostic) {
	var segments []ast.NaturalPathSegment
	for {
		name, diag := p.expect(token.Identifier, "expected natural path member name")
		if diag != nil {
			return nil, diag
		}
		segment := ast.NaturalPathSegment{Span: name.Span, Name: name.Lexeme}
		if p.isNaturalSelectorStart(p.current().Kind) {
			selector, diag := p.parseNaturalSelector()
			if diag != nil {
				return nil, diag
			}
			segment.Selector = selector
			segment.Span = source.Span{Start: segment.Span.Start, End: selector.NodeSpan().End}
		}
		segments = append(segments, segment)
		if !p.match(token.KeywordOf) {
			break
		}
	}
	if len(segments) < 2 {
		return nil, p.diagCurrent("expected 'of' in natural path")
	}
	return &ast.NaturalPathExpr{Span: source.Span{Start: segments[0].Span.Start, End: segments[len(segments)-1].Span.End}, Segments: segments}, nil
}

func (p *Parser) parseNaturalSelector() (ast.Expr, *diagnostics.Diagnostic) {
	tok := p.current()
	switch tok.Kind {
	case token.Identifier:
		p.advance()
		return &ast.IdentifierExpr{Span: tok.Span, Name: tok.Lexeme}, nil
	case token.HardwareIdentifier:
		p.advance()
		return &ast.HardwareExpr{Span: tok.Span, Name: tok.Lexeme}, nil
	case token.DecimalInteger:
		p.advance()
		return &ast.DecimalLiteralExpr{Span: tok.Span, Value: tok.Lexeme}, nil
	default:
		return nil, p.diagAt(tok, "expected natural path selector")
	}
}

func (p *Parser) parseAT() (ast.Expr, *diagnostics.Diagnostic) {
	start := p.advance()
	arg, end, diag := p.parseSingleParenExpr("AT")
	if diag != nil {
		return nil, diag
	}
	return &ast.ATExpr{Span: source.Span{Start: start.Span.Start, End: end.End}, Address: arg}, nil
}

func (p *Parser) parseAddressAT() (ast.Expr, *diagnostics.Diagnostic) {
	start := p.advance()
	arg, end, diag := p.parseSingleParenExpr("addressAT")
	if diag != nil {
		return nil, diag
	}
	return &ast.AddressATExpr{Span: source.Span{Start: start.Span.Start, End: end.End}, Value: arg}, nil
}

func (p *Parser) parseSizeOF() (ast.Expr, *diagnostics.Diagnostic) {
	start := p.advance()
	arg, end, diag := p.parseSingleParenExpr("sizeOF")
	if diag != nil {
		return nil, diag
	}
	return &ast.SizeOfExpr{Span: source.Span{Start: start.Span.Start, End: end.End}, Value: arg}, nil
}

func (p *Parser) parseDirectAddress() (ast.Expr, *diagnostics.Diagnostic) {
	start := p.advance()
	arg, end, diag := p.parseSingleParenExpr("aDDRESS")
	if diag != nil {
		return nil, diag
	}
	return &ast.DirectAddressExpr{Span: source.Span{Start: start.Span.Start, End: end.End}, Address: arg}, nil
}

func (p *Parser) parseSingleParenExpr(name string) (ast.Expr, source.Span, *diagnostics.Diagnostic) {
	if _, diag := p.expect(token.LeftParen, "expected '(' after "+name); diag != nil {
		return nil, source.Span{}, diag
	}
	expr, diag := p.parseExpression(0)
	if diag != nil {
		return nil, source.Span{}, diag
	}
	end, diag := p.expect(token.RightParen, "expected ')' after "+name+" argument")
	if diag != nil {
		return nil, source.Span{}, diag
	}
	return expr, end.Span, nil
}

func (p *Parser) parseIN() (ast.Expr, *diagnostics.Diagnostic) {
	start := p.advance()
	if _, diag := p.expect(token.LeftParen, "expected '(' after IN"); diag != nil {
		return nil, diag
	}
	sourceExpr, diag := p.parseExpression(0)
	if diag != nil {
		return nil, diag
	}
	if _, diag := p.expect(token.Comma, "expected comma after IN source"); diag != nil {
		return nil, diag
	}
	offset, diag := p.parseExpression(0)
	if diag != nil {
		return nil, diag
	}
	if _, diag := p.expect(token.Comma, "expected comma after IN offset"); diag != nil {
		return nil, diag
	}
	length, diag := p.parseExpression(0)
	if diag != nil {
		return nil, diag
	}
	if _, diag := p.expect(token.Comma, "expected comma after IN length"); diag != nil {
		return nil, diag
	}
	if !p.at(token.Identifier) {
		return nil, p.diagCurrent("expected IN unit")
	}
	unit := p.advance()
	end, diag := p.expect(token.RightParen, "expected ')' after IN arguments")
	if diag != nil {
		return nil, diag
	}
	return &ast.INExpr{Span: source.Span{Start: start.Span.Start, End: end.Span.End}, Source: sourceExpr, Offset: offset, Length: length, Unit: unit.Lexeme}, nil
}

func (p *Parser) currentBinaryOperator() (string, int, bool) {
	// `_` remains a legal identifier in primary/name positions. Only the
	// complete identifier token between operands is the structural operator;
	// underscores within names keep their existing lexical ownership.
	if p.current().Kind == token.Identifier && p.current().Lexeme == "_" {
		return "_", precStructural, true
	}
	switch p.current().Kind {
	case token.KeywordOr:
		return "or", precOr, true
	case token.KeywordXor:
		return "xor", precXor, true
	case token.KeywordAnd:
		return "and", precAnd, true
	case token.Equal:
		return "=", precCompare, true
	case token.Bang:
		return "!", precCompare, true
	case token.Greater:
		return ">", precCompare, true
	case token.Less:
		return "<", precCompare, true
	case token.GreaterEqual:
		return ">=", precCompare, true
	case token.LessEqual:
		return "<=", precCompare, true
	case token.KeywordShiftLeft:
		return "shl", precShift, true
	case token.KeywordShr:
		return "shr", precShift, true
	case token.Plus:
		return "+", precAdd, true
	case token.Minus:
		return "-", precAdd, true
	case token.Star:
		return "*", precMul, true
	case token.Slash:
		return "/", precMul, true
	case token.Percent:
		return "%", precMul, true
	default:
		return "", 0, false
	}
}

func (p *Parser) isStorageStartAt(index int) bool {
	if index >= len(p.tokens) {
		return false
	}
	tok := p.tokens[index]
	if tok.Kind == token.Identifier && tok.Lexeme == "__" {
		return true
	}
	return tok.Kind == token.DecimalInteger
}

func (p *Parser) isNaturalPathStartAt(index int) bool {
	if index >= len(p.tokens) || p.tokens[index].Kind != token.Identifier {
		return false
	}
	next := index + 1
	if next < len(p.tokens) && p.isNaturalSelectorStart(p.tokens[next].Kind) {
		next++
	}
	return next < len(p.tokens) && p.tokens[next].Kind == token.KeywordOf
}

func (p *Parser) isNaturalSelectorStart(kind token.Kind) bool {
	return kind == token.Identifier || kind == token.HardwareIdentifier || kind == token.DecimalInteger
}

func (p *Parser) isHashToken(tok token.Token) bool {
	if tok.Kind == token.SHA256 {
		return true
	}
	if tok.Kind != token.DecimalInteger || len(tok.Lexeme) != 64 {
		return false
	}
	for _, ch := range tok.Lexeme {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

func (p *Parser) expectName(message string) (ast.Name, *diagnostics.Diagnostic) {
	if !p.at(token.Identifier) {
		return ast.Name{}, p.diagCurrent(message)
	}
	tok := p.advance()
	return ast.Name{Span: tok.Span, Text: tok.Lexeme}, nil
}

func (p *Parser) expectQualifiedName(message string) (ast.Name, *diagnostics.Diagnostic) {
	if !p.at(token.Identifier) {
		return ast.Name{}, p.diagCurrent(message)
	}
	first := p.advance()
	if !p.match(token.Dot) {
		return ast.Name{Span: first.Span, Text: first.Lexeme}, nil
	}
	member, diag := p.expect(token.Identifier, "expected member name after '.'")
	if diag != nil {
		return ast.Name{}, diag
	}
	return ast.Name{Span: source.Span{Start: first.Span.Start, End: member.Span.End}, Alias: first.Lexeme, Text: member.Lexeme}, nil
}

func (p *Parser) consumeEndIf() (source.Span, *diagnostics.Diagnostic) {
	start, diag := p.expect(token.KeywordEnd, "expected 'end if'")
	if diag != nil {
		return source.Span{}, diag
	}
	endWord, diag := p.expect(token.KeywordIf, "expected 'if' after 'end'")
	if diag != nil {
		return source.Span{}, diag
	}
	end, diag := p.consumeStatementEnd("expected end after end if")
	if diag != nil {
		return source.Span{}, diag
	}
	return source.Span{Start: start.Span.Start, End: spanEnd(endWord, end)}, nil
}

func (p *Parser) consumeStatementEnd(message string) (source.Span, *diagnostics.Diagnostic) {
	p.skipContinuations()
	if p.at(token.Newline) {
		tok := p.advance()
		return tok.Span, nil
	}
	if p.at(token.EOF) {
		return p.current().Span, nil
	}
	return source.Span{}, p.diagCurrent(message)
}

func (p *Parser) consumeRequiredStatementEnd(message string) (source.Span, *diagnostics.Diagnostic) {
	p.skipContinuations()
	if p.at(token.Newline) {
		tok := p.advance()
		return tok.Span, nil
	}
	return source.Span{}, p.diagCurrent(message)
}

func (p *Parser) atStatementEnd() bool {
	p.skipContinuations()
	return p.at(token.Newline) || p.at(token.EOF)
}

func (p *Parser) atEndIf() bool {
	return p.at(token.KeywordEnd) && p.peekKind(1) == token.KeywordIf
}

func (p *Parser) atEndBreakup() bool {
	return p.at(token.KeywordEnd) && p.peekKind(1) == token.KeywordBreakup
}

func (p *Parser) skipBlankLines() {
	for {
		p.skipContinuations()
		if !p.at(token.Newline) {
			return
		}
		p.advance()
	}
}

func (p *Parser) skipContinuations() {
	for p.at(token.LineContinuation) {
		p.advance()
	}
}

func (p *Parser) at(kind token.Kind) bool {
	return p.current().Kind == kind
}

func (p *Parser) match(kind token.Kind) bool {
	if p.at(kind) {
		p.advance()
		return true
	}
	return false
}

func (p *Parser) expect(kind token.Kind, message string) (token.Token, *diagnostics.Diagnostic) {
	if p.at(kind) {
		return p.advance(), nil
	}
	return token.Token{}, p.diagCurrent(message + ", got " + p.current().Kind.String())
}

func (p *Parser) current() token.Token {
	if p.index >= len(p.tokens) {
		return p.tokens[len(p.tokens)-1]
	}
	return p.tokens[p.index]
}

func (p *Parser) previous() token.Token {
	if p.index <= 0 {
		return p.tokens[0]
	}
	return p.tokens[p.index-1]
}

func (p *Parser) peekKind(distance int) token.Kind {
	index := p.index + distance
	if index >= len(p.tokens) {
		return token.EOF
	}
	return p.tokens[index].Kind
}

func (p *Parser) advance() token.Token {
	tok := p.current()
	if p.index < len(p.tokens)-1 {
		p.index++
	}
	return tok
}

func (p *Parser) diagCurrent(message string) *diagnostics.Diagnostic {
	return p.diagAt(p.current(), message)
}

func (p *Parser) diagAt(tok token.Token, message string) *diagnostics.Diagnostic {
	return &diagnostics.Diagnostic{Category: categoryParse, File: p.file.Name, Span: tok.Span, Message: message}
}

func spanEnd(primary token.Token, fallback source.Span) source.Position {
	if primary.Span.End.Offset > fallback.End.Offset {
		return primary.Span.End
	}
	return fallback.End
}

func (p *Parser) rawIndentFor(tok token.Token) string {
	offset := tok.Span.Start.Offset
	lineStart := offset
	for lineStart > 0 && p.file.Text[lineStart-1] != '\n' && p.file.Text[lineStart-1] != '\r' {
		lineStart--
	}
	return p.file.Text[lineStart:offset]
}
