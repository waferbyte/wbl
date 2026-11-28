// Package semantic validates V3 modules, imports, names, function contracts,
// and hidden literal promotion after parsing. It remains target-neutral.
package semantic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"waferbyte/wbl/compiler-v3/ast"
	"waferbyte/wbl/compiler-v3/diagnostics"
	"waferbyte/wbl/compiler-v3/hir"
	"waferbyte/wbl/compiler-v3/lexer"
	"waferbyte/wbl/compiler-v3/parser"
	"waferbyte/wbl/compiler-v3/source"
	"waferbyte/wbl/compiler-v3/token"
)

const categorySemantic = "E-SEMANTIC"

type Options struct {
	ModuleAlias    string
	LayoutResolver LayoutResolver
	TokenCache     TokenCache
	SourceProvider SourceProvider
	Context        context.Context
}

// TokenCache is a target-neutral per-module frontend cache. Implementations
// may return deterministic token streams for an exact source hash, avoiding
// re-lexing without changing parse, semantic, HIR, or target behavior.
type TokenCache interface {
	LoadTokens(displayPath string, sourceSHA256 string) ([]token.Token, bool)
	StoreTokens(displayPath string, sourceSHA256 string, tokens []token.Token)
}

type Result struct {
	Program *hir.Program
}

type LayoutResolver interface {
	ResolveLayoutPath(LayoutRequest) (LayoutRegion, bool)
}

type LayoutRequest struct {
	File     string
	ModuleID string
	Segments []LayoutSegment
	Span     source.Span
}

type LayoutSegment struct {
	Name         string
	SelectorText string
	Span         source.Span
}

type LayoutRegion struct {
	SourceVariable string
	Offset         string
	Length         string
	Unit           string
}

func AnalyzePath(path string, options Options) (*Result, *diagnostics.Diagnostic) {
	if strings.TrimSpace(options.ModuleAlias) == "" {
		return nil, commandLineDiagnostic("missing --module for semantic analysis")
	}
	if strings.ContainsAny(options.ModuleAlias, "/\\.") {
		return nil, commandLineDiagnostic("module alias must be a simple alias without path punctuation")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, commandLineDiagnostic(fmt.Sprintf("resolve source path: %v", err))
	}
	rootDir := filepath.Dir(abs)
	provider := options.SourceProvider
	if provider == nil {
		provider = diskSourceProvider{rootDir: rootDir}
	}
	ctx := options.Context
	if ctx == nil {
		ctx = context.Background()
	}
	l := &loader{
		rootDir:        rootDir,
		ctx:            ctx,
		sourceProvider: provider,
		modules:        map[string]*moduleState{},
		layoutResolver: options.LayoutResolver,
		tokenCache:     options.TokenCache,
	}
	root, diag := l.loadModule(abs, options.ModuleAlias, nil, nil)
	if diag != nil {
		return nil, diag
	}
	program := l.buildProgram(root, options.ModuleAlias)
	return &Result{Program: program}, nil
}

// AnalyzePathDiagnostics returns all independent semantic diagnostics that can
// be collected safely after a successful parse. Existing production build paths
// may still use AnalyzePath's fail-fast API.
func AnalyzePathDiagnostics(path string, options Options) (*Result, []diagnostics.Diagnostic) {
	result, d := AnalyzePath(path, options)
	if d == nil {
		return result, nil
	}
	collected := collectIndependentDiagnostics(path, options)
	if len(collected) == 0 {
		return nil, []diagnostics.Diagnostic{*d}
	}
	return nil, diagnostics.NormalizeList(collected)
}

type loader struct {
	rootDir        string
	ctx            context.Context
	sourceProvider SourceProvider
	imports        importTraversal
	modules        map[string]*moduleState
	moduleOrder    []*moduleState
	nextModuleID   int
	layoutResolver LayoutResolver
	tokenCache     TokenCache
}

type moduleState struct {
	loader       *loader
	id           string
	absPath      string
	displayPath  string
	raw          []byte
	sourceSHA256 string
	file         source.File
	program      *ast.Program
	// aliases records incoming edge labels for HIR provenance only. Those
	// names belong to importers and are never bindings inside this module.
	aliases       []string
	aliasNames    map[string]bool // allocated only for modules with several incoming aliases
	selfAlias     string          // only the root has an explicit compiler-input alias
	importAliases map[string]source.Span
	importTargets map[string]*moduleState
	imports       []*hir.Import
	variables     map[string]*hir.Variable
	varOrder      []*hir.Variable
	getFunctions  map[string]*functionState
	getOrder      []*functionState
	setFunctions  map[string]*functionState
	setOrder      []*functionState
	hiddenOrder   []*hir.HiddenLiteral
	breakups      []*hir.Breakup
	statements    []*hir.Stmt
	analyzed      bool
	nextVarID     int
	nextLiteralID int
	nextFuncID    int
}

type functionState struct {
	decl     ast.Statement
	hir      *hir.Function
	bindings map[string]*hir.Binding
}

type functionContext struct {
	bindings map[string]*hir.Binding
	fn       *hir.Function
	locals   map[string]*hir.Variable
	nextID   int
}

func (l *loader) loadModule(absPath string, alias string, importer *moduleState, importDecl *ast.ImportDecl) (*moduleState, *diagnostics.Diagnostic) {
	if diag := l.checkContext(); diag != nil {
		return nil, diag
	}
	requestedPath := filepath.Clean(absPath)
	cleanPath := l.imports.logicalPath(requestedPath)
	if existing := l.modules[cleanPath]; existing != nil {
		return l.reuseModule(existing, alias, importer, importDecl)
	}

	snapshot, err := l.sourceProvider.ReadSource(l.ctx, cleanPath)
	if err != nil {
		if importDecl != nil {
			return nil, diag(importer.file.Name, importDecl.Span, fmt.Sprintf("missing imported file %q: %v", importDecl.Path, err))
		}
		return nil, commandLineDiagnostic(fmt.Sprintf("read source file: %v", err))
	}
	if snapshot.LogicalPath != "" {
		cleanPath = filepath.Clean(snapshot.LogicalPath)
	}
	raw := append([]byte(nil), snapshot.Bytes...)
	actual := sha256Hex(raw)
	if importDecl != nil && !strings.EqualFold(importDecl.SHA256, actual) {
		return nil, importHashDiagnostic(importer.file.Name, importDecl.Span, importDecl.Path, importDecl.SHA256, actual)
	}
	l.imports.registerPath(requestedPath, cleanPath)
	if existing := l.modules[cleanPath]; existing != nil {
		if actual != existing.sourceSHA256 {
			return nil, importIdentityDiagnostic(importer.file.Name, importDecl.Span, snapshot.LogicalPath, existing.sourceSHA256, actual)
		}
		return l.reuseModule(existing, alias, importer, importDecl)
	}

	displayPath := snapshot.DisplayPath
	if displayPath == "" {
		displayPath = l.displayPath(cleanPath)
	}
	file := source.File{Name: displayPath, Text: string(raw)}
	tokens, lexDiag := l.scanTokens(moduleTokenRequest{file: file, sourceSHA256: actual})
	if lexDiag != nil {
		return nil, lexDiag
	}
	parsed, parseDiag := parser.Parse(file, tokens)
	if parseDiag != nil {
		return nil, parseDiag
	}

	l.nextModuleID++
	module := &moduleState{
		loader:        l,
		id:            fmt.Sprintf("module.%04d", l.nextModuleID),
		absPath:       cleanPath,
		displayPath:   displayPath,
		raw:           raw,
		sourceSHA256:  actual,
		file:          file,
		program:       parsed,
		importAliases: map[string]source.Span{},
		importTargets: map[string]*moduleState{},
		variables:     map[string]*hir.Variable{},
		getFunctions:  map[string]*functionState{},
		setFunctions:  map[string]*functionState{},
	}
	module.addAlias(alias)
	if importer == nil {
		module.selfAlias = alias
	}
	l.modules[cleanPath] = module
	l.moduleOrder = append(l.moduleOrder, module)

	if importDecl != nil && importer != nil {
		if diag := importer.addImportEdge(importDecl, module, actual); diag != nil {
			return nil, diag
		}
	}

	var via importEdge
	if importDecl != nil && importer != nil {
		via = importLocation(importer.file.Name, importDecl)
	}
	l.imports.begin(cleanPath, displayPath, via)

	if diag := module.collectHeaders(); diag != nil {
		return nil, diag
	}
	if diag := l.loadImports(module); diag != nil {
		return nil, diag
	}
	if diag := module.lowerStatements(); diag != nil {
		return nil, diag
	}
	l.imports.complete(cleanPath)
	module.analyzed = true
	return module, nil
}

// Cached source bytes are the immutable snapshot of this analysis. Every edge
// still verifies its declared hash before cycle detection or acceptance.
func (l *loader) reuseModule(existing *moduleState, alias string, importer *moduleState, decl *ast.ImportDecl) (*moduleState, *diagnostics.Diagnostic) {
	if decl != nil && importer != nil {
		if !strings.EqualFold(decl.SHA256, existing.sourceSHA256) {
			return nil, importHashDiagnostic(importer.file.Name, decl.Span, decl.Path, decl.SHA256, existing.sourceSHA256)
		}
		if d := l.imports.cycle(existing.absPath, importer.file.Name, decl.Span); d != nil {
			return nil, d
		}
		if d := importer.addImportEdge(decl, existing, existing.sourceSHA256); d != nil {
			return nil, d
		}
	}
	existing.addAlias(alias)
	return existing, nil
}

type moduleTokenRequest struct {
	file         source.File
	sourceSHA256 string
}

func (l *loader) scanTokens(request moduleTokenRequest) ([]token.Token, *diagnostics.Diagnostic) {
	if l.tokenCache != nil {
		if tokens, ok := l.tokenCache.LoadTokens(request.file.Name, request.sourceSHA256); ok {
			return tokens, nil
		}
	}
	tokens, diag := lexer.ScanAll(request.file)
	if diag != nil {
		return nil, diag
	}
	if l.tokenCache != nil {
		l.tokenCache.StoreTokens(request.file.Name, request.sourceSHA256, tokens)
	}
	return tokens, nil
}

func (l *loader) loadImports(module *moduleState) *diagnostics.Diagnostic {
	for _, statement := range module.program.Statements {
		if diag := l.checkContext(); diag != nil {
			return diag
		}
		importDecl, ok := statement.(*ast.ImportDecl)
		if !ok {
			continue
		}
		if previous, exists := module.importAliases[importDecl.Alias]; exists {
			return diagRelated(module.file.Name, importDecl.Span, fmt.Sprintf("duplicate import alias %q", importDecl.Alias), module.file.Name, previous, "previous import alias declaration")
		}
		resolved, err := l.sourceProvider.ResolveImport(l.ctx, module.absPath, importDecl.Path)
		if err != nil {
			return diag(module.file.Name, importDecl.Span, fmt.Sprintf("resolve imported file %q: %v", importDecl.Path, err))
		}
		resolved = filepath.Clean(resolved)

		if _, d := l.loadModule(resolved, importDecl.Alias, module, importDecl); d != nil {
			return d
		}
	}
	return nil
}

func (m *moduleState) addAlias(alias string) {
	if alias == "" {
		return
	}
	if m.aliasNames != nil {
		if m.aliasNames[alias] {
			return
		}
		m.aliasNames[alias] = true
	} else {
		// Most modules have one incoming alias. Avoid allocating a map there,
		// and stop linear scans once a shared dependency has several aliases.
		for _, existing := range m.aliases {
			if existing == alias {
				return
			}
		}
		if len(m.aliases) == 2 {
			m.aliasNames = map[string]bool{m.aliases[0]: true, m.aliases[1]: true, alias: true}
		}
	}
	m.aliases = append(m.aliases, alias)
}

func (m *moduleState) addImportEdge(importDecl *ast.ImportDecl, target *moduleState, actual string) *diagnostics.Diagnostic {
	if previous, exists := m.importAliases[importDecl.Alias]; exists {
		return diagRelated(m.file.Name, importDecl.Span, fmt.Sprintf("duplicate import alias %q", importDecl.Alias), m.file.Name, previous, "previous import alias declaration")
	}
	if actual == "" {
		actual = target.sourceSHA256
	}
	m.importAliases[importDecl.Alias] = importDecl.Span
	m.importTargets[importDecl.Alias] = target
	m.imports = append(m.imports, &hir.Import{
		Kind:             "Import",
		Alias:            importDecl.Alias,
		Mode:             string(importDecl.Mode),
		DeclaredPath:     importDecl.Path,
		ResolvedPath:     target.displayPath,
		ModuleID:         target.id,
		DeclaredSHA256:   strings.ToLower(importDecl.SHA256),
		ActualSHA256:     actual,
		DeclarationSpan:  importDecl.Span,
		ImportedFileSpan: target.program.Span,
	})
	return nil
}

func (m *moduleState) collectHeaders() *diagnostics.Diagnostic {
	for _, statement := range m.program.Statements {
		switch n := statement.(type) {
		case *ast.VariableDecl:
			if lexer.IsHardwareName(n.Name) {
				return diag(m.file.Name, n.Span, fmt.Sprintf("ordinary variable %q uses reserved hardware casing", n.Name))
			}
			if _, d := m.declareVariable(n.Name, n.Span, n.Storage); d != nil {
				return d
			}
		case *ast.AssignmentStmt:
			m.collectTargetVariable(n.Target)
		case *ast.GetFunctionDecl:
			if previous, exists := m.getFunctions[n.Name.Text]; exists {
				return diagRelated(m.file.Name, n.Name.Span, fmt.Sprintf("duplicate get-function %q", n.Name.Text), m.file.Name, functionDeclSpan(previous), "previous get-function declaration")
			}
			fn, d := m.makeGetFunction(n)
			if d != nil {
				return d
			}
			state := &functionState{decl: n, hir: fn, bindings: bindingMap(fn.Bindings)}
			m.getFunctions[n.Name.Text] = state
			m.getOrder = append(m.getOrder, state)
		case *ast.SetFunctionDecl:
			if previous, exists := m.setFunctions[n.Name.Text]; exists {
				return diagRelated(m.file.Name, n.Name.Span, fmt.Sprintf("duplicate set-function %q", n.Name.Text), m.file.Name, functionDeclSpan(previous), "previous set-function declaration")
			}
			fn, d := m.makeSetFunction(n)
			if d != nil {
				return d
			}
			state := &functionState{decl: n, hir: fn, bindings: bindingMap(fn.Bindings)}
			m.setFunctions[n.Name.Text] = state
			m.setOrder = append(m.setOrder, state)
		}
	}
	// All source-visible working names belong to this module. Collect the
	// complete inventory before lowering any body or qualified reference.
	for _, statement := range m.program.Statements {
		switch n := statement.(type) {
		case *ast.GetFunctionDecl:
			if d := m.collectOwnedNames(n.Body, m.getFunctions[n.Name.Text].bindings); d != nil {
				return d
			}
		case *ast.SetFunctionDecl:
			if d := m.collectOwnedNames(n.Body, m.setFunctions[n.Name.Text].bindings); d != nil {
				return d
			}
		case *ast.IfStmt, *ast.DoWhileStmt:
			if d := m.collectOwnedNames([]ast.Statement{statement}, nil); d != nil {
				return d
			}
		}
	}
	return nil
}

func (m *moduleState) collectTargetVariable(expr ast.Expr) {
	identifier, ok := expr.(*ast.IdentifierExpr)
	if !ok {
		return
	}
	if lexer.IsHardwareName(identifier.Name) {
		return
	}
	m.internVariable(identifier.Name, identifier.Span)
}

// Binding spellings are aliases supplied by an activation, not owned variables.
// Assignments and free reads intern one module symbol; only an additional
// explicit storage declaration is a duplicate declaration.
func (m *moduleState) collectOwnedNames(stmts []ast.Statement, bindings map[string]*hir.Binding) *diagnostics.Diagnostic {
	bound := map[string]bool{}
	for name := range bindings {
		bound[name] = true
	}
	expr := func(e ast.Expr) {
		if e != nil {
			m.predeclareFreeReadExpr(e, bound)
		}
	}
	for _, statement := range stmts {
		switch n := statement.(type) {
		case *ast.VariableDecl:
			if binding := bindings[n.Name]; binding != nil {
				return diagRelated(m.file.Name, n.Span, fmt.Sprintf("variable %q declaration conflicts with function binding", n.Name), m.file.Name, binding.Span, "function binding")
			}
			if lexer.IsHardwareName(n.Name) {
				return diag(m.file.Name, n.Span, fmt.Sprintf("ordinary variable %q uses reserved hardware casing", n.Name))
			}
			if _, d := m.declareVariable(n.Name, n.Span, n.Storage); d != nil {
				return d
			}
			expr(n.Initializer)
		case *ast.AssignmentStmt:
			expr(n.Target)
			expr(n.Value)
		case *ast.IfStmt:
			expr(n.Condition)
			if d := m.collectOwnedNames(n.Then, bindings); d != nil {
				return d
			}
			if d := m.collectOwnedNames(n.Else, bindings); d != nil {
				return d
			}
		case *ast.DoWhileStmt:
			expr(n.Condition)
			if d := m.collectOwnedNames(n.Body, bindings); d != nil {
				return d
			}
		case *ast.GetCallStmt:
			for _, arg := range n.Args {
				expr(arg)
			}
			for _, result := range n.Results {
				if !bound[result.Text] {
					m.internVariable(result.Text, result.Span)
				}
			}
		case *ast.SetCallStmt:
			for _, arg := range n.Args {
				expr(arg)
			}
		case *ast.CompletionStmt:
			expr(n.Value)
		}
	}
	return nil
}

func (m *moduleState) predeclareFreeReadExpr(expr ast.Expr, assigned map[string]bool) {
	switch n := expr.(type) {
	case *ast.IdentifierExpr:
		if !assigned[n.Name] && !lexer.IsHardwareName(n.Name) {
			m.internVariable(n.Name, n.Span)
		}
	case *ast.UnaryExpr:
		m.predeclareFreeReadExpr(n.Operand, assigned)
	case *ast.BinaryExpr:
		m.predeclareFreeReadExpr(n.Left, assigned)
		m.predeclareFreeReadExpr(n.Right, assigned)
	case *ast.ATExpr:
		m.predeclareFreeReadExpr(n.Address, assigned)
	case *ast.AddressATExpr:
		m.predeclareFreeReadExpr(n.Value, assigned)
	case *ast.INExpr:
		m.predeclareFreeReadExpr(n.Source, assigned)
		m.predeclareFreeReadExpr(n.Offset, assigned)
		m.predeclareFreeReadExpr(n.Length, assigned)
	case *ast.SizeOfExpr:
		m.predeclareFreeReadExpr(n.Value, assigned)
	case *ast.DirectAddressExpr:
		m.predeclareFreeReadExpr(n.Address, assigned)
	case *ast.NaturalPathExpr, *ast.QualifiedExpr, *ast.HardwareExpr, *ast.DecimalLiteralExpr:
		return
	}
}

func (m *moduleState) lowerStatements() *diagnostics.Diagnostic {
	for _, statement := range m.program.Statements {
		if diag := m.loader.checkContext(); diag != nil {
			return diag
		}
		switch statement.(type) {
		case *ast.ImportDecl:
			continue
		case *ast.GetFunctionDecl, *ast.SetFunctionDecl:
			continue
		}
		lowered, d := m.lowerStmt(statement, nil)
		if d != nil {
			return d
		}
		if lowered != nil {
			m.statements = append(m.statements, lowered)
		}
	}
	if d := m.validateViewWrites(m.statements, map[string]bool{}); d != nil {
		return d
	}
	for _, fn := range m.getOrder {
		decl := fn.decl.(*ast.GetFunctionDecl)
		body, d := m.lowerBlock(decl.Body, newFunctionContext(fn.hir, fn.bindings))
		if d != nil {
			return d
		}
		fn.hir.Body = body
	}
	for _, fn := range m.setOrder {
		decl := fn.decl.(*ast.SetFunctionDecl)
		body, d := m.lowerBlock(decl.Body, newFunctionContext(fn.hir, fn.bindings))
		if d != nil {
			return d
		}
		fn.hir.Body = body
	}
	return nil
}

func (m *moduleState) lowerBlock(statements []ast.Statement, ctx *functionContext) ([]*hir.Stmt, *diagnostics.Diagnostic) {
	out := make([]*hir.Stmt, 0, len(statements))
	for _, statement := range statements {
		lowered, d := m.lowerStmt(statement, ctx)
		if d != nil {
			return nil, d
		}
		if lowered != nil {
			out = append(out, lowered)
		}
	}
	if d := m.validateViewWrites(out, map[string]bool{}); d != nil {
		return nil, d
	}
	return out, nil
}

func (m *moduleState) lowerStmt(statement ast.Statement, ctx *functionContext) (*hir.Stmt, *diagnostics.Diagnostic) {
	switch n := statement.(type) {
	case *ast.VariableDecl:
		var variable *hir.Variable
		variable = m.internVariable(n.Name, n.Span)
		stmt := &hir.Stmt{Kind: "VariableDecl", Span: n.Span, VariableID: variable.ID}
		if n.Initializer != nil {
			value, d := m.lowerExpr(n.Initializer, ctx)
			if d != nil {
				return nil, d
			}
			stmt.Value = value
		}
		return stmt, nil
	case *ast.AssignmentStmt:
		if n.View {
			return m.lowerViewBinding(n, ctx)
		}
		target, d := m.lowerWritable(n.Target, ctx)
		if d != nil {
			return nil, d
		}
		value, d := m.lowerExpr(n.Value, ctx)
		if d != nil {
			return nil, d
		}
		if value.Kind == "Binary" && value.Operator == "_" && target.Kind != "VariableRef" && target.Kind != "BindingRef" {
			return nil, diag(m.file.Name, n.Span, "a structural expression requires an independent variable/binding head destination")
		}
		return &hir.Stmt{Kind: "Assignment", Span: n.Span, Target: target, Value: value}, nil
	case *ast.IfStmt:
		cond, d := m.lowerExpr(n.Condition, ctx)
		if d != nil {
			return nil, d
		}
		thenBody, d := m.lowerBlock(n.Then, ctx)
		if d != nil {
			return nil, d
		}
		elseBody, d := m.lowerBlock(n.Else, ctx)
		if d != nil {
			return nil, d
		}
		return &hir.Stmt{Kind: "If", Span: n.Span, Condition: cond, Then: thenBody, Else: elseBody}, nil
	case *ast.DoWhileStmt:
		cond, d := m.lowerExpr(n.Condition, ctx)
		if d != nil {
			return nil, d
		}
		body, d := m.lowerBlock(n.Body, ctx)
		if d != nil {
			return nil, d
		}
		return &hir.Stmt{Kind: "DoWhile", Span: n.Span, Condition: cond, Body: body}, nil
	case *ast.ContinueStmt:
		return &hir.Stmt{Kind: "Continue", Span: n.Span}, nil
	case *ast.ExitLoopStmt:
		return &hir.Stmt{Kind: "ExitLoop", Span: n.Span}, nil
	case *ast.GetCallStmt:
		call, d := m.lowerGetCall(n, ctx)
		if d != nil {
			return nil, d
		}
		return &hir.Stmt{Kind: "GetCall", Span: n.Span, Call: call}, nil
	case *ast.SetCallStmt:
		call, d := m.lowerSetCall(n, ctx)
		if d != nil {
			return nil, d
		}
		return &hir.Stmt{Kind: "SetCall", Span: n.Span, Call: call}, nil
	case *ast.CompletionStmt:
		stmt := &hir.Stmt{Kind: "Completion", Span: n.Span, Completion: string(n.Kind)}
		if n.Value != nil {
			value, d := m.lowerExpr(n.Value, ctx)
			if d != nil {
				return nil, d
			}
			stmt.Value = value
		}
		return stmt, nil
	case *ast.BreakupDecl:
		breakup := m.lowerBreakup(n)
		m.breakups = append(m.breakups, breakup)
		return &hir.Stmt{Kind: "BreakupDecl", Span: n.Span}, nil
	default:
		return nil, diag(m.file.Name, statement.NodeSpan(), fmt.Sprintf("unsupported AST statement %T", statement))
	}
}

func (m *moduleState) lowerExpr(expr ast.Expr, ctx *functionContext) (*hir.Expr, *diagnostics.Diagnostic) {
	switch n := expr.(type) {
	case *ast.IdentifierExpr:
		return m.resolveIdentifier(n.Name, n.Span, ctx), nil
	case *ast.QualifiedExpr:
		return m.resolveQualifiedVariable(n.Name)
	case *ast.HardwareExpr:
		return &hir.Expr{Kind: "HardwareRef", Span: n.Span, HardwareName: n.Name}, nil
	case *ast.DecimalLiteralExpr:
		lit := m.addHiddenLiteral(n.Value, n.Span)
		return &hir.Expr{Kind: "HiddenLiteralRef", Span: n.Span, LiteralID: lit.ID, LiteralLabel: lit.Label}, nil
	case *ast.UTF8LiteralExpr:
		lit := m.addHiddenLiteral("", n.Span)
		lit.ExactBytes, lit.Bytes = true, n.Bytes
		return &hir.Expr{Kind: "HiddenLiteralRef", Span: n.Span, LiteralID: lit.ID, LiteralLabel: lit.Label}, nil
	case *ast.UnaryExpr:
		operand, d := m.lowerExpr(n.Operand, ctx)
		if d != nil {
			return nil, d
		}
		return &hir.Expr{Kind: "Unary", Span: n.Span, Operator: n.Operator, Operand: operand}, nil
	case *ast.BinaryExpr:
		left, d := m.lowerExpr(n.Left, ctx)
		if d != nil {
			return nil, d
		}
		right, d := m.lowerExpr(n.Right, ctx)
		if d != nil {
			return nil, d
		}
		return &hir.Expr{Kind: "Binary", Span: n.Span, Operator: n.Operator, OperatorSpan: n.OperatorSpan, Left: left, Right: right}, nil
	case *ast.ATExpr:
		address, d := m.lowerExpr(n.Address, ctx)
		if d != nil {
			return nil, d
		}
		return &hir.Expr{Kind: "AT", Span: n.Span, Address: address}, nil
	case *ast.AddressATExpr:
		value, d := m.lowerExpr(n.Value, ctx)
		if d != nil {
			return nil, d
		}
		return &hir.Expr{Kind: "AddressAT", Span: n.Span, Value: value}, nil
	case *ast.INExpr:
		src, d := m.lowerExpr(n.Source, ctx)
		if d != nil {
			return nil, d
		}
		offset, d := m.lowerExpr(n.Offset, ctx)
		if d != nil {
			return nil, d
		}
		length, d := m.lowerExpr(n.Length, ctx)
		if d != nil {
			return nil, d
		}
		return &hir.Expr{Kind: "IN", Span: n.Span, Source: src, Offset: offset, Length: length, Unit: n.Unit}, nil
	case *ast.SizeOfExpr:
		value, d := m.lowerExpr(n.Value, ctx)
		if d != nil {
			return nil, d
		}
		return &hir.Expr{Kind: "SizeOF", Span: n.Span, Value: value}, nil
	case *ast.DirectAddressExpr:
		address, d := m.lowerExpr(n.Address, ctx)
		if d != nil {
			return nil, d
		}
		return &hir.Expr{Kind: "DirectAddress", Span: n.Span, Address: address}, nil
	case *ast.NaturalPathExpr:
		return m.lowerNaturalPathRead(n, ctx)
	default:
		return nil, diag(m.file.Name, expr.NodeSpan(), fmt.Sprintf("unsupported AST expression %T", expr))
	}
}

func (m *moduleState) lowerWritable(expr ast.Expr, ctx *functionContext) (*hir.Expr, *diagnostics.Diagnostic) {
	switch n := expr.(type) {
	case *ast.IdentifierExpr:
		return m.resolveIdentifier(n.Name, n.Span, ctx), nil
	case *ast.QualifiedExpr:
		return m.resolveQualifiedVariable(n.Name)
	case *ast.HardwareExpr:
		return &hir.Expr{Kind: "HardwareRef", Span: n.Span, HardwareName: n.Name}, nil
	case *ast.DirectAddressExpr:
		return m.lowerExpr(n, ctx)
	case *ast.NaturalPathExpr:
		return m.lowerNaturalPathRef(n, ctx)
	default:
		return nil, diag(m.file.Name, expr.NodeSpan(), "expected writable WBL result variable or reference")
	}
}

func (m *moduleState) resolveIdentifier(name string, span source.Span, ctx *functionContext) *hir.Expr {
	if ctx != nil {
		if binding, ok := ctx.bindings[name]; ok {
			return &hir.Expr{Kind: "BindingRef", Span: span, Name: name, Binding: binding.Name}
		}

	}
	variable := m.internVariable(name, span)
	return &hir.Expr{Kind: "VariableRef", Span: span, Name: name, VariableID: variable.ID}
}

func (m *moduleState) resolveQualifiedVariable(name ast.QualifiedName) (*hir.Expr, *diagnostics.Diagnostic) {
	target := m.resolveModuleAlias(name.Alias)
	if target == nil {
		return nil, diag(m.file.Name, name.Span, fmt.Sprintf("unknown import alias %q", name.Alias))
	}
	variable := target.variables[name.Member]
	if variable == nil {
		return nil, diag(m.file.Name, name.Span, fmt.Sprintf("missing variable %q in module alias %q", name.Member, name.Alias))
	}
	return &hir.Expr{Kind: "VariableRef", Span: name.Span, Alias: name.Alias, ModuleID: target.id, Name: name.Member, VariableID: variable.ID}, nil
}

func (m *moduleState) resolveModuleAlias(alias string) *moduleState {
	if alias != "" && alias == m.selfAlias {
		return m
	}
	return m.importTargets[alias]
}

func (m *moduleState) lowerGetCall(n *ast.GetCallStmt, ctx *functionContext) (*hir.Call, *diagnostics.Diagnostic) {
	args, d := m.lowerExprs(n.Args, ctx)
	if d != nil {
		return nil, d
	}
	results, d := m.lowerResultNames(n.Results, ctx)
	if d != nil {
		return nil, d
	}
	call := &hir.Call{Kind: "get", Name: n.Name.Text, Alias: n.Name.Alias, Resolution: "unresolved", Args: args, Results: results}
	targetModule := m
	getFunctions := m.getFunctions
	setFunctions := m.setFunctions
	if n.Name.Alias != "" {
		targetModule = m.resolveModuleAlias(n.Name.Alias)
		if targetModule == nil {
			return nil, diag(m.file.Name, n.Name.Span, fmt.Sprintf("unknown import alias %q", n.Name.Alias))
		}
		getFunctions = targetModule.getFunctions
		setFunctions = targetModule.setFunctions
		call.ModuleID = targetModule.id
	}
	if fn, ok := getFunctions[n.Name.Text]; ok {
		if len(n.Args) != len(fn.hir.Params) {
			return nil, diagRelated(m.file.Name, n.Name.Span, fmt.Sprintf("get-call %q expects %d arguments, got %d", qualifiedDisplay(n.Name), len(fn.hir.Params), len(n.Args)), targetModule.file.Name, functionDeclSpan(fn), "callable declaration")
		}
		if len(n.Results) != len(fn.hir.Results) {
			return nil, diagRelated(m.file.Name, n.Name.Span, fmt.Sprintf("get-call %q expects %d results, got %d", qualifiedDisplay(n.Name), len(fn.hir.Results), len(n.Results)), targetModule.file.Name, functionDeclSpan(fn), "callable declaration")
		}
		call.Resolution = "same-module"
		call.ResolvedFunctionID = fn.hir.ID
		call.ModuleID = targetModule.id
	} else if n.Name.Alias != "" {
		if wrong, wrongKind := setFunctions[n.Name.Text]; wrongKind {
			return nil, diagRelated(m.file.Name, n.Name.Span, fmt.Sprintf("qualified get-call %q names a set-function", qualifiedDisplay(n.Name)), targetModule.file.Name, functionDeclSpan(wrong), "set-function declaration")
		}
		return nil, diag(m.file.Name, n.Name.Span, fmt.Sprintf("missing get-function %q in module alias %q", n.Name.Text, n.Name.Alias))
	}
	return call, nil
}

func (m *moduleState) lowerSetCall(n *ast.SetCallStmt, ctx *functionContext) (*hir.Call, *diagnostics.Diagnostic) {
	args, d := m.lowerExprs(n.Args, ctx)
	if d != nil {
		return nil, d
	}
	call := &hir.Call{Kind: "set", Name: n.Name.Text, Alias: n.Name.Alias, Resolution: "unresolved", Args: args}
	targetModule := m
	getFunctions := m.getFunctions
	setFunctions := m.setFunctions
	if n.Name.Alias != "" {
		targetModule = m.resolveModuleAlias(n.Name.Alias)
		if targetModule == nil {
			return nil, diag(m.file.Name, n.Name.Span, fmt.Sprintf("unknown import alias %q", n.Name.Alias))
		}
		getFunctions = targetModule.getFunctions
		setFunctions = targetModule.setFunctions
		call.ModuleID = targetModule.id
	}
	if fn, ok := setFunctions[n.Name.Text]; ok {
		if len(n.Args) != len(fn.hir.Params) {
			return nil, diagRelated(m.file.Name, n.Name.Span, fmt.Sprintf("set-call %q expects %d arguments, got %d", qualifiedDisplay(n.Name), len(fn.hir.Params), len(n.Args)), targetModule.file.Name, functionDeclSpan(fn), "callable declaration")
		}
		call.Resolution = "same-module"
		call.ResolvedFunctionID = fn.hir.ID
		call.ModuleID = targetModule.id
	} else if n.Name.Alias != "" {
		if wrong, wrongKind := getFunctions[n.Name.Text]; wrongKind {
			return nil, diagRelated(m.file.Name, n.Name.Span, fmt.Sprintf("qualified set-call %q names a get-function", qualifiedDisplay(n.Name)), targetModule.file.Name, functionDeclSpan(wrong), "get-function declaration")
		}
		return nil, diag(m.file.Name, n.Name.Span, fmt.Sprintf("missing set-function %q in module alias %q", n.Name.Text, n.Name.Alias))
	}
	return call, nil
}

func (m *moduleState) lowerResultNames(names []ast.Name, ctx *functionContext) ([]*hir.Expr, *diagnostics.Diagnostic) {
	results := make([]*hir.Expr, 0, len(names))
	for _, result := range names {
		if result.Alias != "" {
			resolved, d := m.resolveQualifiedVariable(ast.QualifiedName{Span: result.Span, Alias: result.Alias, Member: result.Text})
			if d != nil {
				return nil, d
			}
			results = append(results, resolved)
			continue
		}
		results = append(results, m.resolveIdentifier(result.Text, result.Span, ctx))
	}
	return results, nil
}

func (m *moduleState) lowerExprs(exprs []ast.Expr, ctx *functionContext) ([]*hir.Expr, *diagnostics.Diagnostic) {
	out := make([]*hir.Expr, 0, len(exprs))
	for _, expr := range exprs {
		lowered, d := m.lowerExpr(expr, ctx)
		if d != nil {
			return nil, d
		}
		out = append(out, lowered)
	}
	return out, nil
}

func (m *moduleState) lowerNaturalPathRead(n *ast.NaturalPathExpr, ctx *functionContext) (*hir.Expr, *diagnostics.Diagnostic) {
	ref, d := m.lowerNaturalPathRef(n, ctx)
	if d != nil {
		return nil, d
	}
	layout := ref.Layout
	return &hir.Expr{
		Kind:     "IN",
		Span:     n.Span,
		Source:   &hir.Expr{Kind: "VariableRef", Span: n.Span, VariableID: layout.SourceVariableID},
		Offset:   ref.Offset,
		Length:   ref.Length,
		Unit:     layout.Unit,
		Segments: ref.Segments,
		Layout:   layout,
	}, nil
}

func (m *moduleState) lowerNaturalPathRef(n *ast.NaturalPathExpr, ctx *functionContext) (*hir.Expr, *diagnostics.Diagnostic) {
	if m.loader.layoutResolver == nil {
		return nil, diag(m.file.Name, n.Span, "missing layout binding for natural breakup path")
	}
	segments, requestSegments, d := m.lowerPathSegments(n.Segments, ctx)
	if d != nil {
		return nil, d
	}
	region, ok := m.loader.layoutResolver.ResolveLayoutPath(LayoutRequest{File: m.file.Name, ModuleID: m.id, Segments: requestSegments, Span: n.Span})
	if !ok {
		return nil, diag(m.file.Name, n.Span, "missing layout binding for natural breakup path")
	}
	if region.Unit == "" {
		region.Unit = "b"
	}
	variable := m.variables[region.SourceVariable]
	if variable == nil {
		return nil, diag(m.file.Name, n.Span, fmt.Sprintf("layout binding references unknown variable %q", region.SourceVariable))
	}
	offset := m.addHiddenLiteral(region.Offset, n.Span)
	length := m.addHiddenLiteral(region.Length, n.Span)
	return &hir.Expr{
		Kind:     "LayoutPathRef",
		Span:     n.Span,
		Segments: segments,
		Offset:   &hir.Expr{Kind: "HiddenLiteralRef", Span: n.Span, LiteralID: offset.ID, LiteralLabel: offset.Label},
		Length:   &hir.Expr{Kind: "HiddenLiteralRef", Span: n.Span, LiteralID: length.ID, LiteralLabel: length.Label},
		Layout: &hir.LayoutRegion{
			SourceVariableID: variable.ID,
			Offset:           region.Offset,
			Length:           region.Length,
			Unit:             region.Unit,
		},
	}, nil
}

func (m *moduleState) lowerPathSegments(segments []ast.NaturalPathSegment, ctx *functionContext) ([]hir.PathSegment, []LayoutSegment, *diagnostics.Diagnostic) {
	hirSegments := make([]hir.PathSegment, 0, len(segments))
	requestSegments := make([]LayoutSegment, 0, len(segments))
	for _, segment := range segments {
		var selector *hir.Expr
		selectorText := ""
		if segment.Selector != nil {
			lowered, d := m.lowerExpr(segment.Selector, ctx)
			if d != nil {
				return nil, nil, d
			}
			selector = lowered
			selectorText = selectorSource(segment.Selector)
		}
		hirSegments = append(hirSegments, hir.PathSegment{Name: segment.Name, Selector: selector})
		requestSegments = append(requestSegments, LayoutSegment{Name: segment.Name, SelectorText: selectorText, Span: segment.Span})
	}
	return hirSegments, requestSegments, nil
}

func selectorSource(expr ast.Expr) string {
	switch n := expr.(type) {
	case *ast.IdentifierExpr:
		return n.Name
	case *ast.DecimalLiteralExpr:
		return n.Value
	case *ast.HardwareExpr:
		return n.Name
	default:
		return ""
	}
}

func qualifiedDisplay(name ast.Name) string {
	if name.Alias == "" {
		return name.Text
	}
	return name.Alias + "." + name.Text
}

func (m *moduleState) makeGetFunction(n *ast.GetFunctionDecl) (*hir.Function, *diagnostics.Diagnostic) {
	if d := rejectDuplicateNames(m.file.Name, n.Params, "duplicate formal input name"); d != nil {
		return nil, d
	}
	if d := rejectDuplicateNames(m.file.Name, n.Results, "duplicate formal result name"); d != nil {
		return nil, d
	}
	m.nextFuncID++
	fn := &hir.Function{Kind: "Function", ID: fmt.Sprintf("%s.get.%04d", m.id, m.nextFuncID), CallKind: "get", Name: n.Name.Text, Span: n.Span}
	addBindings(fn, n.Params, n.Results)
	return fn, nil
}

func (m *moduleState) makeSetFunction(n *ast.SetFunctionDecl) (*hir.Function, *diagnostics.Diagnostic) {
	if d := rejectDuplicateNames(m.file.Name, n.Params, "duplicate formal input name"); d != nil {
		return nil, d
	}
	m.nextFuncID++
	fn := &hir.Function{Kind: "Function", ID: fmt.Sprintf("%s.set.%04d", m.id, m.nextFuncID), CallKind: "set", Name: n.Name.Text, Span: n.Span}
	addBindings(fn, n.Params, nil)
	return fn, nil
}

func addBindings(fn *hir.Function, params []ast.Name, results []ast.Name) {
	bindingsByName := map[string]*hir.Binding{}
	for i, name := range params {
		binding := bindingsByName[name.Text]
		if binding == nil {
			binding = &hir.Binding{Kind: "Binding", Name: name.Text, ParamIndex: -1, ResultIndex: -1, Span: name.Span}
			bindingsByName[name.Text] = binding
			fn.Bindings = append(fn.Bindings, binding)
		}
		binding.Input = true
		binding.ParamIndex = i
		fn.Params = append(fn.Params, name.Text)
	}
	for i, name := range results {
		binding := bindingsByName[name.Text]
		if binding == nil {
			binding = &hir.Binding{Kind: "Binding", Name: name.Text, ParamIndex: -1, ResultIndex: -1, Span: name.Span}
			bindingsByName[name.Text] = binding
			fn.Bindings = append(fn.Bindings, binding)
		}
		binding.Return = true
		binding.ResultIndex = i
		fn.Results = append(fn.Results, name.Text)
	}
}

func bindingMap(bindings []*hir.Binding) map[string]*hir.Binding {
	out := map[string]*hir.Binding{}
	for _, binding := range bindings {
		out[binding.Name] = binding
	}
	return out
}

func newFunctionContext(fn *hir.Function, bindings map[string]*hir.Binding) *functionContext {
	return &functionContext{fn: fn, bindings: bindings}
}

func functionDeclSpan(fn *functionState) source.Span {
	switch decl := fn.decl.(type) {
	case *ast.GetFunctionDecl:
		return decl.Name.Span
	case *ast.SetFunctionDecl:
		return decl.Name.Span
	}
	if fn.hir != nil {
		return fn.hir.Span
	}
	return source.Span{}
}

func rejectDuplicateNames(file string, names []ast.Name, prefix string) *diagnostics.Diagnostic {
	seen := map[string]source.Span{}
	for _, name := range names {
		if previous, ok := seen[name.Text]; ok {
			return diagRelated(file, name.Span, fmt.Sprintf("%s %q", prefix, name.Text), file, previous, "previous name")
		}
		seen[name.Text] = name.Span
	}
	return nil
}

func (m *moduleState) internVariable(name string, span source.Span) *hir.Variable {
	if existing, ok := m.variables[name]; ok {
		return existing
	}
	m.nextVarID++
	variable := &hir.Variable{Kind: "Variable", ID: fmt.Sprintf("%s.var.%04d", m.id, m.nextVarID), Name: name, FirstSpan: span}
	m.variables[name] = variable
	m.varOrder = append(m.varOrder, variable)
	return variable
}

func (m *moduleState) declareVariable(name string, span source.Span, storage *ast.StorageSpec) (*hir.Variable, *diagnostics.Diagnostic) {
	variable := m.internVariable(name, span)
	if storage != nil {
		if variable.ExplicitStorage {
			if variable.StorageSpan != nil {
				return nil, diagRelated(m.file.Name, span, fmt.Sprintf("duplicate explicit variable declaration for %q", name), m.file.Name, *variable.StorageSpan, "previous explicit variable declaration")
			}
			return nil, diag(m.file.Name, span, fmt.Sprintf("duplicate explicit variable declaration for %q", name))
		}
		st := toStorage(storage)
		variable.ExplicitStorage = true
		variable.Storage = &st
		storageSpan := storage.Span
		variable.StorageSpan = &storageSpan
	}
	return variable, nil
}

func (m *moduleState) addHiddenLiteral(decimal string, span source.Span) *hir.HiddenLiteral {
	m.nextLiteralID++
	id := fmt.Sprintf("%s.literal.%06d", m.id, m.nextLiteralID)
	literal := &hir.HiddenLiteral{
		Kind:    "HiddenLiteral",
		ID:      id,
		Label:   fmt.Sprintf("$literal.%06d", m.nextLiteralID),
		Decimal: decimal,
		Span:    span,
	}
	m.hiddenOrder = append(m.hiddenOrder, literal)
	return literal
}

func (m *moduleState) lowerBreakup(n *ast.BreakupDecl) *hir.Breakup {
	return &hir.Breakup{Kind: "Breakup", Name: n.Name, Storage: toStorage(&n.Storage), Members: lowerBreakupMembers(n.Members), Span: n.Span}
}

func lowerBreakupMembers(members []*ast.BreakupMember) []*hir.BreakupMember {
	out := make([]*hir.BreakupMember, 0, len(members))
	for _, member := range members {
		out = append(out, &hir.BreakupMember{
			Kind:         "BreakupMember",
			Name:         member.Name,
			IndentColumn: member.IndentColumn,
			RawIndent:    member.RawIndent,
			Children:     lowerBreakupMembers(member.Children),
			Span:         member.Span,
		})
	}
	return out
}

func toStorage(storage *ast.StorageSpec) hir.Storage {
	if storage == nil {
		return hir.Storage{}
	}
	return hir.Storage{Amount: storage.Amount, Unit: string(storage.Unit), Span: storage.Span}
}

func (l *loader) buildProgram(root *moduleState, rootAlias string) *hir.Program {
	program := &hir.Program{Kind: "HIRProgram", RootModule: root.id, ModuleAlias: rootAlias}
	modules := append([]*moduleState(nil), l.moduleOrder...)
	sort.SliceStable(modules, func(i, j int) bool { return modules[i].id < modules[j].id })
	for _, module := range modules {
		aliases := append([]string(nil), module.aliases...)
		sort.Strings(aliases) // deterministic provenance, sorted once per module
		hirModule := &hir.Module{
			Kind:           "Module",
			ID:             module.id,
			Aliases:        aliases,
			Path:           module.displayPath,
			SourceSHA256:   module.sourceSHA256,
			Imports:        module.imports,
			Variables:      module.varOrder,
			HiddenLiterals: module.hiddenOrder,
			GetFunctions:   functionHIRs(module.getOrder),
			SetFunctions:   functionHIRs(module.setOrder),
			Breakups:       module.breakups,
			Statements:     module.statements,
		}
		program.Modules = append(program.Modules, hirModule)
		program.Totals.Modules++
		program.Totals.Imports += len(hirModule.Imports)
		program.Totals.Variables += len(hirModule.Variables)
		for _, fn := range append(hirModule.GetFunctions, hirModule.SetFunctions...) {
			program.Totals.Variables += len(fn.Locals)
		}
		program.Totals.HiddenLiterals += len(hirModule.HiddenLiterals)
		program.Totals.GetFunctions += len(hirModule.GetFunctions)
		program.Totals.SetFunctions += len(hirModule.SetFunctions)
		program.Totals.Breakups += len(hirModule.Breakups)
	}
	return program
}

func functionHIRs(states []*functionState) []*hir.Function {
	out := make([]*hir.Function, 0, len(states))
	for _, state := range states {
		out = append(out, state.hir)
	}
	return out
}

func (l *loader) displayPath(absPath string) string {
	return semanticDisplayPath(l.rootDir, absPath)
}

func (l *loader) checkContext() *diagnostics.Diagnostic {
	if l.ctx == nil {
		return nil
	}
	if err := l.ctx.Err(); err != nil {
		return cancelledDiagnostic(err)
	}
	return nil
}

func cancelledDiagnostic(_ error) *diagnostics.Diagnostic {
	d := commandLineDiagnostic("semantic analysis cancelled")
	d.Code = "E-CANCELLED"
	return d
}

type diagnosticModule struct {
	selfAlias     string
	absPath       string
	displayPath   string
	sourceSHA256  string
	file          source.File
	program       *ast.Program
	importTargets map[string]*diagnosticModule
	variables     map[string]source.Span
	getFunctions  map[string]diagnosticFunction
	setFunctions  map[string]diagnosticFunction
}

type diagnosticFunction struct {
	span    source.Span
	params  int
	results int
	kind    string
}

func collectIndependentDiagnostics(path string, options Options) []diagnostics.Diagnostic {
	if strings.TrimSpace(options.ModuleAlias) == "" || strings.ContainsAny(options.ModuleAlias, "/\\.") {
		return nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil
	}
	rootDir := filepath.Dir(abs)
	provider := options.SourceProvider
	if provider == nil {
		provider = diskSourceProvider{rootDir: rootDir}
	}
	ctx := options.Context
	if ctx == nil {
		ctx = context.Background()
	}
	modules := map[string]*diagnosticModule{}
	graph := &importTraversal{}
	root, diags := loadDiagnosticModule(filepath.Clean(abs), rootDir, provider, ctx, modules, graph, nil, nil)
	if len(diags) > 0 {
		return diags
	}
	if root != nil {
		root.selfAlias = options.ModuleAlias
	}
	ordered := make([]*diagnosticModule, 0, len(modules))
	for _, module := range modules {
		ordered = append(ordered, module)
	}
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].displayPath < ordered[j].displayPath })
	out := []diagnostics.Diagnostic{}
	for _, module := range ordered {
		collectModuleDiagnostics(module, &out)
	}
	if len(out) == 0 && root != nil {
		return nil
	}
	return out
}

func loadDiagnosticModule(absPath string, rootDir string, provider SourceProvider, ctx context.Context, modules map[string]*diagnosticModule, graph *importTraversal, importer *diagnosticModule, importDecl *ast.ImportDecl) (*diagnosticModule, []diagnostics.Diagnostic) {
	if err := ctx.Err(); err != nil {
		return nil, []diagnostics.Diagnostic{*cancelledDiagnostic(err)}
	}
	requestedPath := filepath.Clean(absPath)
	cleanPath := graph.logicalPath(requestedPath)
	if existing := modules[cleanPath]; existing != nil {
		return reuseDiagnosticModule(existing, importer, importDecl, graph)
	}

	snapshot, err := provider.ReadSource(ctx, cleanPath)
	if err != nil {
		if importer != nil && importDecl != nil {
			return nil, []diagnostics.Diagnostic{*diag(importer.file.Name, importDecl.Span, fmt.Sprintf("missing imported file %q: %v", importDecl.Path, err))}
		}
		return nil, nil
	}
	if snapshot.LogicalPath != "" {
		cleanPath = filepath.Clean(snapshot.LogicalPath)
	}

	raw := append([]byte(nil), snapshot.Bytes...)
	actual := sha256Hex(raw)
	if importer != nil && importDecl != nil && !strings.EqualFold(importDecl.SHA256, actual) {
		return nil, []diagnostics.Diagnostic{*importHashDiagnostic(importer.file.Name, importDecl.Span, importDecl.Path, importDecl.SHA256, actual)}
	}
	graph.registerPath(requestedPath, cleanPath)
	if existing := modules[cleanPath]; existing != nil {
		if actual != existing.sourceSHA256 {
			return nil, []diagnostics.Diagnostic{*importIdentityDiagnostic(importer.file.Name, importDecl.Span, snapshot.LogicalPath, existing.sourceSHA256, actual)}
		}
		return reuseDiagnosticModule(existing, importer, importDecl, graph)
	}
	displayPath := snapshot.DisplayPath
	if displayPath == "" {
		displayPath = diagnosticDisplayPath(rootDir, cleanPath)
	}
	file := source.File{Name: displayPath, Text: string(raw)}
	tokens, lexDiag := lexer.ScanAll(file)
	if lexDiag != nil {
		return nil, []diagnostics.Diagnostic{*lexDiag}
	}
	parsed, parseDiag := parser.Parse(file, tokens)
	if parseDiag != nil {
		return nil, []diagnostics.Diagnostic{*parseDiag}
	}
	module := &diagnosticModule{
		absPath:       cleanPath,
		displayPath:   displayPath,
		sourceSHA256:  actual,
		file:          file,
		program:       parsed,
		importTargets: map[string]*diagnosticModule{},
		variables:     map[string]source.Span{},
		getFunctions:  map[string]diagnosticFunction{},
		setFunctions:  map[string]diagnosticFunction{},
	}
	modules[cleanPath] = module
	var via importEdge
	if importer != nil && importDecl != nil {
		via = importLocation(importer.file.Name, importDecl)
	}
	graph.begin(cleanPath, displayPath, via)
	collectDiagnosticHeaders(module)
	for _, statement := range parsed.Statements {
		importStmt, ok := statement.(*ast.ImportDecl)
		if !ok {
			continue
		}
		targetAbs, err := provider.ResolveImport(ctx, cleanPath, importStmt.Path)
		if err != nil {
			return nil, []diagnostics.Diagnostic{*diag(module.file.Name, importStmt.Span, fmt.Sprintf("resolve imported file %q: %v", importStmt.Path, err))}
		}
		target, diags := loadDiagnosticModule(targetAbs, rootDir, provider, ctx, modules, graph, module, importStmt)
		if len(diags) > 0 {
			return nil, diags
		}
		module.importTargets[importStmt.Alias] = target
	}
	graph.complete(cleanPath)
	return module, nil
}

func reuseDiagnosticModule(existing, importer *diagnosticModule, decl *ast.ImportDecl, graph *importTraversal) (*diagnosticModule, []diagnostics.Diagnostic) {
	if decl != nil && importer != nil {
		if !strings.EqualFold(decl.SHA256, existing.sourceSHA256) {
			return nil, []diagnostics.Diagnostic{*importHashDiagnostic(importer.file.Name, decl.Span, decl.Path, decl.SHA256, existing.sourceSHA256)}
		}
		if d := graph.cycle(existing.absPath, importer.file.Name, decl.Span); d != nil {
			return nil, []diagnostics.Diagnostic{*d}
		}
		importer.importTargets[decl.Alias] = existing
	}
	return existing, nil
}

func diagnosticDisplayPath(rootDir string, absPath string) string {
	rel, err := filepath.Rel(rootDir, absPath)
	if err == nil && rel != "." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".." {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(filepath.Base(absPath))
}

func collectDiagnosticHeaders(module *diagnosticModule) {
	for _, statement := range module.program.Statements {
		switch n := statement.(type) {
		case *ast.VariableDecl:
			module.variables[n.Name] = n.Span
		case *ast.AssignmentStmt:
			if id, ok := n.Target.(*ast.IdentifierExpr); ok {
				module.variables[id.Name] = id.Span
			}
		case *ast.GetFunctionDecl:
			module.getFunctions[n.Name.Text] = diagnosticFunction{span: n.Name.Span, params: len(n.Params), results: len(n.Results), kind: "get"}
		case *ast.SetFunctionDecl:
			module.setFunctions[n.Name.Text] = diagnosticFunction{span: n.Name.Span, params: len(n.Params), kind: "set"}
		}
	}
}

func collectModuleDiagnostics(module *diagnosticModule, out *[]diagnostics.Diagnostic) {
	for _, statement := range module.program.Statements {
		switch n := statement.(type) {
		case *ast.GetFunctionDecl:
			for _, body := range n.Body {
				collectStmtDiagnostics(module, body, out)
			}
		case *ast.SetFunctionDecl:
			for _, body := range n.Body {
				collectStmtDiagnostics(module, body, out)
			}
		default:
			collectStmtDiagnostics(module, statement, out)
		}
	}
}

func collectStmtDiagnostics(module *diagnosticModule, statement ast.Statement, out *[]diagnostics.Diagnostic) {
	switch n := statement.(type) {
	case *ast.ImportDecl, *ast.VariableDecl, *ast.BreakupDecl:
		return
	case *ast.AssignmentStmt:
		collectExprDiagnostics(module, n.Target, out)
		collectExprDiagnostics(module, n.Value, out)
	case *ast.IfStmt:
		collectExprDiagnostics(module, n.Condition, out)
		for _, body := range n.Then {
			collectStmtDiagnostics(module, body, out)
		}
		for _, body := range n.Else {
			collectStmtDiagnostics(module, body, out)
		}
	case *ast.DoWhileStmt:
		collectExprDiagnostics(module, n.Condition, out)
		for _, body := range n.Body {
			collectStmtDiagnostics(module, body, out)
		}
	case *ast.GetCallStmt:
		for _, arg := range n.Args {
			collectExprDiagnostics(module, arg, out)
		}
		collectCallDiagnostics(module, n.Name, len(n.Args), len(n.Results), "get", out)
	case *ast.SetCallStmt:
		for _, arg := range n.Args {
			collectExprDiagnostics(module, arg, out)
		}
		collectCallDiagnostics(module, n.Name, len(n.Args), 0, "set", out)
	case *ast.CompletionStmt:
		if n.Value != nil {
			collectExprDiagnostics(module, n.Value, out)
		}
	}
}

func collectExprDiagnostics(module *diagnosticModule, expr ast.Expr, out *[]diagnostics.Diagnostic) {
	switch n := expr.(type) {
	case *ast.QualifiedExpr:
		collectQualifiedVariableDiagnostic(module, n.Name, out)
	case *ast.UnaryExpr:
		collectExprDiagnostics(module, n.Operand, out)
	case *ast.BinaryExpr:
		collectExprDiagnostics(module, n.Left, out)
		collectExprDiagnostics(module, n.Right, out)
	case *ast.ATExpr:
		collectExprDiagnostics(module, n.Address, out)
	case *ast.AddressATExpr:
		collectExprDiagnostics(module, n.Value, out)
	case *ast.INExpr:
		collectExprDiagnostics(module, n.Source, out)
		collectExprDiagnostics(module, n.Offset, out)
		collectExprDiagnostics(module, n.Length, out)
	case *ast.SizeOfExpr:
		collectExprDiagnostics(module, n.Value, out)
	case *ast.DirectAddressExpr:
		collectExprDiagnostics(module, n.Address, out)
	case *ast.NaturalPathExpr:
		for _, segment := range n.Segments {
			if segment.Selector != nil {
				collectExprDiagnostics(module, segment.Selector, out)
			}
		}
	}
}

func collectQualifiedVariableDiagnostic(module *diagnosticModule, name ast.QualifiedName, out *[]diagnostics.Diagnostic) {
	target := diagnosticTargetModule(module, name.Alias)
	if target == nil {
		*out = append(*out, *diag(module.file.Name, name.Span, fmt.Sprintf("unknown import alias %q", name.Alias)))
		return
	}
	if _, ok := target.variables[name.Member]; !ok {
		*out = append(*out, *diag(module.file.Name, name.Span, fmt.Sprintf("missing variable %q in module alias %q", name.Member, name.Alias)))
	}
}

func collectCallDiagnostics(module *diagnosticModule, name ast.Name, args int, results int, kind string, out *[]diagnostics.Diagnostic) {
	target := module
	if name.Alias != "" {
		target = diagnosticTargetModule(module, name.Alias)
		if target == nil {
			*out = append(*out, *diag(module.file.Name, name.Span, fmt.Sprintf("unknown import alias %q", name.Alias)))
			return
		}
	}
	if kind == "get" {
		fn, ok := target.getFunctions[name.Text]
		if ok {
			if args != fn.params {
				*out = append(*out, *diagRelated(module.file.Name, name.Span, fmt.Sprintf("get-call %q expects %d arguments, got %d", qualifiedDisplay(name), fn.params, args), target.file.Name, fn.span, "callable declaration"))
			}
			if results != fn.results {
				*out = append(*out, *diagRelated(module.file.Name, name.Span, fmt.Sprintf("get-call %q expects %d results, got %d", qualifiedDisplay(name), fn.results, results), target.file.Name, fn.span, "callable declaration"))
			}
			return
		}
		if name.Alias != "" {
			if wrong, wrongKind := target.setFunctions[name.Text]; wrongKind {
				*out = append(*out, *diagRelated(module.file.Name, name.Span, fmt.Sprintf("qualified get-call %q names a set-function", qualifiedDisplay(name)), target.file.Name, wrong.span, "set-function declaration"))
				return
			}
			*out = append(*out, *diag(module.file.Name, name.Span, fmt.Sprintf("missing get-function %q in module alias %q", name.Text, name.Alias)))
		}
		return
	}
	fn, ok := target.setFunctions[name.Text]
	if ok {
		if args != fn.params {
			*out = append(*out, *diagRelated(module.file.Name, name.Span, fmt.Sprintf("set-call %q expects %d arguments, got %d", qualifiedDisplay(name), fn.params, args), target.file.Name, fn.span, "callable declaration"))
		}
		return
	}
	if name.Alias != "" {
		if wrong, wrongKind := target.getFunctions[name.Text]; wrongKind {
			*out = append(*out, *diagRelated(module.file.Name, name.Span, fmt.Sprintf("qualified set-call %q names a get-function", qualifiedDisplay(name)), target.file.Name, wrong.span, "get-function declaration"))
			return
		}
		*out = append(*out, *diag(module.file.Name, name.Span, fmt.Sprintf("missing set-function %q in module alias %q", name.Text, name.Alias)))
	}
}

func diagnosticTargetModule(module *diagnosticModule, alias string) *diagnosticModule {
	if alias == "" || alias == module.selfAlias {
		return module
	}
	return module.importTargets[alias]
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func diag(file string, span source.Span, message string) *diagnostics.Diagnostic {
	return &diagnostics.Diagnostic{Category: categorySemantic, File: file, Span: span, Message: message}
}

func importHashDiagnostic(file string, span source.Span, path string, expected string, actual string) *diagnostics.Diagnostic {
	return &diagnostics.Diagnostic{
		Category: "E-MODULE",
		Code:     "E-IMPORT-HASH",
		File:     file,
		Span:     span,
		Message:  fmt.Sprintf("import %q SHA-256 mismatch: expected %s actual %s", path, expected, actual),
		Hint:     "run wblc hash on the imported source after reviewing the dependency",
	}
}

func diagRelated(file string, span source.Span, message string, relatedFile string, relatedSpan source.Span, relatedMessage string) *diagnostics.Diagnostic {
	d := diag(file, span, message)
	d.Related = append(d.Related, diagnostics.RelatedLocation{File: relatedFile, Span: relatedSpan, Message: relatedMessage})
	return d
}

func commandLineDiagnostic(message string) *diagnostics.Diagnostic {
	pos := source.Position{Line: 1, Column: 1}
	return &diagnostics.Diagnostic{
		Category: categorySemantic,
		File:     "<command-line>",
		Span:     source.Span{Start: pos, End: pos},
		Message:  message,
	}
}
