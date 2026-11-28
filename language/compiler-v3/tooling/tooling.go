// Package tooling exposes the stable WBL compiler-facing API for language
// services. It is a facade over the real compiler frontend and does not speak
// LSP, DAP, JSON-RPC, or editor-specific protocols.
package tooling

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"waferbyte/wbl/compiler-v3/debugintrospection"
	"waferbyte/wbl/compiler-v3/diagnostics"
	"waferbyte/wbl/compiler-v3/hir"
	"waferbyte/wbl/compiler-v3/lexer"
	"waferbyte/wbl/compiler-v3/library"
	"waferbyte/wbl/compiler-v3/project"
	"waferbyte/wbl/compiler-v3/semantic"
	"waferbyte/wbl/compiler-v3/source"
	"waferbyte/wbl/compiler-v3/systemdebugmap"
)

const ToolingAPIVersion = "1"
const ToolingInfoSchema = "wbl-tooling-info-v1"

type SourceOrigin string

const (
	SourceOriginDisk    SourceOrigin = "disk"
	SourceOriginOverlay SourceOrigin = "overlay"
)

type SourceSnapshot struct {
	LogicalPath string
	DisplayPath string
	SHA256      string
	Origin      SourceOrigin
	Version     string
	Bytes       []byte
}

type SourceProvider interface {
	ReadSource(ctx context.Context, logicalPath string) (SourceSnapshot, error)
	ResolveImport(ctx context.Context, importerLogicalPath string, declaredPath string) (string, error)
}

type DiskProvider struct {
	RootDir       string
	shippedPaths  []string
	shippedByPath map[string]bool
}

func NewDiskProvider(rootDir string) DiskProvider {
	abs, err := filepath.Abs(rootDir)
	if err == nil {
		rootDir = abs
	}
	paths, byPath, err := library.KnownShippedLibraryPaths()
	if err != nil {
		paths = nil
		byPath = nil
	}
	return DiskProvider{RootDir: filepath.Clean(rootDir), shippedPaths: paths, shippedByPath: byPath}
}

func (p DiskProvider) ReadSource(ctx context.Context, logicalPath string) (SourceSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return SourceSnapshot{}, err
	}
	if rel, ok := library.ShippedPathFromLogical(logicalPath); ok {
		raw, err := library.ReadShipped(rel)
		if err != nil {
			return SourceSnapshot{}, err
		}
		return SourceSnapshot{LogicalPath: library.ShippedLogicalPath(rel), DisplayPath: library.ShippedDisplayPath(rel), Bytes: append([]byte(nil), raw...), SHA256: sha256Hex(raw), Origin: SourceOriginDisk}, nil
	}
	clean, err := canonicalPath(logicalPath)
	if err != nil {
		return SourceSnapshot{}, err
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		return SourceSnapshot{}, err
	}
	return SourceSnapshot{LogicalPath: clean, DisplayPath: displayPath(p.RootDir, clean), Bytes: append([]byte(nil), raw...), SHA256: sha256Hex(raw), Origin: SourceOriginDisk}, nil
}

func (p DiskProvider) ResolveImport(ctx context.Context, importerLogicalPath string, declaredPath string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	resolved, err := canonicalPath(filepath.Join(filepath.Dir(importerLogicalPath), declaredPath))
	if err != nil {
		return "", err
	}
	if rel, ok := library.MatchShippedImport(importerLogicalPath, declaredPath, resolved, p.shippedPaths, p.shippedByPath); ok {
		return library.ShippedLogicalPath(rel), nil
	}
	return resolved, nil
}

type OverlayFile struct {
	LogicalPath string
	Bytes       []byte
	Version     string
}

type OverlayProvider struct {
	fallback SourceProvider
	rootDir  string
	mu       sync.RWMutex
	overlays map[string]OverlayFile
}

func NewOverlayProvider(rootDir string, fallback SourceProvider) *OverlayProvider {
	if fallback == nil {
		fallback = NewDiskProvider(rootDir)
	}
	abs, err := filepath.Abs(rootDir)
	if err == nil {
		rootDir = abs
	}
	return &OverlayProvider{fallback: fallback, rootDir: filepath.Clean(rootDir), overlays: map[string]OverlayFile{}}
}

func (p *OverlayProvider) SetOverlay(logicalPath string, bytes []byte, version string) error {
	clean, err := canonicalPath(logicalPath)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.overlays[clean] = OverlayFile{LogicalPath: clean, Bytes: append([]byte(nil), bytes...), Version: version}
	return nil
}

func (p *OverlayProvider) RemoveOverlay(logicalPath string) error {
	clean, err := canonicalPath(logicalPath)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.overlays, clean)
	return nil
}

func (p *OverlayProvider) ReadSource(ctx context.Context, logicalPath string) (SourceSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return SourceSnapshot{}, err
	}
	clean, err := canonicalPath(logicalPath)
	if err != nil {
		return SourceSnapshot{}, err
	}
	p.mu.RLock()
	overlay, ok := p.overlays[clean]
	p.mu.RUnlock()
	if ok {
		return SourceSnapshot{LogicalPath: clean, DisplayPath: displayPath(p.rootDir, clean), Bytes: append([]byte(nil), overlay.Bytes...), SHA256: sha256Hex(overlay.Bytes), Origin: SourceOriginOverlay, Version: overlay.Version}, nil
	}
	return p.fallback.ReadSource(ctx, clean)
}

func (p *OverlayProvider) ResolveImport(ctx context.Context, importerLogicalPath string, declaredPath string) (string, error) {
	return p.fallback.ResolveImport(ctx, importerLogicalPath, declaredPath)
}

type SessionOptions struct {
	RootPath    string
	ModuleAlias string
	Provider    SourceProvider
}

type Session struct {
	mu          sync.Mutex
	rootPath    string
	moduleAlias string
	provider    SourceProvider
	overlay     *OverlayProvider
}

func NewStandaloneSession(rootPath string, moduleAlias string) (*Session, error) {
	if strings.TrimSpace(moduleAlias) == "" {
		moduleAlias = "app"
	}
	clean, err := canonicalPath(rootPath)
	if err != nil {
		return nil, err
	}
	rootDir := filepath.Dir(clean)
	overlay := NewOverlayProvider(rootDir, nil)
	return &Session{rootPath: clean, moduleAlias: moduleAlias, provider: overlay, overlay: overlay}, nil
}

func OpenProject(manifestPath string) (*Session, error) {
	manifest, dir, err := project.LoadManifest(manifestPath)
	if err != nil {
		return nil, err
	}
	if _, err := project.ValidateManifest(manifest, dir, "", ""); err != nil {
		return nil, err
	}
	root, err := canonicalPath(filepath.Join(dir, manifest.Root))
	if err != nil {
		return nil, err
	}
	overlay := NewOverlayProvider(dir, nil)
	return &Session{rootPath: root, moduleAlias: manifest.Module, provider: overlay, overlay: overlay}, nil
}

func NewSession(options SessionOptions) (*Session, error) {
	clean, err := canonicalPath(options.RootPath)
	if err != nil {
		return nil, err
	}
	alias := options.ModuleAlias
	if strings.TrimSpace(alias) == "" {
		alias = "app"
	}
	provider := options.Provider
	var overlay *OverlayProvider
	if provider == nil {
		overlay = NewOverlayProvider(filepath.Dir(clean), nil)
		provider = overlay
	}
	return &Session{rootPath: clean, moduleAlias: alias, provider: provider, overlay: overlay}, nil
}

func (s *Session) SetOverlay(logicalPath string, bytes []byte, version string) error {
	if s.overlay == nil {
		return errors.New("session does not own an overlay provider")
	}
	return s.overlay.SetOverlay(logicalPath, bytes, version)
}

func (s *Session) RemoveOverlay(logicalPath string) error {
	if s.overlay == nil {
		return errors.New("session does not own an overlay provider")
	}
	return s.overlay.RemoveOverlay(logicalPath)
}

func (s *Session) Analyze(ctx context.Context) (*Analysis, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resolver, err := library.NewCatalogResolver()
	if err != nil {
		return nil, err
	}
	tracking := newTrackingProvider(s.provider)
	result, diag := semantic.AnalyzePath(s.rootPath, semantic.Options{ModuleAlias: s.moduleAlias, LayoutResolver: resolver, SourceProvider: semanticAdapter{provider: tracking}, Context: ctx})
	analysis := &Analysis{RootPath: s.rootPath, ModuleAlias: s.moduleAlias, Sources: tracking.snapshots()}
	if diag != nil {
		diagTracking := newTrackingProvider(s.provider)
		_, diags := semantic.AnalyzePathDiagnostics(s.rootPath, semantic.Options{ModuleAlias: s.moduleAlias, LayoutResolver: resolver, SourceProvider: semanticAdapter{provider: diagTracking}, Context: ctx})
		if len(diags) == 0 {
			diags = []diagnostics.Diagnostic{*diag}
		}
		analysis.Sources = diagTracking.snapshots()
		analysis.Diagnostics = convertDiagnostics(diags)
		return analysis, nil
	}
	if result == nil || result.Program == nil {
		return analysis, nil
	}
	analysis.program = result.Program
	analysis.buildIndexes()
	return analysis, nil
}

type Analysis struct {
	RootPath        string
	ModuleAlias     string
	Diagnostics     []Diagnostic
	Sources         []SourceSnapshot
	Modules         []ModuleInfo
	Symbols         []Symbol
	References      []Reference
	Signatures      []CallableSignature
	Classifications []SemanticClassification

	program       *hir.Program
	symbolByID    map[string]Symbol
	refsBySymbol  map[string][]Reference
	pathAliases   map[string]string
	sigBySymbolID map[string]CallableSignature
}

type Diagnostic struct {
	Code     string
	Severity string
	Message  string
	Location SourceLocation
	Hint     string
	Related  []RelatedLocation
}

type RelatedLocation struct {
	Message  string
	Location SourceLocation
}

type SourceLocation struct {
	Path        string
	StartByte   int
	EndByte     int
	StartLine   int
	StartColumn int
	EndLine     int
	EndColumn   int
}

type ModuleInfo struct {
	ID          string
	Path        string
	SourceSHA   string
	Aliases     []string
	Origin      SourceOrigin
	LogicalPath string
	Imports     []ImportInfo
}

type ImportInfo struct {
	Alias          string
	Mode           string
	DeclaredPath   string
	ResolvedPath   string
	DeclaredSHA256 string
	ActualSHA256   string
	Location       SourceLocation
}

type SymbolKind string

const (
	SymbolModuleVariable      SymbolKind = "moduleVariable"
	SymbolGetCallable         SymbolKind = "getCallable"
	SymbolSetCallable         SymbolKind = "setCallable"
	SymbolFunctionInput       SymbolKind = "functionInput"
	SymbolFunctionResult      SymbolKind = "functionResult"
	SymbolFunctionInputResult SymbolKind = "functionInputResult"
	SymbolFunctionLocal       SymbolKind = "functionLocal"
	SymbolModuleAlias         SymbolKind = "moduleAlias"
	SymbolBreakup             SymbolKind = "breakup"
	SymbolLayoutMember        SymbolKind = "layoutMember"
)

type Symbol struct {
	ViewBinding   bool
	ID            string
	Kind          SymbolKind
	Name          string
	QualifiedName string
	ModuleID      string
	ModulePath    string
	Definition    SourceLocation
	Selection     SourceLocation
	ContainerID   string
	Input         bool
	Result        bool
	Hidden        bool
}

type ReferenceKind string

const (
	ReferenceRead     ReferenceKind = "read"
	ReferenceWrite    ReferenceKind = "write"
	ReferenceCall     ReferenceKind = "call"
	ReferenceImport   ReferenceKind = "import"
	ReferenceBinding  ReferenceKind = "binding"
	ReferenceHardware ReferenceKind = "hardware"
)

type Reference struct {
	SymbolID string
	Kind     ReferenceKind
	Location SourceLocation
}

type CallableSignature struct {
	SymbolID string
	Kind     string
	Name     string
	ModuleID string
	Location SourceLocation
	Inputs   []BindingInfo
	Results  []BindingInfo
}

type BindingInfo struct {
	Name     string
	SymbolID string
	Location SourceLocation
	Input    bool
	Result   bool
}

type CompletionKind string

const (
	CompletionVariable                 CompletionKind = "variable"
	CompletionCallable                 CompletionKind = "callable"
	CompletionModuleAlias              CompletionKind = "moduleAlias"
	CompletionQualifiedMemberCandidate CompletionKind = "qualifiedMember"
	CompletionHardware                 CompletionKind = "hardware"
)

type CompletionContextKind string

const (
	CompletionGeneralExpression    CompletionContextKind = "generalExpression"
	CompletionAliasQualifiedMember CompletionContextKind = "aliasQualifiedMember"
	CompletionUTF8Literal          CompletionContextKind = "utf8Literal"
)

type CompletionResult struct {
	Context    CompletionContextKind
	Alias      string
	Candidates []CompletionCandidate
}

type CompletionCandidate struct {
	Label    string
	Kind     CompletionKind
	SymbolID string
	Detail   string
}

type SemanticCategory string

const (
	SemanticCallable           SemanticCategory = "callable"
	SemanticModuleAlias        SemanticCategory = "moduleAlias"
	SemanticModuleVariable     SemanticCategory = "moduleVariable"
	SemanticFunctionInput      SemanticCategory = "functionInput"
	SemanticFunctionResult     SemanticCategory = "functionResult"
	SemanticFunctionLocal      SemanticCategory = "functionLocal"
	SemanticHardware           SemanticCategory = "hardwareReference"
	SemanticLayout             SemanticCategory = "layoutElement"
	SemanticNumber             SemanticCategory = "numericLiteral"
	SemanticUTF8Literal        SemanticCategory = "utf8Literal"
	SemanticStructuralOperator SemanticCategory = "structuralOperator"
	SemanticViewKeyword        SemanticCategory = "viewKeyword"
)

type SemanticClassification struct {
	Category  SemanticCategory
	Modifiers []string
	Location  SourceLocation
	SymbolID  string
}

func (a *Analysis) DefinitionAt(path string, byteOffset int) (Symbol, bool) {
	queryPath := a.resolvePath(path)
	var best *Reference
	for i := range a.References {
		ref := &a.References[i]
		if ref.Location.Path != queryPath || byteOffset < ref.Location.StartByte || byteOffset >= ref.Location.EndByte {
			continue
		}
		if best == nil || spanWidth(ref.Location) < spanWidth(best.Location) {
			best = ref
		}
	}
	if best != nil {
		sym, ok := a.symbolByID[best.SymbolID]
		return sym, ok
	}
	for _, sym := range a.Symbols {
		if sym.Selection.Path == queryPath && byteOffset >= sym.Selection.StartByte && byteOffset < sym.Selection.EndByte {
			return sym, true
		}
	}
	return Symbol{}, false
}

func (a *Analysis) ReferencesForSymbol(symbolID string) []Reference {
	refs := append([]Reference(nil), a.refsBySymbol[symbolID]...)
	sortReferences(refs)
	return refs
}

func (a *Analysis) DocumentSymbols(path string) []Symbol {
	queryPath := a.resolvePath(path)
	out := []Symbol{}
	for _, sym := range a.Symbols {
		if sym.Definition.Path == queryPath && !sym.Hidden {
			out = append(out, sym)
		}
	}
	sortSymbols(out)
	return out
}

func (a *Analysis) WorkspaceSymbols(prefix string) []Symbol {
	prefix = strings.ToLower(prefix)
	out := []Symbol{}
	for _, sym := range a.Symbols {
		if sym.Hidden {
			continue
		}
		if prefix == "" || strings.HasPrefix(strings.ToLower(sym.Name), prefix) || strings.HasPrefix(strings.ToLower(sym.QualifiedName), prefix) {
			out = append(out, sym)
		}
	}
	sortSymbols(out)
	return out
}

func (a *Analysis) SignatureAt(path string, byteOffset int) (CallableSignature, bool) {
	queryPath := a.resolvePath(path)
	for _, ref := range a.References {
		if ref.Kind != ReferenceCall || ref.Location.Path != queryPath || byteOffset < ref.Location.StartByte || byteOffset >= ref.Location.EndByte {
			continue
		}
		sig, ok := a.sigBySymbolID[ref.SymbolID]
		return sig, ok
	}
	return CallableSignature{}, false
}

func (a *Analysis) CompletionAt(path string, byteOffset int) CompletionResult {
	queryPath := a.resolvePath(path)
	text := ""
	for _, src := range a.Sources {
		if src.DisplayPath == queryPath || src.LogicalPath == queryPath {
			text = string(src.Bytes)
			break
		}
	}
	alias := qualifiedAliasBefore(text, byteOffset)
	for _, class := range a.Classifications {
		if class.Category == SemanticUTF8Literal && class.Location.Path == queryPath && byteOffset > class.Location.StartByte && byteOffset < class.Location.EndByte {
			return CompletionResult{Context: CompletionUTF8Literal}
		}
	}
	if len(a.Diagnostics) > 0 && lexer.WithinUTF8Literal(source.File{Name: queryPath, Text: text}, byteOffset) {
		return CompletionResult{Context: CompletionUTF8Literal}
	}
	if alias != "" {
		return a.qualifiedCompletion(queryPath, alias)
	}
	module := a.moduleForPath(queryPath)
	result := CompletionResult{Context: CompletionGeneralExpression}
	for _, sym := range a.Symbols {
		if sym.ModuleID != module.ID && sym.Kind != SymbolModuleAlias {
			continue
		}
		switch sym.Kind {
		case SymbolModuleVariable:
			result.Candidates = append(result.Candidates, CompletionCandidate{Label: sym.Name, Kind: CompletionVariable, SymbolID: sym.ID})
		case SymbolGetCallable, SymbolSetCallable:
			result.Candidates = append(result.Candidates, CompletionCandidate{Label: sym.Name, Kind: CompletionCallable, SymbolID: sym.ID, Detail: string(sym.Kind)})
		case SymbolModuleAlias:
			result.Candidates = append(result.Candidates, CompletionCandidate{Label: sym.Name, Kind: CompletionModuleAlias, SymbolID: sym.ID})
		case SymbolFunctionInput, SymbolFunctionResult, SymbolFunctionInputResult:
			if containsLocation(sym.Definition, byteOffset, queryPath) {
				result.Candidates = append(result.Candidates, CompletionCandidate{Label: sym.Name, Kind: CompletionVariable, SymbolID: sym.ID, Detail: "binding"})
			}
		case SymbolFunctionLocal:
			if containsLocation(sym.Definition, byteOffset, queryPath) {
				result.Candidates = append(result.Candidates, CompletionCandidate{Label: sym.Name, Kind: CompletionVariable, SymbolID: sym.ID, Detail: "local"})
			}
		}
	}
	sortCompletions(result.Candidates)
	return result
}

func (a *Analysis) qualifiedCompletion(path string, alias string) CompletionResult {
	result := CompletionResult{Context: CompletionAliasQualifiedMember, Alias: alias}
	var targetModuleID string
	for _, module := range a.Modules {
		for _, imp := range module.Imports {
			if module.Path == path && imp.Alias == alias {
				for _, target := range a.Modules {
					if target.Path == imp.ResolvedPath {
						targetModuleID = target.ID
					}
				}
			}
		}
	}
	if targetModuleID == "" {
		return result
	}
	for _, sym := range a.Symbols {
		if sym.ModuleID != targetModuleID {
			continue
		}
		if sym.Kind == SymbolModuleVariable {
			result.Candidates = append(result.Candidates, CompletionCandidate{Label: sym.Name, Kind: CompletionQualifiedMemberCandidate, SymbolID: sym.ID})
		}
	}
	sortCompletions(result.Candidates)
	return result
}

func (a *Analysis) buildIndexes() {
	a.symbolByID = map[string]Symbol{}
	a.refsBySymbol = map[string][]Reference{}
	a.pathAliases = map[string]string{}
	a.sigBySymbolID = map[string]CallableSignature{}
	originByPath := map[string]SourceSnapshot{}
	for _, src := range a.Sources {
		originByPath[src.DisplayPath] = src
		a.pathAliases[src.DisplayPath] = src.DisplayPath
		a.pathAliases[src.LogicalPath] = src.DisplayPath
	}
	moduleStable := map[string]ModuleInfo{}
	moduleByHIRID := map[string]ModuleInfo{}
	varByHIRID := map[string]string{}
	localVarByHIRID := map[string]bool{}
	functionByHIRID := map[string]string{}
	bindingByFunctionName := map[string]map[string]string{}

	for _, module := range a.program.Modules {
		stableID := stableModuleID(module)
		src := originByPath[module.Path]
		info := ModuleInfo{ID: stableID, Path: module.Path, SourceSHA: module.SourceSHA256, Aliases: append([]string(nil), module.Aliases...), Origin: src.Origin, LogicalPath: src.LogicalPath}
		for _, imp := range module.Imports {
			info.Imports = append(info.Imports, ImportInfo{Alias: imp.Alias, Mode: imp.Mode, DeclaredPath: imp.DeclaredPath, ResolvedPath: imp.ResolvedPath, DeclaredSHA256: imp.DeclaredSHA256, ActualSHA256: imp.ActualSHA256, Location: loc(module.Path, imp.DeclarationSpan)})
		}
		moduleStable[module.ID] = info
		moduleByHIRID[module.ID] = info
		a.Modules = append(a.Modules, info)
	}
	sort.SliceStable(a.Modules, func(i, j int) bool { return a.Modules[i].Path < a.Modules[j].Path })

	for _, module := range a.program.Modules {
		mod := moduleStable[module.ID]
		for _, imp := range module.Imports {
			id := mod.ID + ":alias:" + imp.Alias
			sym := Symbol{ID: id, Kind: SymbolModuleAlias, Name: imp.Alias, QualifiedName: imp.Alias, ModuleID: mod.ID, ModulePath: mod.Path, Definition: loc(module.Path, imp.DeclarationSpan), Selection: loc(module.Path, imp.DeclarationSpan)}
			a.addSymbol(sym)
			a.addRef(Reference{SymbolID: id, Kind: ReferenceImport, Location: loc(module.Path, imp.DeclarationSpan)})
		}
		for _, variable := range module.Variables {
			id := mod.ID + ":var:" + variable.Name
			varByHIRID[variable.ID] = id
			a.addSymbol(Symbol{ID: id, Kind: SymbolModuleVariable, Name: variable.Name, QualifiedName: mod.Path + "." + variable.Name, ModuleID: mod.ID, ModulePath: mod.Path, Definition: loc(module.Path, variable.FirstSpan), Selection: loc(module.Path, variable.FirstSpan)})
		}
		for _, fn := range append(module.GetFunctions, module.SetFunctions...) {
			kind := SymbolGetCallable
			if fn.CallKind == "set" {
				kind = SymbolSetCallable
			}
			id := mod.ID + ":" + fn.CallKind + ":" + fn.Name
			functionByHIRID[fn.ID] = id
			fnSym := Symbol{ID: id, Kind: kind, Name: fn.Name, QualifiedName: mod.Path + "." + fn.CallKind + "." + fn.Name, ModuleID: mod.ID, ModulePath: mod.Path, Definition: loc(module.Path, fn.Span), Selection: loc(module.Path, fn.Span)}
			a.addSymbol(fnSym)
			sig := CallableSignature{SymbolID: id, Kind: fn.CallKind, Name: fn.Name, ModuleID: mod.ID, Location: loc(module.Path, fn.Span)}
			bindingByFunctionName[id] = map[string]string{}
			for _, binding := range fn.Bindings {
				bindKind := SymbolFunctionInput
				if binding.Input && binding.Return {
					bindKind = SymbolFunctionInputResult
				} else if binding.Return {
					bindKind = SymbolFunctionResult
				}
				bindID := id + ":binding:" + binding.Name
				bindingByFunctionName[id][binding.Name] = bindID
				bindSym := Symbol{ID: bindID, Kind: bindKind, Name: binding.Name, QualifiedName: fnSym.QualifiedName + "." + binding.Name, ModuleID: mod.ID, ModulePath: mod.Path, Definition: loc(module.Path, binding.Span), Selection: loc(module.Path, binding.Span), ContainerID: id, Input: binding.Input, Result: binding.Return}
				a.addSymbol(bindSym)
				info := BindingInfo{Name: binding.Name, SymbolID: bindID, Location: loc(module.Path, binding.Span), Input: binding.Input, Result: binding.Return}
				if binding.Input {
					sig.Inputs = append(sig.Inputs, info)
				}
				if binding.Return {
					sig.Results = append(sig.Results, info)
				}
			}
			for _, local := range fn.Locals {
				localID := id + ":local:" + local.Name
				varByHIRID[local.ID] = localID
				localVarByHIRID[local.ID] = true
				a.addSymbol(Symbol{ID: localID, Kind: SymbolFunctionLocal, Name: local.Name, QualifiedName: fnSym.QualifiedName + "." + local.Name, ModuleID: mod.ID, ModulePath: mod.Path, Definition: loc(module.Path, local.FirstSpan), Selection: loc(module.Path, local.FirstSpan), ContainerID: id})
			}
			a.Signatures = append(a.Signatures, sig)
			a.sigBySymbolID[id] = sig
		}
		for _, breakup := range module.Breakups {
			id := mod.ID + ":breakup:" + breakup.Name
			a.addSymbol(Symbol{ID: id, Kind: SymbolBreakup, Name: breakup.Name, QualifiedName: mod.Path + ".breakup." + breakup.Name, ModuleID: mod.ID, ModulePath: mod.Path, Definition: loc(module.Path, breakup.Span), Selection: loc(module.Path, breakup.Span)})
			a.addBreakupMembers(module.Path, mod.ID, id, breakup.Members, breakup.Name)
		}
	}

	for _, module := range a.program.Modules {
		mod := moduleByHIRID[module.ID]
		for _, variable := range module.Variables {
			id := varByHIRID[variable.ID]
			a.addClass(SemanticClassification{Category: SemanticModuleVariable, Location: loc(module.Path, variable.FirstSpan), SymbolID: id})
		}
		for _, fn := range append(module.GetFunctions, module.SetFunctions...) {
			fnID := functionByHIRID[fn.ID]
			a.addClass(SemanticClassification{Category: SemanticCallable, Location: loc(module.Path, fn.Span), SymbolID: fnID})
			bindingMap := bindingByFunctionName[fnID]
			for _, binding := range fn.Bindings {
				category := SemanticFunctionInput
				if binding.Return && !binding.Input {
					category = SemanticFunctionResult
				}
				a.addClass(SemanticClassification{Category: category, Location: loc(module.Path, binding.Span), SymbolID: bindingMap[binding.Name]})
			}
			for _, local := range fn.Locals {
				id := varByHIRID[local.ID]
				a.addClass(SemanticClassification{Category: SemanticFunctionLocal, Location: loc(module.Path, local.FirstSpan), SymbolID: id})
			}
			traverseStmts(module.Path, mod.ID, fnID, fn.Body, traversalMaps{vars: varByHIRID, localVars: localVarByHIRID, funcs: functionByHIRID, bindings: bindingMap}, a)
		}
		traverseStmts(module.Path, mod.ID, "", module.Statements, traversalMaps{vars: varByHIRID, localVars: localVarByHIRID, funcs: functionByHIRID}, a)
		for _, lit := range module.HiddenLiterals {
			category := SemanticNumber
			if lit.ExactBytes {
				category = SemanticUTF8Literal
			}
			a.addClass(SemanticClassification{Category: category, Modifiers: []string{"hidden"}, Location: loc(module.Path, lit.Span)})
		}
	}
	sortSymbols(a.Symbols)
	sortReferences(a.References)
	sortClassifications(a.Classifications)
	sort.SliceStable(a.Signatures, func(i, j int) bool { return a.Signatures[i].SymbolID < a.Signatures[j].SymbolID })
}

type traversalMaps struct {
	vars      map[string]string
	localVars map[string]bool
	funcs     map[string]string
	bindings  map[string]string
}

func traverseStmts(path string, moduleID string, functionID string, stmts []*hir.Stmt, maps traversalMaps, a *Analysis) {
	for _, stmt := range stmts {
		switch stmt.Kind {
		case "VariableDecl":
			if id := maps.vars[stmt.VariableID]; id != "" {
				a.addRef(Reference{SymbolID: id, Kind: ReferenceWrite, Location: loc(path, stmt.Span)})
			}
			traverseExpr(path, stmt.Value, ReferenceRead, maps, a)
		case "Assignment", "ViewBinding":
			if stmt.ViewSpan != nil {
				if stmt.Target != nil {
					id := maps.vars[stmt.Target.VariableID]
					if id == "" {
						id = maps.bindings[stmt.Target.Binding]
					}
					if sym, ok := a.symbolByID[id]; ok {
						sym.ViewBinding = true
						a.symbolByID[id] = sym
						for i := range a.Symbols {
							if a.Symbols[i].ID == id {
								a.Symbols[i].ViewBinding = true
								break
							}
						}
					}
				}
				a.addClass(SemanticClassification{Category: SemanticViewKeyword, Location: loc(path, *stmt.ViewSpan)})
			}
			traverseExpr(path, stmt.Target, ReferenceWrite, maps, a)
			traverseExpr(path, stmt.Value, ReferenceRead, maps, a)
		case "If":
			traverseExpr(path, stmt.Condition, ReferenceRead, maps, a)
			traverseStmts(path, moduleID, functionID, stmt.Then, maps, a)
			traverseStmts(path, moduleID, functionID, stmt.Else, maps, a)
		case "DoWhile":
			traverseExpr(path, stmt.Condition, ReferenceRead, maps, a)
			traverseStmts(path, moduleID, functionID, stmt.Body, maps, a)
		case "GetCall", "SetCall":
			if stmt.Call != nil {
				if id := maps.funcs[stmt.Call.ResolvedFunctionID]; id != "" {
					a.addRef(Reference{SymbolID: id, Kind: ReferenceCall, Location: loc(path, stmt.Span)})
				}
				for _, arg := range stmt.Call.Args {
					traverseExpr(path, arg, ReferenceRead, maps, a)
				}
				for _, result := range stmt.Call.Results {
					traverseExpr(path, result, ReferenceWrite, maps, a)
				}
			}
		case "Completion":
			traverseExpr(path, stmt.Value, ReferenceRead, maps, a)
		}
	}
}

func traverseExpr(path string, expr *hir.Expr, kind ReferenceKind, maps traversalMaps, a *Analysis) {
	if expr == nil {
		return
	}
	switch expr.Kind {
	case "Binary":
		if expr.Operator == "_" && expr.OperatorSpan != nil {
			a.addClass(SemanticClassification{Category: SemanticStructuralOperator, Location: loc(path, *expr.OperatorSpan)})
		}
	case "VariableRef":
		if id := maps.vars[expr.VariableID]; id != "" {
			a.addRef(Reference{SymbolID: id, Kind: kind, Location: loc(path, expr.Span)})
			category := SemanticModuleVariable
			if maps.localVars[expr.VariableID] {
				category = SemanticFunctionLocal
			}
			a.addClass(SemanticClassification{Category: category, Location: loc(path, expr.Span), SymbolID: id})
		}
	case "BindingRef":
		if id := maps.bindings[expr.Binding]; id != "" {
			a.addRef(Reference{SymbolID: id, Kind: ReferenceBinding, Location: loc(path, expr.Span)})
			category := SemanticFunctionInput
			if sym, ok := a.symbolByID[id]; ok && sym.Result && !sym.Input {
				category = SemanticFunctionResult
			}
			a.addClass(SemanticClassification{Category: category, Location: loc(path, expr.Span), SymbolID: id})
		}
	case "HardwareRef":
		a.addRef(Reference{Kind: ReferenceHardware, Location: loc(path, expr.Span)})
		a.addClass(SemanticClassification{Category: SemanticHardware, Location: loc(path, expr.Span)})
	case "HiddenLiteralRef":
		// Literal classifications come from their single authoritative HIR
		// declaration, including exact UTF-8 source spans.
	}
	for _, child := range []*hir.Expr{expr.Left, expr.Right, expr.Operand, expr.Address, expr.Value, expr.Source, expr.Offset, expr.Length} {
		traverseExpr(path, child, ReferenceRead, maps, a)
	}
	for _, segment := range expr.Segments {
		traverseExpr(path, segment.Selector, ReferenceRead, maps, a)
		if segment.Name != "" {
			a.addClass(SemanticClassification{Category: SemanticLayout, Location: loc(path, expr.Span)})
		}
	}
}

func (a *Analysis) addBreakupMembers(path, moduleID, parentID string, members []*hir.BreakupMember, prefix string) {
	for _, member := range members {
		id := parentID + ":member:" + prefix + "." + member.Name
		a.addSymbol(Symbol{ID: id, Kind: SymbolLayoutMember, Name: member.Name, QualifiedName: prefix + "." + member.Name, ModuleID: moduleID, ModulePath: path, Definition: loc(path, member.Span), Selection: loc(path, member.Span), ContainerID: parentID})
		a.addClass(SemanticClassification{Category: SemanticLayout, Location: loc(path, member.Span), SymbolID: id})
		a.addBreakupMembers(path, moduleID, id, member.Children, prefix+"."+member.Name)
	}
}

func (a *Analysis) addSymbol(symbol Symbol) {
	a.Symbols = append(a.Symbols, symbol)
	a.symbolByID[symbol.ID] = symbol
}

func (a *Analysis) addRef(ref Reference) {
	a.References = append(a.References, ref)
	if ref.SymbolID != "" {
		a.refsBySymbol[ref.SymbolID] = append(a.refsBySymbol[ref.SymbolID], ref)
	}
}

func (a *Analysis) addClass(class SemanticClassification) {
	a.Classifications = append(a.Classifications, class)
}

func (a *Analysis) moduleForPath(path string) ModuleInfo {
	for _, module := range a.Modules {
		if module.Path == path {
			return module
		}
	}
	return ModuleInfo{}
}

func (a *Analysis) resolvePath(path string) string {
	if path == "" {
		return ""
	}
	if alias, ok := a.pathAliases[path]; ok {
		return alias
	}
	if clean, err := canonicalPath(path); err == nil {
		if alias, ok := a.pathAliases[clean]; ok {
			return alias
		}
	}
	return filepath.ToSlash(path)
}

func stableModuleID(module *hir.Module) string {
	return "wbl:v1:module:" + module.Path + ":" + strings.ToLower(module.SourceSHA256)
}

func loc(path string, span source.Span) SourceLocation {
	return SourceLocation{Path: filepath.ToSlash(path), StartByte: span.Start.Offset, EndByte: span.End.Offset, StartLine: span.Start.Line, StartColumn: span.Start.Column, EndLine: span.End.Line, EndColumn: span.End.Column}
}

func convertDiagnostic(diag diagnostics.Diagnostic) Diagnostic {
	out := Diagnostic{Code: diag.StableCode(), Severity: diag.StableSeverity(), Message: diag.Message, Location: loc(diag.File, diag.Span), Hint: diag.Hint}
	for _, related := range diag.Related {
		out.Related = append(out.Related, RelatedLocation{Message: related.Message, Location: loc(related.File, related.Span)})
	}
	return out
}

func convertDiagnostics(diags []diagnostics.Diagnostic) []Diagnostic {
	out := make([]Diagnostic, 0, len(diags))
	for _, diag := range diags {
		out = append(out, convertDiagnostic(diag))
	}
	return out
}

type trackingProvider struct {
	provider SourceProvider
	mu       sync.Mutex
	seen     map[string]SourceSnapshot
}

func newTrackingProvider(provider SourceProvider) *trackingProvider {
	return &trackingProvider{provider: provider, seen: map[string]SourceSnapshot{}}
}

func (p *trackingProvider) ReadSource(ctx context.Context, logicalPath string) (SourceSnapshot, error) {
	snap, err := p.provider.ReadSource(ctx, logicalPath)
	if err != nil {
		return SourceSnapshot{}, err
	}
	if snap.SHA256 == "" {
		snap.SHA256 = sha256Hex(snap.Bytes)
	}
	p.mu.Lock()
	p.seen[snap.LogicalPath] = snap
	p.mu.Unlock()
	return snap, nil
}

func (p *trackingProvider) ResolveImport(ctx context.Context, importerLogicalPath string, declaredPath string) (string, error) {
	return p.provider.ResolveImport(ctx, importerLogicalPath, declaredPath)
}

func (p *trackingProvider) snapshots() []SourceSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]SourceSnapshot, 0, len(p.seen))
	for _, snap := range p.seen {
		copySnap := snap
		copySnap.Bytes = append([]byte(nil), snap.Bytes...)
		out = append(out, copySnap)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].DisplayPath < out[j].DisplayPath })
	return out
}

type semanticAdapter struct{ provider SourceProvider }

func (a semanticAdapter) ReadSource(ctx context.Context, logicalPath string) (semantic.SourceSnapshot, error) {
	snap, err := a.provider.ReadSource(ctx, logicalPath)
	if err != nil {
		return semantic.SourceSnapshot{}, err
	}
	origin := semantic.SourceOriginDisk
	if snap.Origin == SourceOriginOverlay {
		origin = semantic.SourceOriginOverlay
	}
	return semantic.SourceSnapshot{LogicalPath: snap.LogicalPath, DisplayPath: snap.DisplayPath, Bytes: append([]byte(nil), snap.Bytes...), Origin: origin, Version: snap.Version}, nil
}

func (a semanticAdapter) ResolveImport(ctx context.Context, importerLogicalPath string, declaredPath string) (string, error) {
	return a.provider.ResolveImport(ctx, importerLogicalPath, declaredPath)
}

func canonicalPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("empty source path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

func displayPath(rootDir, absPath string) string {
	if rootDir != "" {
		if rel, err := filepath.Rel(rootDir, absPath); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(filepath.Base(absPath))
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func spanWidth(loc SourceLocation) int { return loc.EndByte - loc.StartByte }

func containsLocation(loc SourceLocation, byteOffset int, path string) bool {
	return loc.Path == path && byteOffset >= loc.StartByte && byteOffset < loc.EndByte
}

func qualifiedAliasBefore(text string, offset int) string {
	if offset > len(text) {
		offset = len(text)
	}
	if offset <= 0 || offset > len(text) || text[offset-1] != '.' {
		return ""
	}
	start := offset - 2
	for start >= 0 {
		ch := text[start]
		if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_') {
			break
		}
		start--
	}
	alias := text[start+1 : offset-1]
	if alias == "" {
		return ""
	}
	return alias
}

func sortSymbols(symbols []Symbol) {
	sort.SliceStable(symbols, func(i, j int) bool {
		if symbols[i].Definition.Path != symbols[j].Definition.Path {
			return symbols[i].Definition.Path < symbols[j].Definition.Path
		}
		if symbols[i].Definition.StartByte != symbols[j].Definition.StartByte {
			return symbols[i].Definition.StartByte < symbols[j].Definition.StartByte
		}
		return symbols[i].ID < symbols[j].ID
	})
}

func sortReferences(refs []Reference) {
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].Location.Path != refs[j].Location.Path {
			return refs[i].Location.Path < refs[j].Location.Path
		}
		if refs[i].Location.StartByte != refs[j].Location.StartByte {
			return refs[i].Location.StartByte < refs[j].Location.StartByte
		}
		if refs[i].Kind != refs[j].Kind {
			return refs[i].Kind < refs[j].Kind
		}
		return refs[i].SymbolID < refs[j].SymbolID
	})
}

func sortClassifications(classes []SemanticClassification) {
	sort.SliceStable(classes, func(i, j int) bool {
		if classes[i].Location.Path != classes[j].Location.Path {
			return classes[i].Location.Path < classes[j].Location.Path
		}
		if classes[i].Location.StartByte != classes[j].Location.StartByte {
			return classes[i].Location.StartByte < classes[j].Location.StartByte
		}
		if classes[i].Category != classes[j].Category {
			return classes[i].Category < classes[j].Category
		}
		return classes[i].SymbolID < classes[j].SymbolID
	})
}

func sortCompletions(items []CompletionCandidate) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Label != items[j].Label {
			return items[i].Label < items[j].Label
		}
		if items[i].Kind != items[j].Kind {
			return items[i].Kind < items[j].Kind
		}
		return items[i].SymbolID < items[j].SymbolID
	})
}

func SourceHash(bytes []byte) string { return sha256Hex(bytes) }

func ToolingInfo(installRoot string, libraryRoot string, specificationPath string) map[string]any {
	return map[string]any{
		"schema":                ToolingInfoSchema,
		"compilerVersion":       strings.TrimPrefix(project.CompilerVersion, "wblc "),
		"languageVersion":       project.LanguageVersion,
		"toolingApiVersion":     ToolingAPIVersion,
		"debugIntrospectionAbi": debugintrospection.Version,
		"systemDebugMappingAbi": systemdebugmap.Version,
		"installRoot":           installRoot,
		"libraryRoot":           libraryRoot,
		"specificationPath":     specificationPath,
		"supportedTargets":      []string{"x86_64-linux-hosted", "x86_64-freestanding", "x86_64-uefi"},
		"positionModel":         "byte offsets with one-based line/rune columns",
		"sourceEncoding":        "UTF-8 bytes; malformed input reports diagnostics",
	}
}

func DebugString(a *Analysis) string {
	return fmt.Sprintf("modules=%d symbols=%d references=%d diagnostics=%d", len(a.Modules), len(a.Symbols), len(a.References), len(a.Diagnostics))
}
