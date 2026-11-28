package server

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	wbltooling "waferbyte/wbl/compiler-v3/tooling"

	"waferbyte/sdk/developer-tools/wblls/protocol"
)

func (s *Server) hover(ctx context.Context, raw json.RawMessage) (any, error) {
	doc, pos, err := s.docFromParams(raw)
	if err != nil {
		return nil, err
	}
	snap, _, err := mustAnalyzeDoc(ctx, s, doc)
	if err != nil {
		return nil, err
	}
	offset := s.byteOffset(doc, pos)
	sym, ok := snap.Analysis.DefinitionAt(doc.Path, offset)
	if ok {
		rng := s.lspRange(snap, sym.Selection)
		return protocol.Hover{Contents: protocol.MarkupContent{Kind: "markdown", Value: hoverForSymbol(snap, sym)}, Range: &rng}, nil
	}
	if class, ok := classificationAt(snap.Analysis, snap.displayPathForDoc(doc.Path), offset); ok && class.Category == wbltooling.SemanticHardware {
		rng := s.lspRange(snap, class.Location)
		return protocol.Hover{Contents: protocol.MarkupContent{Kind: "markdown", Value: "WBL hardware reference\n\nNo source definition is associated with target hardware names."}, Range: &rng}, nil
	}
	return nil, nil
}

func (s *Server) definition(ctx context.Context, raw json.RawMessage) (any, error) {
	doc, pos, err := s.docFromParams(raw)
	if err != nil {
		return nil, err
	}
	snap, _, err := mustAnalyzeDoc(ctx, s, doc)
	if err != nil {
		return nil, err
	}
	sym, ok := snap.Analysis.DefinitionAt(doc.Path, s.byteOffset(doc, pos))
	if !ok {
		return nil, nil
	}
	// The compiler resolves exact imports. An import declaration names that
	// module; navigating back to the declaration itself cannot open its source.
	if sym.Kind == wbltooling.SymbolModuleAlias {
		for _, module := range snap.Analysis.Modules {
			if module.ID != sym.ModuleID {
				continue
			}
			for _, imp := range module.Imports {
				if imp.Alias == sym.Name {
					return []protocol.Location{s.lspLocation(snap, wbltooling.SourceLocation{Path: imp.ResolvedPath})}, nil
				}
			}
		}
	}
	return []protocol.Location{s.lspLocation(snap, sym.Definition)}, nil
}

func (s *Server) references(ctx context.Context, raw json.RawMessage) (any, error) {
	var params struct {
		protocol.TextDocumentPositionParams
		Context struct {
			IncludeDeclaration bool `json:"includeDeclaration"`
		} `json:"context"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, err
	}
	path, err := pathFromURI(params.TextDocument.URI)
	if err != nil {
		return nil, err
	}
	s.stateMu.Lock()
	doc := cloneDoc(s.docs[path])
	s.stateMu.Unlock()
	if doc == nil {
		return nil, fmt.Errorf("document is not open: %s", params.TextDocument.URI)
	}
	snap, _, err := mustAnalyzeDoc(ctx, s, doc)
	if err != nil {
		return nil, err
	}
	sym, ok := snap.Analysis.DefinitionAt(doc.Path, s.byteOffset(doc, params.Position))
	if !ok {
		return []protocol.Location{}, nil
	}
	seen := map[string]bool{}
	out := make([]protocol.Location, 0)
	if params.Context.IncludeDeclaration {
		loc := s.lspLocation(snap, sym.Definition)
		key := loc.URI + ":" + fmt.Sprint(loc.Range)
		seen[key] = true
		out = append(out, loc)
	}
	for _, ref := range snap.Analysis.ReferencesForSymbol(sym.ID) {
		loc := s.lspLocation(snap, ref.Location)
		key := loc.URI + ":" + fmt.Sprint(loc.Range)
		if !seen[key] {
			seen[key] = true
			out = append(out, loc)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].URI != out[j].URI {
			return out[i].URI < out[j].URI
		}
		if out[i].Range.Start.Line != out[j].Range.Start.Line {
			return out[i].Range.Start.Line < out[j].Range.Start.Line
		}
		return out[i].Range.Start.Character < out[j].Range.Start.Character
	})
	return out, nil
}

func (s *Server) documentSymbols(ctx context.Context, raw json.RawMessage) (any, error) {
	var params struct {
		TextDocument protocol.TextDocumentIdentifier `json:"textDocument"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, err
	}
	path, err := pathFromURI(params.TextDocument.URI)
	if err != nil {
		return nil, err
	}
	s.stateMu.Lock()
	doc := cloneDoc(s.docs[path])
	s.stateMu.Unlock()
	if doc == nil {
		return []protocol.DocumentSymbol{}, nil
	}
	snap, _, err := mustAnalyzeDoc(ctx, s, doc)
	if err != nil {
		return nil, err
	}
	syms := snap.Analysis.DocumentSymbols(doc.Path)
	byID := map[string]*protocol.DocumentSymbol{}
	var roots []*protocol.DocumentSymbol
	for _, sym := range syms {
		ds := protocol.DocumentSymbol{Name: sym.Name, Detail: string(sym.Kind), Kind: lspSymbolKind(sym.Kind), Range: s.lspRange(snap, sym.Definition), SelectionRange: s.lspRange(snap, normalizedSymbolLocation(snap, sym))}
		byID[sym.ID] = &ds
		if sym.ContainerID != "" {
			if parent := byID[sym.ContainerID]; parent != nil {
				parent.Children = append(parent.Children, ds)
				continue
			}
		}
		roots = append(roots, &ds)
	}
	out := make([]protocol.DocumentSymbol, 0, len(roots))
	for _, root := range roots {
		out = append(out, *root)
	}
	return out, nil
}

func (s *Server) workspaceSymbols(ctx context.Context, raw json.RawMessage) (any, error) {
	var params struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, err
	}
	s.stateMu.Lock()
	paths := make([]string, 0, len(s.docs))
	for path := range s.docs {
		paths = append(paths, path)
	}
	s.stateMu.Unlock()
	sort.Strings(paths)
	seen := map[string]bool{}
	out := make([]protocol.SymbolInformation, 0)
	for _, path := range paths {
		snap, err := s.analyze(ctx, path)
		if err != nil {
			continue
		}
		for _, sym := range snap.Analysis.WorkspaceSymbols(params.Query) {
			if len(out) >= 1000 {
				return out, nil
			}
			key := sym.ID + ":" + sym.Definition.Path
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, protocol.SymbolInformation{Name: sym.Name, Kind: lspSymbolKind(sym.Kind), Location: s.lspLocation(snap, sym.Definition), ContainerName: sym.ModulePath})
		}
	}
	return out, nil
}

func (s *Server) completion(ctx context.Context, raw json.RawMessage) (any, error) {
	doc, pos, err := s.docFromParams(raw)
	if err != nil {
		return nil, err
	}
	snap, _, err := mustAnalyzeDoc(ctx, s, doc)
	if err != nil {
		return nil, err
	}
	result := snap.Analysis.CompletionAt(doc.Path, s.byteOffset(doc, pos))
	items := make([]protocol.CompletionItem, 0, len(result.Candidates))
	for _, candidate := range result.Candidates {
		if strings.Contains(candidate.Detail, "hidden") {
			continue
		}
		items = append(items, protocol.CompletionItem{Label: candidate.Label, Kind: completionKind(candidate.Kind), Detail: candidate.Detail, InsertText: candidate.Label})
	}
	return protocol.CompletionList{IsIncomplete: false, Items: items}, nil
}

func (s *Server) signatureHelp(ctx context.Context, raw json.RawMessage) (any, error) {
	doc, pos, err := s.docFromParams(raw)
	if err != nil {
		return nil, err
	}
	snap, _, err := mustAnalyzeDoc(ctx, s, doc)
	if err != nil {
		return nil, err
	}
	sig, ok := snap.Analysis.SignatureAt(doc.Path, s.byteOffset(doc, pos))
	if !ok {
		return protocol.SignatureHelp{Signatures: []protocol.SignatureInformation{}}, nil
	}
	label := signatureLabel(sig)
	params := make([]protocol.ParameterInformation, 0, len(sig.Inputs)+len(sig.Results))
	for _, input := range sig.Inputs {
		params = append(params, protocol.ParameterInformation{Label: "input " + input.Name})
	}
	for _, result := range sig.Results {
		params = append(params, protocol.ParameterInformation{Label: "result " + result.Name})
	}
	active := 0
	return protocol.SignatureHelp{Signatures: []protocol.SignatureInformation{{Label: label, Documentation: protocol.MarkupContent{Kind: "markdown", Value: hoverForSignature(sig)}, Parameters: params}}, ActiveSignature: &active}, nil
}

func (s *Server) semanticTokens(ctx context.Context, raw json.RawMessage) (any, error) {
	var params struct {
		TextDocument protocol.TextDocumentIdentifier `json:"textDocument"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, err
	}
	path, err := pathFromURI(params.TextDocument.URI)
	if err != nil {
		return nil, err
	}
	s.stateMu.Lock()
	doc := cloneDoc(s.docs[path])
	s.stateMu.Unlock()
	if doc == nil {
		return protocol.SemanticTokens{Data: []uint32{}}, nil
	}
	snap, _, err := mustAnalyzeDoc(ctx, s, doc)
	if err != nil {
		return nil, err
	}
	display := snap.displayPathForDoc(doc.Path)
	type token struct {
		line, char, length int
		typ, mods          int
		startByte, endByte int
	}
	var tokens []token
	for _, class := range snap.Analysis.Classifications {
		if class.Location.Path != display && filepath.Clean(class.Location.Path) != filepath.Clean(doc.Path) {
			continue
		}
		loc := normalizedClassificationLocation(snap, class)
		idx := snap.indexFor(loc.Path)
		if idx == nil || loc.EndByte <= loc.StartByte {
			continue
		}
		start := idx.Position(loc.StartByte)
		end := idx.Position(loc.EndByte)
		if end.Line != start.Line {
			loc.EndByte = idx.LineEndByte(start.Line)
			end = idx.Position(loc.EndByte)
		}
		length := end.Character - start.Character
		if length <= 0 {
			continue
		}
		typ, mods := semanticLegend(class)
		tokens = append(tokens, token{line: start.Line, char: start.Character, length: length, typ: typ, mods: mods, startByte: loc.StartByte, endByte: loc.EndByte})
	}
	sort.SliceStable(tokens, func(i, j int) bool {
		if tokens[i].line != tokens[j].line {
			return tokens[i].line < tokens[j].line
		}
		if tokens[i].char != tokens[j].char {
			return tokens[i].char < tokens[j].char
		}
		return tokens[i].length < tokens[j].length
	})
	data := make([]uint32, 0, len(tokens)*5)
	prevLine, prevChar := 0, 0
	lastLine, lastEnd := -1, -1
	for _, tok := range tokens {
		if tok.line == lastLine && tok.char < lastEnd {
			continue
		}
		deltaLine := tok.line - prevLine
		deltaStart := tok.char
		if deltaLine == 0 {
			deltaStart = tok.char - prevChar
		}
		data = append(data, uint32(deltaLine), uint32(deltaStart), uint32(tok.length), uint32(tok.typ), uint32(tok.mods))
		prevLine, prevChar = tok.line, tok.char
		lastLine, lastEnd = tok.line, tok.char+tok.length
	}
	return protocol.SemanticTokens{Data: data}, nil
}

func hoverForSymbol(snap *analysisSnapshot, sym wbltooling.Symbol) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s**\n\n", escapeMarkdown(sym.Name))
	fmt.Fprintf(&b, "WBL symbol kind: `%s`\n\n", sym.Kind)
	if sym.ViewBinding {
		b.WriteString("Variable View binding: live, read-only ordered references; source descriptors and physical links are preserved.\n\n")
	}
	if sym.ModulePath != "" {
		fmt.Fprintf(&b, "Module: `%s`\n\n", escapeMarkdown(sym.ModulePath))
	}
	if sym.Input || sym.Result {
		var flags []string
		if sym.Input {
			flags = append(flags, "input")
		}
		if sym.Result {
			flags = append(flags, "result")
		}
		fmt.Fprintf(&b, "Binding: `%s`\n\n", strings.Join(flags, ", "))
	}
	if sig, ok := signatureFor(snap.Analysis, sym.ID); ok {
		fmt.Fprintf(&b, "%s", hoverForSignature(sig))
	}
	return strings.TrimSpace(b.String())
}

func hoverForSignature(sig wbltooling.CallableSignature) string {
	return fmt.Sprintf("Callable: `%s %s`\n\nInputs: `%s`\n\nResults: `%s`", sig.Kind, sig.Name, bindingNames(sig.Inputs), bindingNames(sig.Results))
}

func signatureFor(analysis *wbltooling.Analysis, id string) (wbltooling.CallableSignature, bool) {
	for _, sig := range analysis.Signatures {
		if sig.SymbolID == id {
			return sig, true
		}
	}
	return wbltooling.CallableSignature{}, false
}

func bindingNames(bindings []wbltooling.BindingInfo) string {
	if len(bindings) == 0 {
		return "-"
	}
	out := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		out = append(out, binding.Name)
	}
	return strings.Join(out, ", ")
}

func signatureLabel(sig wbltooling.CallableSignature) string {
	if sig.Kind == "set" {
		return fmt.Sprintf("set call %s for %s", sig.Name, bindingNames(sig.Inputs))
	}
	return fmt.Sprintf("get call %s for %s to %s", sig.Name, bindingNames(sig.Inputs), bindingNames(sig.Results))
}

func lspSymbolKind(kind wbltooling.SymbolKind) int {
	switch kind {
	case wbltooling.SymbolGetCallable, wbltooling.SymbolSetCallable:
		return protocol.SymbolKindFunction
	case wbltooling.SymbolModuleAlias:
		return protocol.SymbolKindNamespace
	case wbltooling.SymbolBreakup, wbltooling.SymbolLayoutMember:
		return protocol.SymbolKindProperty
	default:
		return protocol.SymbolKindVariable
	}
}

func completionKind(kind wbltooling.CompletionKind) int {
	switch kind {
	case wbltooling.CompletionCallable:
		return protocol.CompletionItemKindFunction
	case wbltooling.CompletionModuleAlias:
		return protocol.CompletionItemKindModule
	case wbltooling.CompletionQualifiedMemberCandidate:
		return protocol.CompletionItemKindProperty
	default:
		return protocol.CompletionItemKindVariable
	}
}

func classificationAt(analysis *wbltooling.Analysis, path string, offset int) (wbltooling.SemanticClassification, bool) {
	for _, class := range analysis.Classifications {
		if class.Location.Path == path && offset >= class.Location.StartByte && offset < class.Location.EndByte {
			return class, true
		}
	}
	return wbltooling.SemanticClassification{}, false
}

func normalizedClassificationLocation(snap *analysisSnapshot, class wbltooling.SemanticClassification) wbltooling.SourceLocation {
	// Quoted data is a complete expression span from the shared frontend.
	// Identifier normalization would drop quotes, punctuation and combining
	// marks, and would truncate UTF-8 text to its first identifier-like run.
	if class.Category == wbltooling.SemanticUTF8Literal {
		return class.Location
	}
	if class.SymbolID != "" {
		for _, sym := range snap.Analysis.Symbols {
			if sym.ID == class.SymbolID {
				return normalizedSymbolLocation(snap, sym)
			}
		}
	}
	return shrinkToFirstWord(snap, class.Location, "")
}

func normalizedSymbolLocation(snap *analysisSnapshot, sym wbltooling.Symbol) wbltooling.SourceLocation {
	return shrinkToFirstWord(snap, sym.Selection, sym.Name)
}

func shrinkToFirstWord(snap *analysisSnapshot, loc wbltooling.SourceLocation, want string) wbltooling.SourceLocation {
	raw := snap.sourceBytes(loc.Path)
	if raw == nil {
		return loc
	}
	start, end := loc.StartByte, loc.EndByte
	if start < 0 {
		start = 0
	}
	if end > len(raw) || end <= start {
		end = len(raw)
	}
	window := raw[start:end]
	if want != "" {
		if found := bytesIndexWord(window, want); found >= 0 {
			loc.StartByte = start + found
			loc.EndByte = loc.StartByte + len([]byte(want))
			return loc
		}
	}
	off := 0
	for off < len(window) {
		r, size := utf8.DecodeRune(window[off:])
		if isIdentRune(r) {
			wordStart := off
			off += size
			for off < len(window) {
				r, size = utf8.DecodeRune(window[off:])
				if !isIdentRune(r) {
					break
				}
				off += size
			}
			loc.StartByte = start + wordStart
			loc.EndByte = start + off
			return loc
		}
		if size <= 0 {
			size = 1
		}
		off += size
	}
	return loc
}

func bytesIndexWord(raw []byte, word string) int {
	target := []byte(word)
	offset := 0
	for {
		i := strings.Index(string(raw[offset:]), word)
		if i < 0 {
			return -1
		}
		i += offset
		beforeOK := i == 0 || !isIdentByte(raw[i-1])
		after := i + len(target)
		afterOK := after >= len(raw) || !isIdentByte(raw[after])
		if beforeOK && afterOK {
			return i
		}
		offset = i + len(target)
	}
}

func isIdentByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

func isIdentRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

func semanticLegend(class wbltooling.SemanticClassification) (int, int) {
	const (
		namespace   = 0
		parameter   = 7
		variable    = 8
		property    = 9
		function    = 12
		number      = 19
		wblHardware = 23
	)
	const (
		modification = 1 << 7
		hidden       = 1 << 10
		environment  = 1 << 11
	)
	mods := 0
	for _, mod := range class.Modifiers {
		switch mod {
		case "hidden":
			mods |= hidden
		case "environment":
			mods |= environment
		}
	}
	switch class.Category {
	case wbltooling.SemanticCallable:
		return function, mods
	case wbltooling.SemanticModuleAlias:
		return namespace, mods
	case wbltooling.SemanticFunctionInput:
		return parameter, mods
	case wbltooling.SemanticFunctionResult:
		return variable, mods | modification
	case wbltooling.SemanticHardware:
		return wblHardware, mods
	case wbltooling.SemanticLayout:
		return property, mods
	case wbltooling.SemanticNumber:
		return number, mods
	case wbltooling.SemanticUTF8Literal:
		return 18, mods
	case wbltooling.SemanticViewKeyword:
		return 15, mods
	case wbltooling.SemanticStructuralOperator:
		return 21, mods
	default:
		return variable, mods
	}
}

func escapeMarkdown(value string) string {
	value = strings.ReplaceAll(value, "`", "\\`")
	value = strings.ReplaceAll(value, "<", "&lt;")
	value = strings.ReplaceAll(value, ">", "&gt;")
	return value
}
