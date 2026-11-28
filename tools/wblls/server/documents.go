package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"waferbyte/wbl/compiler-v3/library"
	wbltooling "waferbyte/wbl/compiler-v3/tooling"

	"waferbyte/sdk/developer-tools/wblls/position"
	"waferbyte/sdk/developer-tools/wblls/protocol"
)

func (s *Server) didOpen(raw json.RawMessage) {
	var params struct {
		TextDocument protocol.TextDocumentItem `json:"textDocument"`
	}
	if json.Unmarshal(raw, &params) != nil {
		return
	}
	path, err := pathFromURI(params.TextDocument.URI)
	if err != nil {
		return
	}
	doc := &Document{URI: params.TextDocument.URI, Path: path, Version: params.TextDocument.Version, Text: []byte(params.TextDocument.Text)}
	doc.Index = position.NewIndex(doc.Text)
	s.stateMu.Lock()
	s.docs[path] = doc
	s.stateMu.Unlock()
	s.scheduleDiagnosticsForProject(path)
}

func (s *Server) didChange(raw json.RawMessage) {
	var params struct {
		TextDocument   protocol.VersionedTextDocumentIdentifier `json:"textDocument"`
		ContentChanges []documentChange                         `json:"contentChanges"`
	}
	if json.Unmarshal(raw, &params) != nil || len(params.ContentChanges) == 0 {
		return
	}
	path, err := pathFromURI(params.TextDocument.URI)
	if err != nil {
		return
	}
	s.stateMu.Lock()
	doc := s.docs[path]
	if doc == nil && params.ContentChanges[0].Range != nil {
		s.stateMu.Unlock()
		s.logf("rejected incremental change without owned document: %s", path)
		return
	}
	if doc != nil && params.TextDocument.Version <= doc.Version {
		s.stateMu.Unlock()
		s.logf("ignored stale document change for %s", path)
		return
	}
	var original []byte
	if doc != nil {
		original = doc.Text
	}
	text, changeErr := applyDocumentChanges(original, params.ContentChanges)
	if changeErr != nil {
		s.stateMu.Unlock()
		s.logf("rejected document change for %s: %v", path, changeErr)
		return
	}
	if doc == nil {
		doc = &Document{URI: params.TextDocument.URI, Path: path}
		s.docs[path] = doc
	}
	doc.Version = params.TextDocument.Version
	doc.Text = text
	doc.Index = position.NewIndex(text)
	s.invalidateLocked(s.projectKeyLocked(path))
	s.stateMu.Unlock()
	s.scheduleDiagnosticsForProject(path)
}

func (s *Server) didSave(raw json.RawMessage) {
	var params struct {
		TextDocument protocol.TextDocumentIdentifier `json:"textDocument"`
		Text         *string                         `json:"text,omitempty"`
	}
	if json.Unmarshal(raw, &params) != nil {
		return
	}
	path, err := pathFromURI(params.TextDocument.URI)
	if err != nil {
		return
	}
	s.stateMu.Lock()
	doc := s.docs[path]
	if doc != nil && params.Text != nil {
		doc.Text = []byte(*params.Text)
		doc.Index = position.NewIndex(doc.Text)
	}
	if doc != nil && sameBytes(path, doc.Text) {
		s.invalidateLocked(s.projectKeyLocked(path))
	}
	s.stateMu.Unlock()
	s.scheduleDiagnosticsForProject(path)
}

func (s *Server) didClose(raw json.RawMessage) {
	var params struct {
		TextDocument protocol.TextDocumentIdentifier `json:"textDocument"`
	}
	if json.Unmarshal(raw, &params) != nil {
		return
	}
	path, err := pathFromURI(params.TextDocument.URI)
	if err != nil {
		return
	}
	s.stateMu.Lock()
	doc := s.docs[path]
	if t := s.timers[path]; t != nil {
		t.Stop()
	}
	if cancel := s.diagCancel[path]; cancel != nil {
		cancel()
	}
	delete(s.timers, path)
	delete(s.diagCancel, path)
	delete(s.docs, path)
	key := s.projectKeyLocked(path)
	s.invalidateLocked(key)
	var paths []string
	for otherPath := range s.docs {
		if s.projectKeyLocked(otherPath) == key {
			paths = append(paths, otherPath)
		}
	}
	s.stateMu.Unlock()
	if doc != nil {
		_ = s.publishDiagnostics(doc, nil)
	}
	for _, otherPath := range paths {
		s.scheduleDiagnostics(otherPath)
	}
}

func (s *Server) didChangeWatchedFiles(raw json.RawMessage) {
	var params struct {
		Changes []struct {
			URI string `json:"uri"`
		} `json:"changes"`
	}
	if json.Unmarshal(raw, &params) != nil {
		return
	}
	affected := map[string]bool{}
	s.stateMu.Lock()
	for _, change := range params.Changes {
		path, err := pathFromURI(change.URI)
		if err != nil {
			continue
		}
		if strings.HasSuffix(path, ".wbl") || filepath.Base(path) == "wbl.json" || filepath.Base(path) == "wbl.lock" {
			key := s.projectKeyLocked(path)
			s.invalidateLocked(key)
			affected[key] = true
		}
	}
	var paths []string
	for path, doc := range s.docs {
		if affected[s.projectKeyLocked(path)] {
			paths = append(paths, doc.Path)
		}
	}
	s.stateMu.Unlock()
	for _, path := range paths {
		s.scheduleDiagnostics(path)
	}
}

func (s *Server) didChangeWorkspaceFolders(raw json.RawMessage) {
	var params struct {
		Event struct {
			Added []struct {
				URI string `json:"uri"`
			} `json:"added"`
			Removed []struct {
				URI string `json:"uri"`
			} `json:"removed"`
		} `json:"event"`
	}
	if json.Unmarshal(raw, &params) != nil {
		return
	}
	s.stateMu.Lock()
	current := map[string]bool{}
	for _, path := range s.workspace {
		current[path] = true
	}
	for _, removed := range params.Event.Removed {
		if path, err := pathFromURI(removed.URI); err == nil {
			delete(current, filepath.Clean(path))
		}
	}
	for _, added := range params.Event.Added {
		if path, err := pathFromURI(added.URI); err == nil {
			current[filepath.Clean(path)] = true
		}
	}
	s.workspace = s.workspace[:0]
	for path := range current {
		s.workspace = append(s.workspace, path)
	}
	sort.Strings(s.workspace)
	s.cache = map[string]*analysisSnapshot{}
	var paths []string
	for path := range s.docs {
		paths = append(paths, path)
	}
	s.stateMu.Unlock()
	for _, path := range paths {
		s.scheduleDiagnostics(path)
	}
}

func (s *Server) scheduleDiagnostics(path string) {
	s.stateMu.Lock()
	if t := s.timers[path]; t != nil {
		t.Stop()
	}
	if cancel := s.diagCancel[path]; cancel != nil {
		cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.diagCancel[path] = cancel
	s.timers[path] = timeAfterFunc(diagnosticDelay, func() {
		s.runDiagnostics(ctx, path)
	})
	s.stateMu.Unlock()
}

func (s *Server) scheduleDiagnosticsForProject(path string) {
	s.stateMu.Lock()
	key := s.projectKeyLocked(path)
	var paths []string
	for openPath := range s.docs {
		if s.projectKeyLocked(openPath) == key {
			paths = append(paths, openPath)
		}
	}
	s.stateMu.Unlock()
	for _, openPath := range paths {
		s.scheduleDiagnostics(openPath)
	}
}

var timeAfterFunc = func(delay time.Duration, f func()) *time.Timer { return time.AfterFunc(delay, f) }

func (s *Server) runDiagnostics(ctx context.Context, path string) {
	s.stateMu.Lock()
	doc := cloneDoc(s.docs[path])
	s.stateMu.Unlock()
	if doc == nil {
		return
	}
	snap, err := s.analyze(ctx, path)
	if err != nil || ctx.Err() != nil {
		if err != nil && s.options.Trace {
			s.logf("diagnostics: %v", err)
		}
		return
	}
	s.stateMu.Lock()
	current := s.docs[path]
	s.stateMu.Unlock()
	if current == nil || current.Version != doc.Version {
		return
	}
	diagnostics := s.diagnosticsForDoc(snap, current)
	_ = s.publishDiagnostics(current, diagnostics)
}

func (s *Server) analyze(ctx context.Context, path string) (*analysisSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.stateMu.Lock()
	key := s.projectKeyLocked(path)
	fingerprint := s.fingerprintLocked(key)
	if cached := s.cache[key]; cached != nil && cached.Fingerprint == fingerprint {
		s.stateMu.Unlock()
		return cached, nil
	}
	docs := make([]*Document, 0, len(s.docs))
	for _, doc := range s.docs {
		if s.projectKeyLocked(doc.Path) == key {
			docs = append(docs, cloneDoc(doc))
		}
	}
	s.stateMu.Unlock()

	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session, err := s.newAnalysisSessionForKey(key, path)
	if err != nil {
		return nil, err
	}
	for _, doc := range docs {
		if err := session.SetOverlay(doc.Path, doc.Text, versionString(doc.Version)); err != nil {
			return nil, err
		}
	}
	analysis, err := session.Analyze(ctx)
	if err != nil {
		return nil, err
	}
	snap := &analysisSnapshot{Key: key, Fingerprint: fingerprint, Analysis: analysis, Sources: map[string][]byte{}, Indexes: map[string]*position.Index{}}
	for _, src := range analysis.Sources {
		bytes := append([]byte(nil), src.Bytes...)
		snap.Sources[src.DisplayPath] = bytes
		snap.Sources[src.LogicalPath] = bytes
		if abs, err := filepath.Abs(src.LogicalPath); err == nil {
			snap.Sources[filepath.Clean(abs)] = bytes
		}
		idx := position.NewIndex(bytes)
		snap.Indexes[src.DisplayPath] = idx
		snap.Indexes[src.LogicalPath] = idx
		if abs, err := filepath.Abs(src.LogicalPath); err == nil {
			snap.Indexes[filepath.Clean(abs)] = idx
		}
	}
	s.stateMu.Lock()
	if s.fingerprintLocked(key) == fingerprint {
		s.cache[key] = snap
	}
	s.stateMu.Unlock()
	return snap, nil
}

type analysisSession struct {
	session *wbltooling.Session
	overlay interface {
		SetOverlay(logicalPath string, bytes []byte, version string) error
	}
}

func (s analysisSession) SetOverlay(logicalPath string, bytes []byte, version string) error {
	return s.overlay.SetOverlay(logicalPath, bytes, version)
}

func (s analysisSession) Analyze(ctx context.Context) (*wbltooling.Analysis, error) {
	return s.session.Analyze(ctx)
}

func (s *Server) newAnalysisSessionForKey(key, path string) (analysisSession, error) {
	if strings.HasPrefix(key, "project:") {
		return newProjectAnalysisSession(strings.TrimPrefix(key, "project:"))
	}
	session, err := wbltooling.NewStandaloneSession(path, "app")
	if err != nil {
		return analysisSession{}, err
	}
	return analysisSession{session: session, overlay: session}, nil
}

func (s *Server) projectKeyLocked(path string) string {
	if manifest := s.findManifestLocked(path); manifest != "" {
		return "project:" + manifest
	}
	return "standalone:" + path
}

func (s *Server) findManifestLocked(path string) string {
	boundary := ""
	for _, root := range s.workspace {
		if within(root, path) && (boundary == "" || len(root) > len(boundary)) {
			boundary = root
		}
	}
	dir := path
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		dir = filepath.Dir(path)
	}
	for {
		manifest := filepath.Join(dir, "wbl.json")
		if _, err := os.Stat(manifest); err == nil {
			return manifest
		}
		if boundary != "" && filepath.Clean(dir) == filepath.Clean(boundary) {
			return ""
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func within(root, path string) bool {
	root = filepath.Clean(root)
	path = filepath.Clean(path)
	if root == path {
		return true
	}
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != "." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".."
}

func (s *Server) fingerprintLocked(key string) string {
	var parts []string
	parts = append(parts, key, strconv.FormatInt(s.revisions[key], 10))
	for _, doc := range s.docs {
		if s.projectKeyLocked(doc.Path) != key {
			continue
		}
		sum := sha256.Sum256(doc.Text)
		parts = append(parts, doc.Path+":"+strconv.Itoa(doc.Version)+":"+hex.EncodeToString(sum[:]))
	}
	sort.Strings(parts[2:])
	return strings.Join(parts, "|")
}

func (s *Server) invalidateLocked(key string) {
	s.revisions[key]++
	delete(s.cache, key)
}

func cloneDoc(doc *Document) *Document {
	if doc == nil {
		return nil
	}
	cp := *doc
	cp.Text = append([]byte(nil), doc.Text...)
	cp.Index = position.NewIndex(cp.Text)
	return &cp
}

func (s *Server) docFromParams(raw json.RawMessage) (*Document, protocol.Position, error) {
	var params protocol.TextDocumentPositionParams
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, protocol.Position{}, err
	}
	path, err := pathFromURI(params.TextDocument.URI)
	if err != nil {
		return nil, protocol.Position{}, err
	}
	s.stateMu.Lock()
	doc := cloneDoc(s.docs[path])
	s.stateMu.Unlock()
	if doc == nil {
		return nil, protocol.Position{}, fmt.Errorf("document is not open: %s", params.TextDocument.URI)
	}
	return doc, params.Position, nil
}

func (s *Server) byteOffset(doc *Document, pos protocol.Position) int {
	if doc == nil || doc.Index == nil {
		return 0
	}
	return doc.Index.ByteOffset(pos)
}

func (s *Server) lspRange(snap *analysisSnapshot, loc wbltooling.SourceLocation) protocol.Range {
	idx := snap.indexFor(loc.Path)
	if idx == nil {
		return protocol.Range{}
	}
	return idx.Range(loc.StartByte, loc.EndByte)
}

func (s *Server) lspLocation(snap *analysisSnapshot, loc wbltooling.SourceLocation) protocol.Location {
	logical := snap.logicalPath(loc.Path)
	// Embedded catalog identities are semantic paths, not editor files. Open
	// only matching bytes from the explicitly selected compiler's installation;
	// an older or modified installed source must not masquerade as this catalog.
	if rel, ok := library.ShippedPathFromLogical(logical); ok && s.toolchain.LibraryRoot != "" {
		selected := filepath.Join(s.toolchain.LibraryRoot, filepath.FromSlash(rel))
		expected, expectedErr := library.ReadShipped(rel)
		actual, actualErr := os.ReadFile(selected)
		if expectedErr == nil && actualErr == nil && sha256.Sum256(actual) == sha256.Sum256(expected) {
			logical = selected
		}
	}
	return protocol.Location{URI: uriFromPath(logical), Range: s.lspRange(snap, loc)}
}

func (snap *analysisSnapshot) indexFor(path string) *position.Index {
	if idx := snap.Indexes[path]; idx != nil {
		return idx
	}
	if abs, err := filepath.Abs(path); err == nil {
		if idx := snap.Indexes[filepath.Clean(abs)]; idx != nil {
			return idx
		}
	}
	return nil
}

func (snap *analysisSnapshot) sourceBytes(path string) []byte {
	if raw := snap.Sources[path]; raw != nil {
		return raw
	}
	if abs, err := filepath.Abs(path); err == nil {
		return snap.Sources[filepath.Clean(abs)]
	}
	return nil
}

func (snap *analysisSnapshot) logicalPath(displayPath string) string {
	for _, src := range snap.Analysis.Sources {
		if src.DisplayPath == displayPath || src.LogicalPath == displayPath {
			return src.LogicalPath
		}
	}
	if filepath.IsAbs(displayPath) {
		return displayPath
	}
	if strings.HasPrefix(snap.Key, "project:") {
		return filepath.Join(filepath.Dir(strings.TrimPrefix(snap.Key, "project:")), filepath.FromSlash(displayPath))
	}
	return displayPath
}

func (s *Server) diagnosticsForDoc(snap *analysisSnapshot, doc *Document) []protocol.Diagnostic {
	display := snap.displayPathForDoc(doc.Path)
	out := make([]protocol.Diagnostic, 0)
	for _, diag := range snap.Analysis.Diagnostics {
		if diag.Location.Path != display && filepath.Clean(diag.Location.Path) != filepath.Clean(doc.Path) {
			continue
		}
		lspDiag := protocol.Diagnostic{
			Range:    s.lspRange(snap, diag.Location),
			Severity: severity(diag.Severity),
			Code:     diag.Code,
			Source:   "wblc",
			Message:  diagnosticMessage(diag),
		}
		for _, related := range diag.Related {
			lspDiag.RelatedInformation = append(lspDiag.RelatedInformation, protocol.DiagnosticRelatedInformation{Location: s.lspLocation(snap, related.Location), Message: related.Message})
		}
		out = append(out, lspDiag)
	}
	return out
}

func (snap *analysisSnapshot) displayPathForDoc(path string) string {
	for _, src := range snap.Analysis.Sources {
		if filepath.Clean(src.LogicalPath) == filepath.Clean(path) {
			return src.DisplayPath
		}
	}
	return filepath.ToSlash(filepath.Base(path))
}

func (s *Server) publishDiagnostics(doc *Document, diagnostics []protocol.Diagnostic) error {
	version := doc.Version
	if diagnostics == nil {
		diagnostics = []protocol.Diagnostic{}
	}
	raw, err := protocol.MarshalNotification("textDocument/publishDiagnostics", protocol.PublishDiagnosticsParams{URI: doc.URI, Version: &version, Diagnostics: diagnostics})
	if err != nil {
		return err
	}
	return s.write(raw)
}

func severity(value string) int {
	switch strings.ToLower(value) {
	case "warning", "warn":
		return protocol.DiagnosticSeverityWarning
	case "info", "information":
		return protocol.DiagnosticSeverityInformation
	case "hint":
		return protocol.DiagnosticSeverityHint
	default:
		return protocol.DiagnosticSeverityError
	}
}

func diagnosticMessage(diag wbltooling.Diagnostic) string {
	if diag.Hint == "" {
		return diag.Message
	}
	return diag.Message + "\n\nHint: " + diag.Hint
}

func mustAnalyzeDoc(ctx context.Context, s *Server, doc *Document) (*analysisSnapshot, int, error) {
	if doc == nil {
		return nil, 0, errors.New("missing document")
	}
	version := doc.Version
	snap, err := s.analyze(ctx, doc.Path)
	return snap, version, err
}
