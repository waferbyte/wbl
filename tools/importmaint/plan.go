// Package importmaint implements explicit import authoring, never relaxed
// compiler acceptance. Only the shared WBL lexer/parser/resolver are used.
package importmaint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"waferbyte/wbl/compiler-v3/ast"
	"waferbyte/wbl/compiler-v3/diagnostics"
	"waferbyte/wbl/compiler-v3/lexer"
	"waferbyte/wbl/compiler-v3/library"
	"waferbyte/wbl/compiler-v3/parser"
	"waferbyte/wbl/compiler-v3/project"
	"waferbyte/wbl/compiler-v3/semantic"
	"waferbyte/wbl/compiler-v3/source"
	"waferbyte/wbl/compiler-v3/token"
)

const Version = "1.0.2"
const journalName = ".wbl-imports-transaction"

type Error struct {
	Code    string      `json:"code"`
	Message string      `json:"message"`
	File    string      `json:"file,omitempty"`
	Span    source.Span `json:"span"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s: %s:%d:%d: %s", e.Code, e.File, e.Span.Start.Line, e.Span.Start.Column, e.Message)
}
func problem(code, file, message string) error {
	return &Error{Code: code, File: file, Message: message}
}
func located(code, file, message string, span source.Span) error {
	return &Error{Code: code, File: file, Message: message, Span: span}
}
func hash(raw []byte) string { s := sha256.Sum256(raw); return hex.EncodeToString(s[:]) }

type Identity struct {
	Device     uint64 `json:"device,string"`
	Inode      uint64 `json:"inode,string"`
	Mode       uint32 `json:"mode"`
	UID        uint32 `json:"uid"`
	GID        uint32 `json:"gid"`
	Links      uint64 `json:"links,string"`
	XattrBytes uint64 `json:"xattrBytes,string"`
	ModifiedNS int64  `json:"modifiedNS,string"`
	ChangedNS  int64  `json:"changedNS,string"`
}
type Snapshot struct {
	Path     string   `json:"path"`
	SHA256   string   `json:"sha256"`
	Bytes    int      `json:"bytes"`
	Owned    bool     `json:"owned"`
	Identity Identity `json:"identity"`
}
type Replacement struct {
	Offset   int    `json:"offset"`
	End      int    `json:"end"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
	Target   string `json:"target"`
	Before   string `json:"before"`
	After    string `json:"after"`
	External bool   `json:"external"`
}
type Change struct {
	Path         string        `json:"path"`
	BeforeSHA256 string        `json:"beforeSHA256"`
	AfterSHA256  string        `json:"afterSHA256"`
	Replacements []Replacement `json:"replacements"`
}
type Review struct {
	Importer string `json:"importer"`
	Target   string `json:"target"`
	Before   string `json:"before"`
	Actual   string `json:"actual"`
	Accepted bool   `json:"accepted"`
	Line     int    `json:"line"`
}
type Plan struct {
	Schema                  string            `json:"schema"`
	ID                      string            `json:"id"`
	Project                 string            `json:"project"`
	Directory               string            `json:"directory"`
	ManifestSHA256          string            `json:"manifestSHA256"`
	ManifestIdentity        Identity          `json:"manifestIdentity"`
	Sources                 []Snapshot        `json:"sources"`
	Changes                 []Change          `json:"changes"`
	Reviews                 []Review          `json:"externalReviews"`
	AcceptExternal          map[string]string `json:"acceptExternal"`
	Blocked                 bool              `json:"blocked"`
	ProposedImportsVerified bool              `json:"proposedImportsVerified"`
}
type Engine struct{ hook func(string, int) error }
type edge struct {
	decl        *ast.ImportDecl
	offset, end int
	target      *node
}
type node struct {
	path             string
	raw, next        []byte
	rawSHA, nextSHA  string
	owned, immutable bool
	identity         Identity
	imports          []edge
	state            int
}
type planner struct {
	ctx           context.Context
	selected      project.ImportSources
	roots, locked []string
	nodes         map[string]*node
	requested     map[string]string
	order         []*node
	stack         []string
	accept        map[string]string
}

func digest(p Plan) string { p.ID = ""; raw, _ := json.Marshal(p); return hash(raw) }
func within(root, p string) bool {
	rel, e := filepath.Rel(root, p)
	return e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
func immutable(path string) bool { _, ok := library.ShippedPathFromLogical(path); return ok }

// Plan reads only. --out in the CLI writes a separate create-only proposal, not
// source. Any stale external edge remains blocked until digest-specific review.
func (e Engine) Plan(ctx context.Context, manifest string, accept map[string]string) (Plan, error) {
	return e.plan(ctx, manifest, accept, false)
}
func (e Engine) plan(ctx context.Context, manifest string, accept map[string]string, transaction bool) (Plan, error) {
	manifest, err := filepath.Abs(manifest)
	if err != nil {
		return Plan{}, err
	}
	manifest = filepath.Clean(manifest)
	raw, id, err := safeRead(manifest)
	if err != nil {
		return Plan{}, err
	}
	m, dir, err := project.LoadManifest(manifest)
	if err != nil {
		return Plan{}, err
	}
	if !transaction {
		if _, err := os.Lstat(filepath.Join(dir, journalName)); err == nil {
			return Plan{}, problem("E-IMPORT-RECOVERY", dir, "a transaction is present; run wbl-imports recover before planning or applying")
		} else if !os.IsNotExist(err) {
			return Plan{}, err
		}
	}
	roots, err := sourceRoots(m, dir)
	if err != nil {
		return Plan{}, err
	}
	selected, err := project.OpenImportSources(manifest)
	if err != nil {
		return Plan{}, err
	}
	p := &planner{ctx: ctx, selected: selected, roots: roots, nodes: map[string]*node{}, requested: map[string]string{}, accept: map[string]string{}}
	for _, k := range sortedAcceptanceKeys(accept) {
		v := accept[k]
		if len(v) != 64 {
			return Plan{}, problem("E-IMPORT-EXTERNAL", k, "acceptance requires an exact 64-character SHA-256")
		}
		if _, er := hex.DecodeString(v); er != nil {
			return Plan{}, problem("E-IMPORT-EXTERNAL", k, "invalid acceptance SHA-256")
		}
		if !immutable(k) {
			if !filepath.IsAbs(k) {
				k = filepath.Join(dir, k)
			}
			k, err = filepath.Abs(k)
			if err != nil {
				return Plan{}, err
			}
			k = filepath.Clean(k)
		}
		if _, exists := p.accept[k]; exists {
			return Plan{}, problem("E-IMPORT-EXTERNAL", k, "ambiguous repeated acceptance of one logical target")
		}
		p.accept[k] = strings.ToLower(v)
	}
	for _, lib := range selected.Libraries {
		if lib.Source != "shipped" {
			p.locked = append(p.locked, filepath.Clean(filepath.Join(dir, lib.Path)))
		}
	}
	if !p.canOwn(selected.Root) {
		return Plan{}, problem("E-IMPORT-OWNERSHIP", selected.Root, "root is not unambiguously owned by a declared project source root")
	}
	if _, err = p.visit(selected.Root, true, nil, ""); err != nil {
		return Plan{}, err
	}
	plan := Plan{Schema: "wbl-import-plan-v1", Project: manifest, Directory: dir, ManifestSHA256: hash(raw), ManifestIdentity: id, AcceptExternal: p.accept, Sources: []Snapshot{}, Changes: []Change{}, Reviews: []Review{}}
	for _, n := range p.order {
		replacements := []Replacement{}
		for _, edge := range n.imports {
			actual := edge.target.nextSHA
			d := edge.decl
			if strings.EqualFold(d.SHA256, actual) {
				continue
			}
			if !n.owned {
				return Plan{}, located("E-IMPORT-HASH", n.path, fmt.Sprintf("external provider import %q is stale: expected %s actual %s; provider source is never rewritten", d.Path, d.SHA256, actual), d.Span)
			}
			external := !edge.target.owned
			if external {
				accepted := p.accept[edge.target.path] == actual
				plan.Reviews = append(plan.Reviews, Review{Importer: n.path, Target: edge.target.path, Before: d.SHA256, Actual: actual, Accepted: accepted, Line: d.Span.Start.Line})
				if !accepted {
					plan.Blocked = true
				}
			}
			replacements = append(replacements, Replacement{Offset: edge.offset, End: edge.end, Line: d.Span.Start.Line, Column: d.Span.Start.Column, Target: edge.target.path, Before: d.SHA256, After: actual, External: external})
		}
		n.next = n.raw
		if len(replacements) > 0 {
			n.next = append([]byte(nil), n.raw...)
		}
		for i := len(replacements) - 1; i >= 0; i-- {
			r := replacements[i]
			if r.End-r.Offset != 64 || string(n.next[r.Offset:r.End]) != r.Before {
				return Plan{}, problem("E-IMPORT-SPAN", n.path, "hash span does not identify the parser-selected token")
			}
			copy(n.next[r.Offset:r.End], r.After)
		}
		if len(replacements) > 0 {
			n.nextSHA = hash(n.next)
			plan.Changes = append(plan.Changes, Change{Path: n.path, BeforeSHA256: n.rawSHA, AfterSHA256: n.nextSHA, Replacements: replacements})
		}
	}
	for _, k := range sortedAcceptanceKeys(p.accept) {
		v := p.accept[k]
		n := p.nodes[k]
		if n == nil || n.owned || n.rawSHA != v {
			return Plan{}, problem("E-IMPORT-EXTERNAL", k, "acceptance does not match a selected external source snapshot")
		}
	}
	for _, n := range p.nodes {
		plan.Sources = append(plan.Sources, Snapshot{Path: n.path, SHA256: n.rawSHA, Bytes: len(n.raw), Owned: n.owned, Identity: n.identity})
	}
	sort.Slice(plan.Sources, func(i, j int) bool { return plan.Sources[i].Path < plan.Sources[j].Path })
	// This is ordinary strict compiler analysis of the proposed byte snapshots.
	// No mismatched hash is accepted, and no executable or source is published.
	_, d := semantic.AnalyzePath(selected.Root, semantic.Options{ModuleAlias: m.Module, LayoutResolver: library.MustCatalogResolver(), SourceProvider: proposedProvider{p: p}, Context: ctx})
	if d != nil {
		return Plan{}, d
	}
	plan.ProposedImportsVerified = true
	if err := p.verifyOriginals(manifest, raw, id); err != nil {
		return Plan{}, err
	}
	plan.ID = digest(plan)
	return plan, nil
}
func (p *planner) canOwn(path string) bool {
	if immutable(path) || !within(p.selected.Directory, path) {
		return false
	}
	for _, q := range p.locked {
		if q == path {
			return false
		}
	}
	for _, r := range p.roots {
		if within(r, path) {
			return true
		}
	}
	return false
}
func (p *planner) visit(requested string, owned bool, via *ast.ImportDecl, from string) (*node, error) {
	if err := p.ctx.Err(); err != nil {
		return nil, err
	}
	path := filepath.Clean(requested)
	if mapped := p.requested[path]; mapped != "" {
		path = mapped
	}
	if n := p.nodes[path]; n != nil {
		if n.owned != owned {
			return nil, problem("E-IMPORT-OWNERSHIP", path, "one logical source is reached under conflicting owned/external responsibilities")
		}
		if n.state == 1 {
			start := 0
			for i, name := range p.stack {
				if name == path {
					start = i
					break
				}
			}
			return nil, located("E-IMPORT-CYCLE", from, "unsupported structural authoring dependency cycle: "+strings.Join(append(append([]string{}, p.stack[start:]...), path), " -> "), via.Span)
		}
		return n, nil
	}
	var raw []byte
	var identity Identity
	var err error
	if immutable(path) {
		snap, er := p.selected.Provider.ReadSource(p.ctx, path)
		err = er
		raw = snap.Bytes
		if snap.LogicalPath != "" && filepath.Clean(snap.LogicalPath) != path {
			return nil, problem("E-IMPORT-IDENTITY", path, "provider changed logical identity unexpectedly")
		}
	} else {
		raw, identity, err = safeRead(path)
	}
	if err != nil {
		return nil, problem("E-IMPORT-SOURCE", path, err.Error())
	}
	if owned {
		if err := writableIdentity(path, identity); err != nil {
			return nil, err
		}
	}
	if !utf8.Valid(raw) {
		return nil, problem("E-IMPORT-SOURCE-UTF8", path, "authoring requires valid UTF-8 source bytes; no normalization or repair is performed")
	}
	rawSHA := hash(raw)
	n := &node{path: path, raw: raw, next: raw, rawSHA: rawSHA, nextSHA: rawSHA, owned: owned, immutable: immutable(path), identity: identity, state: 1}
	p.nodes[path] = n
	p.requested[requested] = path
	p.stack = append(p.stack, path)
	f := source.File{Name: path, Text: string(raw)}
	tokens, d := lexer.ScanAll(f)
	if d != nil {
		return nil, d
	}
	parsed, d := parser.Parse(f, tokens)
	if d != nil {
		return nil, d
	}
	aliases := map[string]bool{}
	tokenCursor := 0
	for _, statement := range parsed.Statements {
		decl, ok := statement.(*ast.ImportDecl)
		if !ok {
			continue
		}
		if aliases[decl.Alias] {
			return nil, located("E-MODULE", path, "duplicate import alias "+decl.Alias, decl.Span)
		}
		aliases[decl.Alias] = true
		target, err := p.selected.Provider.ResolveImport(p.ctx, path, decl.Path)
		if err != nil {
			return nil, located("E-IMPORT-SOURCE", path, err.Error(), decl.Span)
		}
		target = filepath.Clean(target)
		childOwned := owned && decl.Mode == ast.ImportInternal && p.canOwn(target)
		if owned && decl.Mode == ast.ImportInternal && !p.canOwn(target) && !immutable(target) {
			locked := false
			for _, q := range p.locked {
				locked = locked || q == target
			}
			if !locked {
				return nil, located("E-IMPORT-OWNERSHIP", path, "internal import escapes authorized project sources: "+target, decl.Span)
			}
		}
		child, err := p.visit(target, childOwned, decl, path)
		if err != nil {
			return nil, err
		}
		offset, end := -1, -1
		for tokenCursor < len(tokens) && tokens[tokenCursor].Span.End.Offset <= decl.Span.Start.Offset {
			tokenCursor++
		}
		for tokenCursor < len(tokens) && tokens[tokenCursor].Span.Start.Offset < decl.Span.End.Offset {
			t := tokens[tokenCursor]
			tokenCursor++
			if t.Span.Start.Offset >= decl.Span.Start.Offset && t.Span.End.Offset <= decl.Span.End.Offset && t.Lexeme == decl.SHA256 && (t.Kind == token.SHA256 || len(t.Lexeme) == 64) {
				if offset != -1 {
					return nil, problem("E-IMPORT-SPAN", path, "ambiguous hash token")
				}
				offset, end = t.Span.Start.Offset, t.Span.End.Offset
			}
		}
		if offset < 0 {
			return nil, problem("E-IMPORT-SPAN", path, "missing parser-selected hash token")
		}
		n.imports = append(n.imports, edge{decl: decl, offset: offset, end: end, target: child})
	}
	p.stack = p.stack[:len(p.stack)-1]
	n.state = 2
	p.order = append(p.order, n)
	return n, nil
}

type proposedProvider struct{ p *planner }

func (s proposedProvider) ResolveImport(ctx context.Context, from, path string) (string, error) {
	return s.p.selected.Provider.ResolveImport(ctx, from, path)
}
func (s proposedProvider) ReadSource(ctx context.Context, path string) (semantic.SourceSnapshot, error) {
	n := s.p.nodes[filepath.Clean(path)]
	if n == nil {
		return semantic.SourceSnapshot{}, problem("E-IMPORT-IDENTITY", path, "compiler selected a source outside the planned graph")
	}
	return semantic.SourceSnapshot{LogicalPath: n.path, DisplayPath: n.path, Bytes: append([]byte(nil), n.next...), Origin: semantic.SourceOriginDisk}, nil
}
func (p *planner) verifyOriginals(manifest string, raw []byte, id Identity) error {
	b, i, err := safeRead(manifest)
	if err != nil {
		return err
	}
	if !bytes.Equal(b, raw) || i != id {
		return problem("E-IMPORT-CONCURRENT", manifest, "project manifest changed during planning")
	}
	for _, n := range p.order {
		if n.immutable {
			current, err := p.selected.Provider.ReadSource(p.ctx, n.path)
			if err != nil {
				return err
			}
			if !bytes.Equal(current.Bytes, n.raw) {
				return problem("E-IMPORT-CONCURRENT", n.path, "selected library source changed during planning")
			}
			continue
		}
		b, i, err := safeRead(n.path)
		if err != nil {
			return err
		}
		if !bytes.Equal(b, n.raw) || i != n.identity {
			return problem("E-IMPORT-CONCURRENT", n.path, "source changed during planning")
		}
	}
	return nil
}

// ReadPlan rejects unknown/duplicate JSON fields and never trusts source payloads
// from a plan. Apply recomputes the complete proposal from current selected bytes.
func ReadPlan(raw []byte) (Plan, error) {
	if err := uniqueJSON(raw); err != nil {
		return Plan{}, err
	}
	var p Plan
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return Plan{}, err
	}
	if p.Schema != "wbl-import-plan-v1" || p.ID != digest(p) {
		return Plan{}, problem("E-IMPORT-PLAN", "", "invalid plan schema or digest")
	}
	return p, nil
}
func uniqueJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				key, er := d.Token()
				if er != nil {
					return er
				}
				s, ok := key.(string)
				if !ok || seen[s] {
					return fmt.Errorf("duplicate/invalid JSON key %v", key)
				}
				seen[s] = true
				if er = walk(); er != nil {
					return er
				}
			}
			_, err = d.Token()
			return err
		case json.Delim('['):
			for d.More() {
				if er := walk(); er != nil {
					return er
				}
			}
			_, err = d.Token()
			return err
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON value")
		}
		return err
	}
	return nil
}

func Diagnostic(err error) any {
	if d, ok := err.(*diagnostics.Diagnostic); ok {
		return d
	}
	if e, ok := err.(*Error); ok {
		return e
	}
	return &Error{Code: "E-IMPORT-IO", Message: err.Error()}
}

// Inventory safety precedes the existing project validator. Ownership remains
// defined by the existing manifest; no additional manifest is introduced.
func sourceRoots(m project.Manifest, dir string) ([]string, error) {
	roots := []string{}
	for _, r := range m.Sources {
		q := filepath.Clean(filepath.Join(dir, r))
		if !within(dir, q) {
			return nil, problem("E-IMPORT-OWNERSHIP", q, "source roots must stay inside the project directory")
		}
		if err := safeDirectory(q); err != nil {
			return nil, err
		}
		roots = append(roots, q)
	}
	// The project validator also inventories declared source roots. Reject
	// special/symlink .wbl entries before that existing inventory can open them.
	for _, root := range roots {
		if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || filepath.Ext(path) != ".wbl" {
				return nil
			}
			info, er := entry.Info()
			if er != nil {
				return er
			}
			if !info.Mode().IsRegular() {
				return problem("E-IMPORT-PATH", path, "source inventory contains a symlink or special .wbl file")
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return roots, nil
}

func sortedAcceptanceKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
