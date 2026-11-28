package semantic

import (
	"fmt"
	"strings"

	"waferbyte/wbl/compiler-v3/ast"
	"waferbyte/wbl/compiler-v3/diagnostics"
	"waferbyte/wbl/compiler-v3/source"
)

// The compiler/SDK supports acyclic exact-hash graphs. This is a loader
// contract, not a change to WBL grammar or to the frozen specification.
// Identity checks happen before consulting this traversal state.
type importVisitState uint8

const (
	importUnvisited importVisitState = iota
	importVisiting
	importCompleted
)

type importVisit struct {
	state importVisitState
	index int
}

type importFrame struct {
	display string
	via     importEdge
}

// One entry per logical module plus the active DFS path. Normal edges use
// constant-time lookups; only an actual cycle formats its diagnostic chain.
type importTraversal struct {
	visits map[string]importVisit
	stack  []importFrame
	paths  map[string]string // provider-normalized aliases, not filesystem realpaths
}

func (g *importTraversal) logicalPath(requested string) string {
	if path := g.paths[requested]; path != "" {
		return path
	}
	return requested
}

func (g *importTraversal) registerPath(requested, logical string) {
	if requested != logical {
		if g.paths == nil {
			g.paths = make(map[string]string)
		}
		g.paths[requested] = logical
	}
}

func (g *importTraversal) begin(path, display string, via importEdge) {
	if g.visits == nil {
		g.visits = make(map[string]importVisit)
	}
	g.visits[path] = importVisit{state: importVisiting, index: len(g.stack)}
	g.stack = append(g.stack, importFrame{display: display, via: via})
}

func (g *importTraversal) complete(path string) {
	g.visits[path] = importVisit{state: importCompleted}
	g.stack[len(g.stack)-1] = importFrame{}
	g.stack = g.stack[:len(g.stack)-1]
}

func (g *importTraversal) cycle(path, file string, span source.Span) *diagnostics.Diagnostic {
	visit := g.visits[path]
	if visit.state != importVisiting {
		return nil // A completed shared dependency is not a cycle.
	}
	frames := g.stack[visit.index:]
	names := make([]string, 0, len(frames)+1)
	for _, frame := range frames {
		names = append(names, frame.display)
	}
	names = append(names, frames[0].display)
	d := &diagnostics.Diagnostic{
		Category: "E-MODULE", Code: "E-IMPORT-CYCLE", File: file, Span: span,
		Message: "unsupported import cycle: " + strings.Join(names, " -> "),
		Hint:    "the WBL 1.1 compiler/SDK supports acyclic dependencies; break the cycle and retain every exact raw-byte SHA-256 import",
	}
	for _, frame := range frames[1:] {
		if frame.via.decl != nil {
			d.Related = append(d.Related, diagnostics.RelatedLocation{File: frame.via.file, Span: frame.via.decl.Span, Message: fmt.Sprintf("imports %q", frame.via.decl.Path)})
		}
	}
	return d
}

// Store borrowed source metadata in the active path; format related messages
// only on an actual cycle, without per-module diagnostic heap allocations.
type importEdge struct {
	file string
	decl *ast.ImportDecl
}

func importLocation(file string, decl *ast.ImportDecl) importEdge {
	return importEdge{file: file, decl: decl}
}

// A provider may map several requested paths to one logical source identity.
// Deduplicate only identical authenticated snapshots; never silently overwrite
// an already registered module with different bytes under that identity.
func importIdentityDiagnostic(file string, span source.Span, path, previous, actual string) *diagnostics.Diagnostic {
	return &diagnostics.Diagnostic{
		Category: "E-MODULE", Code: "E-IMPORT-IDENTITY", File: file, Span: span,
		Message: fmt.Sprintf("conflicting source snapshots for logical module %q: previous SHA-256 %s actual %s", path, previous, actual),
		Hint:    "use one consistent source snapshot for each logical module identity; import hashes remain mandatory",
	}
}
