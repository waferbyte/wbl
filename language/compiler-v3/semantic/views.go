package semantic

import (
	"waferbyte/wbl/compiler-v3/ast"
	"waferbyte/wbl/compiler-v3/diagnostics"
	"waferbyte/wbl/compiler-v3/hir"
)

// A view is binding/composition metadata, not a variable payload type. Keep
// references addressable and explicit: no physical StructuralBind evaluation.
func (m *moduleState) lowerViewBinding(n *ast.AssignmentStmt, ctx *functionContext) (*hir.Stmt, *diagnostics.Diagnostic) {
	target, d := m.lowerExpr(n.Target, ctx)
	if d != nil {
		return nil, d
	}
	if target.Kind != "VariableRef" && target.Kind != "BindingRef" {
		return nil, diag(m.file.Name, n.Span, "a view requires its own module-variable or formal/result binding identity")
	}
	var value *hir.Expr
	if n.Value != nil {
		value, d = m.lowerExpr(n.Value, ctx)
		if d != nil {
			return nil, d
		}
		var validate func(*hir.Expr) *diagnostics.Diagnostic
		validate = func(e *hir.Expr) *diagnostics.Diagnostic {
			if e.Kind == "Binary" && e.Operator == "_" {
				if d := validate(e.Left); d != nil {
					return d
				}
				return validate(e.Right)
			}
			if e.Kind != "VariableRef" && e.Kind != "BindingRef" {
				return diag(m.file.Name, e.Span, "view operands must reference existing variables; materialize computed values explicitly before creating a view")
			}
			return nil
		}
		if d := validate(value); d != nil {
			return nil, d
		}
	}
	return &hir.Stmt{Kind: "ViewBinding", ViewSpan: n.ViewSpan, Span: n.Span, Target: target, Value: value}, nil
}

// Diagnose only provable writes in a sequential path. Binding aliases and
// calls remain subject to the runtime barrier; no speculative type inference.
func (m *moduleState) validateViewWrites(stmts []*hir.Stmt, state map[string]bool) *diagnostics.Diagnostic {
	key := func(e *hir.Expr) string {
		if e == nil {
			return ""
		}
		if e.Kind == "VariableRef" {
			return e.Kind + e.VariableID
		}
		if e.Kind == "BindingRef" {
			return e.Kind + e.Binding
		}
		return ""
	}
	clone := func() map[string]bool {
		out := map[string]bool{}
		for k, v := range state {
			out[k] = v
		}
		return out
	}
	for _, s := range stmts {
		switch s.Kind {
		case "ViewBinding":
			state[key(s.Target)] = true
		case "Assignment":
			if k := key(s.Target); k != "" && state[k] {
				return diag(m.file.Name, s.Target.Span, "a Variable View is read-only; modify its sources directly or use an explicit view binding to replace its arrangement")
			}
		case "If":
			a, b := clone(), clone()
			if d := m.validateViewWrites(s.Then, a); d != nil {
				return d
			}
			if d := m.validateViewWrites(s.Else, b); d != nil {
				return d
			}
			for k := range a {
				if b[k] {
					state[k] = true
				}
			}
		case "DoWhile":
			if d := m.validateViewWrites(s.Body, clone()); d != nil {
				return d
			}
		}
	}
	return nil
}
