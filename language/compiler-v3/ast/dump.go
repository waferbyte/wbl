package ast

import (
	"encoding/json"

	"waferbyte/wbl/compiler-v3/source"
)

func DumpJSON(program *Program) ([]byte, error) {
	return json.MarshalIndent(dumpProgram(program), "", "  ")
}

func dumpProgram(program *Program) any {
	return map[string]any{
		"kind":       "Program",
		"span":       dumpSpan(program.Span),
		"statements": dumpStatements(program.Statements),
	}
}

func dumpStatements(statements []Statement) []any {
	out := make([]any, 0, len(statements))
	for _, statement := range statements {
		out = append(out, dumpStatement(statement))
	}
	return out
}

func dumpStatement(statement Statement) any {
	switch n := statement.(type) {
	case *ImportDecl:
		return map[string]any{"kind": "ImportDecl", "span": dumpSpan(n.Span), "path": n.Path, "sha256": n.SHA256, "mode": string(n.Mode), "alias": n.Alias}
	case *VariableDecl:
		return map[string]any{"kind": "VariableDecl", "span": dumpSpan(n.Span), "name": n.Name, "storage": dumpStorage(n.Storage), "initializer": dumpExprOrNil(n.Initializer)}
	case *AssignmentStmt:
		kind := "AssignmentStmt"
		if n.View {
			kind = "ViewBindingStmt"
		}
		return map[string]any{"kind": kind, "span": dumpSpan(n.Span), "target": dumpExpr(n.Target), "value": dumpExprOrNil(n.Value)}
	case *IfStmt:
		return map[string]any{"kind": "IfStmt", "span": dumpSpan(n.Span), "condition": dumpExpr(n.Condition), "then": dumpStatements(n.Then), "else": dumpStatements(n.Else)}
	case *DoWhileStmt:
		return map[string]any{"kind": "DoWhileStmt", "span": dumpSpan(n.Span), "condition": dumpExpr(n.Condition), "body": dumpStatements(n.Body)}
	case *ContinueStmt:
		return map[string]any{"kind": "ContinueStmt", "span": dumpSpan(n.Span)}
	case *ExitLoopStmt:
		return map[string]any{"kind": "ExitLoopStmt", "span": dumpSpan(n.Span)}
	case *GetFunctionDecl:
		return map[string]any{"kind": "GetFunctionDecl", "span": dumpSpan(n.Span), "name": dumpName(n.Name), "params": dumpNames(n.Params), "results": dumpNames(n.Results), "body": dumpStatements(n.Body)}
	case *SetFunctionDecl:
		return map[string]any{"kind": "SetFunctionDecl", "span": dumpSpan(n.Span), "name": dumpName(n.Name), "params": dumpNames(n.Params), "body": dumpStatements(n.Body)}
	case *GetCallStmt:
		return map[string]any{"kind": "GetCallStmt", "span": dumpSpan(n.Span), "name": dumpName(n.Name), "args": dumpExprs(n.Args), "results": dumpNames(n.Results)}
	case *SetCallStmt:
		return map[string]any{"kind": "SetCallStmt", "span": dumpSpan(n.Span), "name": dumpName(n.Name), "args": dumpExprs(n.Args)}
	case *CompletionStmt:
		return map[string]any{"kind": "CompletionStmt", "span": dumpSpan(n.Span), "completion": string(n.Kind), "value": dumpExprOrNil(n.Value)}
	case *BreakupDecl:
		return map[string]any{"kind": "BreakupDecl", "span": dumpSpan(n.Span), "name": n.Name, "storage": dumpStorage(&n.Storage), "members": dumpBreakupMembers(n.Members)}
	default:
		return map[string]any{"kind": "UnknownStatement"}
	}
}

func dumpStorage(storage *StorageSpec) any {
	if storage == nil {
		return nil
	}
	return map[string]any{"span": dumpSpan(storage.Span), "amount": storage.Amount, "unit": string(storage.Unit)}
}

func dumpName(name Name) any {
	out := map[string]any{"span": dumpSpan(name.Span), "text": name.Text}
	if name.Alias != "" {
		out["alias"] = name.Alias
	}
	return out
}

func dumpNames(names []Name) []any {
	out := make([]any, 0, len(names))
	for _, name := range names {
		out = append(out, dumpName(name))
	}
	return out
}

func dumpExprs(exprs []Expr) []any {
	out := make([]any, 0, len(exprs))
	for _, expr := range exprs {
		out = append(out, dumpExpr(expr))
	}
	return out
}

func dumpExprOrNil(expr Expr) any {
	if expr == nil {
		return nil
	}
	return dumpExpr(expr)
}

func dumpExpr(expr Expr) any {
	switch n := expr.(type) {
	case *IdentifierExpr:
		return map[string]any{"kind": "IdentifierExpr", "span": dumpSpan(n.Span), "name": n.Name}
	case *QualifiedExpr:
		return map[string]any{"kind": "QualifiedExpr", "span": dumpSpan(n.Span), "name": dumpQualifiedName(n.Name)}
	case *HardwareExpr:
		return map[string]any{"kind": "HardwareExpr", "span": dumpSpan(n.Span), "name": n.Name}
	case *DecimalLiteralExpr:
		return map[string]any{"kind": "DecimalLiteralExpr", "span": dumpSpan(n.Span), "value": n.Value}
	case *UnaryExpr:
		return map[string]any{"kind": "UnaryExpr", "span": dumpSpan(n.Span), "operator": n.Operator, "operand": dumpExpr(n.Operand)}
	case *BinaryExpr:
		return map[string]any{"kind": "BinaryExpr", "span": dumpSpan(n.Span), "operator": n.Operator, "left": dumpExpr(n.Left), "right": dumpExpr(n.Right)}
	case *ATExpr:
		return map[string]any{"kind": "ATExpr", "span": dumpSpan(n.Span), "address": dumpExpr(n.Address)}
	case *AddressATExpr:
		return map[string]any{"kind": "AddressATExpr", "span": dumpSpan(n.Span), "value": dumpExpr(n.Value)}
	case *INExpr:
		return map[string]any{"kind": "INExpr", "span": dumpSpan(n.Span), "source": dumpExpr(n.Source), "offset": dumpExpr(n.Offset), "length": dumpExpr(n.Length), "unit": n.Unit}
	case *SizeOfExpr:
		return map[string]any{"kind": "SizeOfExpr", "span": dumpSpan(n.Span), "value": dumpExpr(n.Value)}
	case *DirectAddressExpr:
		return map[string]any{"kind": "DirectAddressExpr", "span": dumpSpan(n.Span), "address": dumpExpr(n.Address)}
	case *NaturalPathExpr:
		return map[string]any{"kind": "NaturalPathExpr", "span": dumpSpan(n.Span), "segments": dumpNaturalPathSegments(n.Segments)}
	default:
		return map[string]any{"kind": "UnknownExpr"}
	}
}

func dumpQualifiedName(name QualifiedName) any {
	return map[string]any{"span": dumpSpan(name.Span), "alias": name.Alias, "member": name.Member}
}

func dumpNaturalPathSegments(segments []NaturalPathSegment) []any {
	out := make([]any, 0, len(segments))
	for _, segment := range segments {
		out = append(out, map[string]any{
			"span":     dumpSpan(segment.Span),
			"name":     segment.Name,
			"selector": dumpExprOrNil(segment.Selector),
		})
	}
	return out
}

func dumpBreakupMembers(members []*BreakupMember) []any {
	out := make([]any, 0, len(members))
	for _, member := range members {
		out = append(out, map[string]any{
			"kind":         "BreakupMember",
			"span":         dumpSpan(member.Span),
			"name":         member.Name,
			"indentColumn": member.IndentColumn,
			"rawIndent":    member.RawIndent,
			"children":     dumpBreakupMembers(member.Children),
		})
	}
	return out
}

func dumpSpan(span source.Span) any {
	return map[string]any{
		"start": dumpPosition(span.Start),
		"end":   dumpPosition(span.End),
	}
}

func dumpPosition(position source.Position) any {
	return map[string]any{"offset": position.Offset, "line": position.Line, "column": position.Column}
}
