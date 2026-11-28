package ir

import (
	"fmt"
	"strconv"
	"strings"

	"waferbyte/wbl/compiler-v3/hir"
	"waferbyte/wbl/compiler-v3/source"
)

type Lowerer struct {
	variables map[string]string
	functions map[string]*Function
}

func Lower(program *hir.Program) (*Program, error) {
	l := &Lowerer{
		variables: map[string]string{},
		functions: map[string]*Function{},
	}
	out := &Program{
		Kind:        "WBLCoreIR",
		RootModule:  program.RootModule,
		ModuleAlias: program.ModuleAlias,
		DescriptorLayout: DescriptorLayout{
			UnitWidth: DescriptorUnitWidthTargetDefined,
			Endian:    DescriptorEndianTargetDefined,
			Fields:    FrozenDescriptorFields(),
		},
		Representation: Representation{
			InlineSelector:         "Start Address = 0",
			InlinePayloadRule:      "Size field stores payload when Start Address is 0",
			ExternalSelector:       "Start Address != 0",
			ExternalSizeRule:       "Size field is local block byte count for external representation",
			StartAddressPrecedence: true,
			AllocatorDeferred:      true,
		},
		Invariants: ProgramInvariants{
			NoProgrammerTypes:          true,
			NoExecutableDataImmediate:  true,
			PAERRuntimeDeferred:        true,
			DisplayControllerDeferred:  true,
			TargetLoweringDeferred:     true,
			CompileTimeMetadataComment: "Storage sizes, breakup sizes, spans, block IDs, operation kinds, and branch targets are compiler metadata. Source application numeric and quoted byte data appear only as WBL data variables.",
		},
	}
	for _, module := range program.Modules {
		out.Modules = append(out.Modules, l.lowerModuleHeader(module))
	}
	for _, module := range program.Modules {
		coreModule := findModule(out, module.ID)
		if coreModule == nil {
			return nil, fmt.Errorf("internal: missing lowered module %s", module.ID)
		}
		coreModule.InitBlocks = l.lowerModuleInit(module)
		if len(coreModule.InitBlocks) > 0 {
			coreModule.Init = coreModule.InitBlocks[0]
		}
	}
	for _, module := range program.Modules {
		for _, fn := range module.GetFunctions {
			lowered := l.lowerFunction(module, fn)
			out.Functions = append(out.Functions, lowered)
			l.functions[lowered.ID] = lowered
		}
		for _, fn := range module.SetFunctions {
			lowered := l.lowerFunction(module, fn)
			out.Functions = append(out.Functions, lowered)
			l.functions[lowered.ID] = lowered
		}
	}
	l.fillTotals(out)
	return out, nil
}

func (l *Lowerer) lowerModuleHeader(module *hir.Module) *Module {
	out := &Module{
		Kind:         "Module",
		ID:           module.ID,
		Aliases:      append([]string(nil), module.Aliases...),
		Path:         module.Path,
		SourceSHA256: module.SourceSHA256,
	}
	for _, imp := range module.Imports {
		out.Imports = append(out.Imports, &Import{
			Alias:          imp.Alias,
			Mode:           imp.Mode,
			DeclaredPath:   imp.DeclaredPath,
			ResolvedPath:   imp.ResolvedPath,
			ModuleID:       imp.ModuleID,
			DeclaredSHA256: imp.DeclaredSHA256,
			ActualSHA256:   imp.ActualSHA256,
			Span:           imp.DeclarationSpan,
		})
	}
	for _, variable := range module.Variables {
		core := lowerVariable(module.ID, "", variable, "module")
		out.Variables = append(out.Variables, core)
		l.variables[variable.ID] = core.ID
	}
	for _, literal := range module.HiddenLiterals {
		id := hiddenCoreID(literal.ID)
		core := &Variable{
			Kind:                 "Variable",
			ID:                   id,
			ModuleID:             module.ID,
			VariableKind:         "hidden-literal",
			Name:                 literal.Label,
			ProgrammerVisible:    false,
			HiddenLiteralDecimal: literal.Decimal,
			ExactBytes:           literal.ExactBytes,
			HiddenLiteralBytes:   literal.Bytes,
			IsWBLDataVariable:    true,
			DisplayLinkRequired:  true,
			DescriptorFields:     FrozenDescriptorFields(),
			RepresentationNotes:  representationNotes(),
			Span:                 literal.Span,
		}
		if literal.ExactBytes {
			core.Storage = &Storage{Amount: strconv.Itoa(len(literal.Bytes)), Unit: "b"}
		}
		out.Variables = append(out.Variables, core)
		l.variables[literal.ID] = core.ID
	}
	for _, breakup := range module.Breakups {
		out.Breakups = append(out.Breakups, lowerBreakup(breakup))
	}
	return out
}

func representationNotes() map[string]string {
	return map[string]string{
		"inline":        "Start Address = 0 means Size stores payload; inline zero remains valid",
		"external":      "Start Address != 0 means Size is local block byte count",
		"dynamic":       "Size = 0 dynamic handling is meaningful only under external/dynamic representation",
		"displayLink":   "Display Link is mandatory metadata for every WBL data variable",
		"paerCoverage":  "PAER covers payload and all observable descriptor/link/display state",
		"allocatorWork": "physical allocation is deferred to runtime/target lowering",
	}
}

func lowerStorage(storage *hir.Storage) Storage {
	if storage == nil {
		return Storage{}
	}
	return Storage{Amount: storage.Amount, Unit: storage.Unit, Dynamic: storage.Unit == "__", Span: storage.Span}
}

func lowerBreakup(breakup *hir.Breakup) *Breakup {
	return &Breakup{
		Kind:    "Breakup",
		Name:    breakup.Name,
		Storage: lowerStorage(&breakup.Storage),
		Members: lowerBreakupMembers(breakup.Members),
		Span:    breakup.Span,
	}
}

func lowerBreakupMembers(members []*hir.BreakupMember) []*BreakupMember {
	out := make([]*BreakupMember, 0, len(members))
	for _, member := range members {
		out = append(out, &BreakupMember{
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

func (l *Lowerer) lowerModuleInit(module *hir.Module) []*Block {
	b := newBlockBuilder(l, module.ID, nil, false)
	b.current.Label = "module-init"
	for _, stmt := range module.Statements {
		b.lowerStmt(stmt)
	}
	if b.current.Terminator.Kind == "" {
		b.current.Terminator = Terminator{Kind: "Done"}
	}
	return b.blocks
}

func (l *Lowerer) lowerFunction(module *hir.Module, fn *hir.Function) *Function {
	out := &Function{
		Kind:       "Function",
		ID:         fn.ID,
		ModuleID:   module.ID,
		CallKind:   fn.CallKind,
		Name:       fn.Name,
		EntryBlock: blockID(fn.ID, 1),
		Epilogue:   blockID(fn.ID, 2),
		Span:       fn.Span,
	}
	bindingMap := map[string]string{}
	for i, binding := range fn.Bindings {
		id := fmt.Sprintf("%s.binding.%04d", fn.ID, i+1)
		core := &Binding{
			Kind:        "Binding",
			ID:          id,
			Name:        binding.Name,
			Input:       binding.Input,
			Return:      binding.Return,
			ParamIndex:  binding.ParamIndex,
			ResultIndex: binding.ResultIndex,
			Span:        binding.Span,
		}
		out.Bindings = append(out.Bindings, core)
		bindingMap[binding.Name] = id
		if binding.Input {
			out.InputIDs = append(out.InputIDs, id)
		}
		if binding.Return {
			out.ReturnIDs = append(out.ReturnIDs, id)
		}
	}
	for _, local := range fn.Locals {
		core := lowerVariable(module.ID, out.ID, local, "local")
		out.Locals = append(out.Locals, core)
		l.variables[local.ID] = core.ID
	}
	b := newBlockBuilder(l, module.ID, out, true)
	b.bindingIDs = bindingMap
	b.current.Operations = append(b.current.Operations, b.op("PAEREnter", "", nil))
	for _, stmt := range fn.Body {
		b.lowerStmt(stmt)
	}
	if b.current.Terminator.Kind == "" {
		b.jump(out.Epilogue)
	}
	epilogue := &Block{Kind: "Block", ID: out.Epilogue, Label: "epilogue", Span: fn.Span}
	epilogue.Operations = append(epilogue.Operations, b.opWithBlock(epilogue, "PAERExit", "", nil))
	epilogue.Operations[len(epilogue.Operations)-1].ReturnIDs = append([]string(nil), out.ReturnIDs...)
	epilogue.Terminator = Terminator{Kind: "Return"}
	out.Blocks = append(out.Blocks, b.blocks...)
	out.Blocks = append(out.Blocks, epilogue)
	return out
}

func lowerVariable(moduleID string, functionID string, variable *hir.Variable, kind string) *Variable {
	core := &Variable{
		Kind:                "Variable",
		ID:                  variable.ID,
		ModuleID:            moduleID,
		FunctionID:          functionID,
		VariableKind:        kind,
		Name:                variable.Name,
		ProgrammerVisible:   true,
		SourceName:          variable.Name,
		ExplicitStorage:     variable.ExplicitStorage,
		IsWBLDataVariable:   true,
		DisplayLinkRequired: true,
		DescriptorFields:    FrozenDescriptorFields(),
		RepresentationNotes: representationNotes(),
		Span:                variable.FirstSpan,
	}
	if variable.Storage != nil {
		storage := lowerStorage(variable.Storage)
		core.Storage = &storage
	}
	return core
}

type blockBuilder struct {
	l          *Lowerer
	moduleID   string
	fn         *Function
	paer       bool
	blockCount int
	valueCount int
	opCount    int
	current    *Block
	blocks     []*Block
	bindingIDs map[string]string
	loops      []loopTargets
}

type loopTargets struct {
	condition string
	exit      string
}

func newBlockBuilder(l *Lowerer, moduleID string, fn *Function, paer bool) *blockBuilder {
	b := &blockBuilder{l: l, moduleID: moduleID, fn: fn, paer: paer, bindingIDs: map[string]string{}}
	b.current = b.newBlock("entry", source.Span{})
	if fn != nil {
		b.blockCount = 2
	}
	return b
}

func (b *blockBuilder) newBlock(label string, span source.Span) *Block {
	b.blockCount++
	prefix := b.moduleID + ".init"
	if b.fn != nil {
		prefix = b.fn.ID
	}
	block := &Block{Kind: "Block", ID: blockID(prefix, b.blockCount), Label: label, Span: span}
	b.blocks = append(b.blocks, block)
	return block
}

func blockID(prefix string, number int) string {
	return fmt.Sprintf("%s.block.%04d", prefix, number)
}

func (b *blockBuilder) nextValue() string {
	b.valueCount++
	prefix := b.moduleID + ".init"
	if b.fn != nil {
		prefix = b.fn.ID
	}
	return fmt.Sprintf("%s.value.%06d", prefix, b.valueCount)
}

func (b *blockBuilder) nextOpID() string {
	b.opCount++
	prefix := b.moduleID + ".init"
	if b.fn != nil {
		prefix = b.fn.ID
	}
	return fmt.Sprintf("%s.op.%06d", prefix, b.opCount)
}

func (b *blockBuilder) op(kind string, result string, span *source.Span) *Operation {
	return b.opWithBlock(b.current, kind, result, span)
}

func (b *blockBuilder) opWithBlock(block *Block, kind string, result string, span *source.Span) *Operation {
	op := &Operation{ID: b.nextOpID(), Kind: kind, Result: result}
	if span != nil {
		op.Span = *span
	}
	return op
}

func (b *blockBuilder) appendOp(op *Operation) *Operation {
	b.current.Operations = append(b.current.Operations, op)
	return op
}

func (b *blockBuilder) jump(target string) {
	b.current.Terminator = Terminator{Kind: "Jump", Target: target}
}

func (b *blockBuilder) branch(cond *Reference, trueBlock string, falseBlock string) {
	b.current.Terminator = Terminator{Kind: "Branch", Condition: cond, TrueBlock: trueBlock, FalseBlock: falseBlock}
}

func (b *blockBuilder) lowerStmt(stmt *hir.Stmt) {
	if b.current.Terminator.Kind != "" {
		b.current = b.newBlock("unreachable", stmt.Span)
	}
	switch stmt.Kind {
	case "ViewBinding":
		var args []*Reference
		var collect func(*hir.Expr)
		collect = func(e *hir.Expr) {
			if e == nil {
				return
			}
			if isStructuralExpr(e) {
				collect(e.Left)
				collect(e.Right)
				return
			}
			args = append(args, b.lowerAddressable(e))
		}
		collect(stmt.Value)
		op := b.op("ViewBind", "", &stmt.Span)
		op.Target, op.Args = b.lowerTarget(stmt.Target), args
		b.appendOp(op)
	case "VariableDecl":
		if stmt.Value != nil && stmt.VariableID != "" {
			if isStructuralExpr(stmt.Value) {
				b.lowerStructural(stmt.Value, refVariable(stmt.VariableID), "")
				return
			}
			value := b.lowerExpr(stmt.Value)
			b.store(refVariable(stmt.VariableID), value, stmt.Span)
		}
	case "Assignment":
		if isStructuralExpr(stmt.Value) {
			b.lowerStructural(stmt.Value, b.lowerTarget(stmt.Target), "")
			return
		}
		if stmt.Target != nil && stmt.Target.Kind == "LayoutPathRef" {
			value := b.lowerExpr(stmt.Value)
			b.storeRegion(stmt.Target, value, stmt.Span)
			return
		}
		value := b.lowerExpr(stmt.Value)
		b.store(b.lowerTarget(stmt.Target), value, stmt.Span)
	case "If":
		b.lowerIf(stmt)
	case "DoWhile":
		b.lowerDoWhile(stmt)
	case "Continue":
		if len(b.loops) > 0 {
			b.jump(b.loops[len(b.loops)-1].condition)
		}
	case "ExitLoop":
		if len(b.loops) > 0 {
			b.jump(b.loops[len(b.loops)-1].exit)
		}
	case "GetCall", "SetCall":
		b.lowerCall(stmt.Call, stmt.Span)
	case "Completion":
		var src *Reference
		if stmt.Value != nil {
			src = b.lowerExpr(stmt.Value)
		}
		op := b.op("Completion", "", &stmt.Span)
		op.Completion = stmt.Completion
		op.Source = src
		b.appendOp(op)
		if b.fn != nil {
			b.jump(b.fn.Epilogue)
		} else {
			b.current.Terminator = Terminator{Kind: "Done"}
		}
	case "BreakupDecl":
		return
	}
}

func (b *blockBuilder) lowerIf(stmt *hir.Stmt) {
	thenBlock := b.newBlock("if.then", stmt.Span)
	elseBlock := b.newBlock("if.else", stmt.Span)
	mergeBlock := b.newBlock("if.merge", stmt.Span)
	start := b.current
	b.current = start
	b.lowerCondition(stmt.Condition, thenBlock.ID, elseBlock.ID)
	b.current = thenBlock
	for _, child := range stmt.Then {
		b.lowerStmt(child)
	}
	if b.current.Terminator.Kind == "" {
		b.jump(mergeBlock.ID)
	}
	b.current = elseBlock
	for _, child := range stmt.Else {
		b.lowerStmt(child)
	}
	if b.current.Terminator.Kind == "" {
		b.jump(mergeBlock.ID)
	}
	b.current = mergeBlock
}

func (b *blockBuilder) lowerDoWhile(stmt *hir.Stmt) {
	conditionBlock := b.newBlock("loop.condition", stmt.Span)
	bodyBlock := b.newBlock("loop.body", stmt.Span)
	exitBlock := b.newBlock("loop.exit", stmt.Span)
	b.jump(conditionBlock.ID)
	b.current = conditionBlock
	b.lowerCondition(stmt.Condition, bodyBlock.ID, exitBlock.ID)
	b.current = bodyBlock
	b.loops = append(b.loops, loopTargets{condition: conditionBlock.ID, exit: exitBlock.ID})
	for _, child := range stmt.Body {
		b.lowerStmt(child)
	}
	b.loops = b.loops[:len(b.loops)-1]
	if b.current.Terminator.Kind == "" {
		b.jump(conditionBlock.ID)
	}
	b.current = exitBlock
}

func (b *blockBuilder) lowerCondition(expr *hir.Expr, trueBlock string, falseBlock string) {
	if expr != nil && expr.Kind == "Binary" && expr.Operator == "and" {
		rightBlock := b.newBlock("and.right", expr.Span)
		b.lowerCondition(expr.Left, rightBlock.ID, falseBlock)
		b.current = rightBlock
		b.lowerCondition(expr.Right, trueBlock, falseBlock)
		return
	}
	if expr != nil && expr.Kind == "Binary" && expr.Operator == "or" {
		rightBlock := b.newBlock("or.right", expr.Span)
		b.lowerCondition(expr.Left, trueBlock, rightBlock.ID)
		b.current = rightBlock
		b.lowerCondition(expr.Right, trueBlock, falseBlock)
		return
	}
	value := b.lowerExpr(expr)
	b.branch(value, trueBlock, falseBlock)
}

func (b *blockBuilder) lowerExpr(expr *hir.Expr) *Reference {
	if expr == nil {
		return nil
	}
	switch expr.Kind {
	case "VariableRef":
		value := b.nextValue()
		op := b.op("LoadVariable", value, &expr.Span)
		op.Source = refVariable(expr.VariableID)
		b.appendOp(op)
		return refValue(value)
	case "BindingRef":
		value := b.nextValue()
		op := b.op("LoadBinding", value, &expr.Span)
		op.Source = refBinding(b.bindingIDs[expr.Binding])
		b.appendOp(op)
		return refValue(value)
	case "HiddenLiteralRef":
		value := b.nextValue()
		op := b.op("LoadVariable", value, &expr.Span)
		op.Source = refVariable(b.l.variables[expr.LiteralID])
		b.appendOp(op)
		return refValue(value)
	case "HardwareRef":
		value := b.nextValue()
		op := b.op("LoadHardware", value, &expr.Span)
		op.Source = refHardware(expr.HardwareName)
		b.appendOp(op)
		return refValue(value)
	case "Unary":
		operand := b.lowerExpr(expr.Operand)
		value := b.nextValue()
		op := b.op("Unary", value, &expr.Span)
		op.Operator = expr.Operator
		op.Operand = operand
		b.appendOp(op)
		return refValue(value)
	case "Binary":
		if isStructuralExpr(expr) {
			value := b.nextValue()
			b.lowerStructural(expr, nil, value)
			return refValue(value)
		}
		left := b.lowerExpr(expr.Left)
		right := b.lowerExpr(expr.Right)
		value := b.nextValue()
		op := b.op("Binary", value, &expr.Span)
		op.Operator = expr.Operator
		op.Left = left
		op.Right = right
		b.appendOp(op)
		return refValue(value)
	case "AT":
		address := b.lowerExpr(expr.Address)
		value := b.nextValue()
		op := b.op("AT", value, &expr.Span)
		op.Source = address
		b.appendOp(op)
		return refValue(value)
	case "AddressAT":
		valueRef := b.lowerAddressable(expr.Value)
		value := b.nextValue()
		op := b.op("AddressAT", value, &expr.Span)
		op.Source = valueRef
		b.appendOp(op)
		return refValue(value)
	case "IN":
		src := b.lowerAddressable(expr.Source)
		offset := b.lowerExpr(expr.Offset)
		length := b.lowerExpr(expr.Length)
		value := b.nextValue()
		op := b.op("IN", value, &expr.Span)
		op.Source = src
		op.Left = offset
		op.Right = length
		op.Unit = expr.Unit
		b.appendOp(op)
		return refValue(value)
	case "SizeOF":
		src := b.lowerAddressable(expr.Value)
		value := b.nextValue()
		op := b.op("SizeOF", value, &expr.Span)
		op.Source = src
		b.appendOp(op)
		return refValue(value)
	case "DirectAddress":
		address := b.lowerExpr(expr.Address)
		value := b.nextValue()
		op := b.op("DirectAddress", value, &expr.Span)
		op.Source = address
		b.appendOp(op)
		return refValue(value)
	default:
		value := b.nextValue()
		op := b.op("UnknownExpr", value, &expr.Span)
		b.appendOp(op)
		return refValue(value)
	}
}

func isStructuralExpr(expr *hir.Expr) bool {
	return expr != nil && expr.Kind == "Binary" && expr.Operator == "_"
}

// Preserve descriptor identity: ordinary lowerExpr loads/copies binary values
// and therefore must not be used for addressable structural operands. Flatten
// one syntactic chain of `_` nodes to avoid intermediate heads or growing copies.
func (b *blockBuilder) lowerStructural(expr *hir.Expr, target *Reference, result string) {
	// Reject an occupied/fixed destination before evaluating computed actuals:
	// their private storage may itself be borrowed by an existing binding.
	if target != nil {
		check := b.op("StructuralTargetCheck", "", &expr.Span)
		check.Target = target
		b.appendOp(check)
	}
	var operands []*Reference
	var collect func(*hir.Expr)
	collect = func(e *hir.Expr) {
		if isStructuralExpr(e) {
			collect(e.Left)
			collect(e.Right)
			return
		}
		if e != nil && e.Kind == "HardwareRef" {
			operands = append(operands, b.lowerExpr(e))
		} else {
			operands = append(operands, b.lowerAddressable(e))
		}
	}
	collect(expr)
	op := b.op("StructuralBind", result, &expr.Span)
	op.Target, op.Args = target, operands
	b.appendOp(op)
}

func (b *blockBuilder) lowerAddressable(expr *hir.Expr) *Reference {
	if expr == nil {
		return nil
	}
	switch expr.Kind {
	case "VariableRef":
		return refVariable(expr.VariableID)
	case "BindingRef":
		return refBinding(b.bindingIDs[expr.Binding])
	case "HiddenLiteralRef":
		return refVariable(b.l.variables[expr.LiteralID])
	case "HardwareRef":
		return refHardware(expr.HardwareName)
	default:
		return b.lowerExpr(expr)
	}
}

func (b *blockBuilder) lowerTarget(expr *hir.Expr) *Reference {
	if expr == nil {
		return nil
	}
	switch expr.Kind {
	case "VariableRef":
		return refVariable(expr.VariableID)
	case "BindingRef":
		return refBinding(b.bindingIDs[expr.Binding])
	case "HardwareRef":
		return refHardware(expr.HardwareName)
	case "DirectAddress":
		return &Reference{Kind: "direct-address", ID: b.lowerExpr(expr).ID}
	default:
		return b.lowerExpr(expr)
	}
}

func (b *blockBuilder) storeRegion(target *hir.Expr, value *Reference, span source.Span) {
	if target == nil || target.Layout == nil {
		return
	}
	dest := refVariable(target.Layout.SourceVariableID)
	offset := b.lowerExpr(target.Offset)
	length := b.lowerExpr(target.Length)
	if b.paer {
		touch := b.op("PAERTouch", "", &span)
		touch.Target = dest
		b.appendOp(touch)
	}
	op := b.op("StoreRegion", "", &span)
	op.Target = dest
	op.Source = value
	op.Left = offset
	op.Right = length
	op.Unit = target.Layout.Unit
	b.appendOp(op)
}

func (b *blockBuilder) store(target *Reference, value *Reference, span source.Span) {
	if target == nil {
		return
	}
	switch target.Kind {
	case "variable":
		if b.paer {
			touch := b.op("PAERTouch", "", &span)
			touch.Target = target
			b.appendOp(touch)
		}
		op := b.op("StoreVariable", "", &span)
		op.Target = target
		op.Source = value
		b.appendOp(op)
	case "binding":
		if b.paer {
			touch := b.op("PAERTouch", "", &span)
			touch.Target = target
			b.appendOp(touch)
		}
		op := b.op("StoreBinding", "", &span)
		op.Target = target
		op.Source = value
		b.appendOp(op)
	case "hardware":
		op := b.op("StoreHardware", "", &span)
		op.Target = target
		op.Source = value
		b.appendOp(op)
	case "direct-address":
		op := b.op("StoreDirectAddress", "", &span)
		op.Target = target
		op.Source = value
		b.appendOp(op)
	}
}

func (b *blockBuilder) lowerCall(call *hir.Call, span source.Span) {
	if call == nil {
		return
	}
	args := make([]*Reference, 0, len(call.Args))
	for _, arg := range call.Args {
		args = append(args, b.lowerCallActual(arg))
	}
	results := make([]*Reference, 0, len(call.Results))
	for _, result := range call.Results {
		results = append(results, b.lowerTarget(result))
	}
	op := b.op(callKindToOp(call.Kind), "", &span)
	op.CallKind = call.Kind
	op.CallName = call.Name
	op.Resolution = call.Resolution
	op.CalleeID = call.ResolvedFunctionID
	op.Args = args
	op.Results = results
	b.appendOp(op)
}

func (b *blockBuilder) lowerCallActual(expr *hir.Expr) *Reference {
	if expr == nil {
		return nil
	}
	switch expr.Kind {
	case "VariableRef", "BindingRef":
		return b.lowerAddressable(expr)
	default:
		// Computed arguments (including hardware reads) are values, not
		// descriptor lvalues. Keep their caller-owned materialization alive
		// across the call; ordinary variables/bindings retain alias semantics.
		return b.lowerExpr(expr)
	}
}

func callKindToOp(kind string) string {
	if kind == "set" {
		return "SetCall"
	}
	return "GetCall"
}

func refVariable(id string) *Reference {
	return &Reference{Kind: "variable", ID: id}
}

func refBinding(id string) *Reference {
	return &Reference{Kind: "binding", ID: id}
}

func refHardware(name string) *Reference {
	return &Reference{Kind: "hardware", HardwareName: name}
}

func refValue(id string) *Reference {
	return &Reference{Kind: "value", ID: id}
}

func hiddenCoreID(id string) string {
	return strings.Replace(id, ".literal.", ".hidden.", 1)
}

func findModule(program *Program, id string) *Module {
	for _, module := range program.Modules {
		if module.ID == id {
			return module
		}
	}
	return nil
}

func (l *Lowerer) fillTotals(program *Program) {
	program.Totals.Modules = len(program.Modules)
	program.Totals.Functions = len(program.Functions)
	for _, module := range program.Modules {
		program.Totals.Variables += len(module.Variables)
		for _, variable := range module.Variables {
			if variable.VariableKind == "hidden-literal" {
				program.Totals.HiddenLiterals++
			}
		}
		if len(module.InitBlocks) > 0 {
			program.Totals.Blocks += len(module.InitBlocks)
			for _, block := range module.InitBlocks {
				program.Totals.Operations += len(block.Operations)
			}
		}
	}
	for _, fn := range program.Functions {
		program.Totals.Variables += len(fn.Locals)
		program.Totals.Blocks += len(fn.Blocks)
		for _, block := range fn.Blocks {
			program.Totals.Operations += len(block.Operations)
		}
	}
}
