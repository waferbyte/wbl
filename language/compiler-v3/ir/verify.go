package ir

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

func Verify(program *Program) error {
	v := &verifier{
		ids:       map[string]string{},
		variables: map[string]*Variable{},
		functions: map[string]*Function{},
		blocks:    map[string]*Block{},
	}
	return v.verify(program)
}

type verifier struct {
	ids       map[string]string
	variables map[string]*Variable
	functions map[string]*Function
	blocks    map[string]*Block
}

func (v *verifier) verify(program *Program) error {
	if !sameStrings(program.DescriptorLayout.Fields, FrozenDescriptorFields()) {
		return fmt.Errorf("descriptor fields must be frozen order Start, Size, Left, Right, Display")
	}
	if program.DescriptorLayout.UnitWidth != DescriptorUnitWidthTargetDefined {
		return fmt.Errorf("descriptor unit width must remain TARGET_DEFINED")
	}
	if program.DescriptorLayout.Endian != DescriptorEndianTargetDefined {
		return fmt.Errorf("descriptor endian must remain TARGET_DEFINED")
	}
	if !program.Invariants.NoExecutableDataImmediate {
		return fmt.Errorf("program must prohibit executable source-data immediates")
	}
	for _, module := range program.Modules {
		if err := v.claim(module.ID, "module"); err != nil {
			return err
		}
		for _, variable := range module.Variables {
			if err := v.verifyVariable(variable); err != nil {
				return err
			}
		}
		for _, block := range moduleBlocks(module) {
			if err := v.claim(block.ID, "block"); err != nil {
				return err
			}
			v.blocks[block.ID] = block
		}
	}
	for _, fn := range program.Functions {
		if err := v.claim(fn.ID, "function"); err != nil {
			return err
		}
		v.functions[fn.ID] = fn
		for _, local := range fn.Locals {
			if local.FunctionID != fn.ID {
				return fmt.Errorf("local variable %s belongs to function %s, want %s", local.ID, local.FunctionID, fn.ID)
			}
			if err := v.verifyVariable(local); err != nil {
				return err
			}
		}
		for _, binding := range fn.Bindings {
			if err := v.claim(binding.ID, "binding"); err != nil {
				return err
			}
		}
		for _, block := range fn.Blocks {
			if err := v.claim(block.ID, "block"); err != nil {
				return err
			}
			v.blocks[block.ID] = block
		}
	}
	for _, module := range program.Modules {
		for _, block := range moduleBlocks(module) {
			if err := v.verifyBlock(block, nil); err != nil {
				return err
			}
		}
	}
	for _, fn := range program.Functions {
		if err := v.verifyFunction(fn); err != nil {
			return err
		}
	}
	return nil
}

func moduleBlocks(module *Module) []*Block {
	if len(module.InitBlocks) > 0 {
		return module.InitBlocks
	}
	if module.Init != nil {
		return []*Block{module.Init}
	}
	return nil
}

func (v *verifier) verifyVariable(variable *Variable) error {
	if err := v.claim(variable.ID, "variable"); err != nil {
		return err
	}
	v.variables[variable.ID] = variable
	if !variable.IsWBLDataVariable {
		return fmt.Errorf("variable %s is not marked as WBL data variable", variable.ID)
	}
	if !sameStrings(variable.DescriptorFields, FrozenDescriptorFields()) {
		return fmt.Errorf("variable %s has invalid descriptor field order", variable.ID)
	}
	if !variable.DisplayLinkRequired {
		return fmt.Errorf("variable %s missing Display Link requirement", variable.ID)
	}
	if variable.VariableKind == "hidden-literal" && !variable.ExactBytes && variable.HiddenLiteralDecimal == "" {
		return fmt.Errorf("hidden literal variable %s missing decimal data payload", variable.ID)
	}
	if variable.ExactBytes {
		if variable.VariableKind != "hidden-literal" || variable.HiddenLiteralDecimal != "" || !utf8.ValidString(variable.HiddenLiteralBytes) {
			return fmt.Errorf("invalid exact-byte literal payload for %s", variable.ID)
		}
		if variable.Storage == nil || variable.Storage.Dynamic || variable.Storage.Unit != "b" || variable.Storage.Amount != strconv.Itoa(len(variable.HiddenLiteralBytes)) {
			return fmt.Errorf("exact-byte literal %s has inconsistent storage extent", variable.ID)
		}
	}
	return nil
}

func (v *verifier) verifyFunction(fn *Function) error {
	if len(fn.Blocks) == 0 {
		return fmt.Errorf("function %s has no blocks", fn.ID)
	}
	if fn.Blocks[0].ID != fn.EntryBlock {
		return fmt.Errorf("function %s first block is not entry block", fn.ID)
	}
	if len(fn.Blocks[0].Operations) == 0 || fn.Blocks[0].Operations[0].Kind != "PAEREnter" {
		return fmt.Errorf("function %s missing PAEREnter", fn.ID)
	}
	bindings := map[string]*Binding{}
	for _, binding := range fn.Bindings {
		bindings[binding.ID] = binding
	}
	for _, id := range fn.ReturnIDs {
		if _, ok := bindings[id]; !ok {
			return fmt.Errorf("function %s PAERExit return binding %s is invalid", fn.ID, id)
		}
	}
	for _, block := range fn.Blocks {
		if err := v.verifyBlock(block, fn); err != nil {
			return err
		}
		if block.Terminator.Kind == "Return" && !blockHasPAERExit(block) {
			return fmt.Errorf("function %s block %s returns without PAERExit", fn.ID, block.ID)
		}
	}
	return nil
}

func (v *verifier) verifyBlock(block *Block, fn *Function) error {
	if block.Terminator.Kind == "" {
		return fmt.Errorf("block %s has no terminator", block.ID)
	}
	for i, op := range block.Operations {
		if err := v.claim(op.ID, "operation"); err != nil {
			return err
		}
		if isTerminatorKind(op.Kind) {
			return fmt.Errorf("block %s encodes terminator %s as operation", block.ID, op.Kind)
		}
		if op.ForbiddenApplicationImmediate != "" {
			return fmt.Errorf("operation %s contains forbidden executable application immediate", op.ID)
		}
		if err := v.verifyOperation(op, fn, block, i); err != nil {
			return err
		}
	}
	switch block.Terminator.Kind {
	case "Jump":
		if _, ok := v.blocks[block.Terminator.Target]; !ok {
			return fmt.Errorf("block %s jumps to missing block %s", block.ID, block.Terminator.Target)
		}
	case "Branch":
		if block.Terminator.Condition == nil {
			return fmt.Errorf("block %s branch missing condition", block.ID)
		}
		if _, ok := v.blocks[block.Terminator.TrueBlock]; !ok {
			return fmt.Errorf("block %s branches to missing true block %s", block.ID, block.Terminator.TrueBlock)
		}
		if _, ok := v.blocks[block.Terminator.FalseBlock]; !ok {
			return fmt.Errorf("block %s branches to missing false block %s", block.ID, block.Terminator.FalseBlock)
		}
	case "Return", "Done":
		return nil
	default:
		return fmt.Errorf("block %s has invalid terminator %q", block.ID, block.Terminator.Kind)
	}
	return nil
}

func (v *verifier) verifyOperation(op *Operation, fn *Function, block *Block, index int) error {
	for _, ref := range []*Reference{op.Target, op.Source, op.Left, op.Right, op.Operand} {
		if err := v.verifyReference(ref, fn); err != nil {
			return fmt.Errorf("operation %s: %w", op.ID, err)
		}
	}
	for _, ref := range op.Args {
		if err := v.verifyReference(ref, fn); err != nil {
			return fmt.Errorf("operation %s: %w", op.ID, err)
		}
	}
	for _, ref := range op.Results {
		if err := v.verifyReference(ref, fn); err != nil {
			return fmt.Errorf("operation %s: %w", op.ID, err)
		}
	}
	switch op.Kind {
	case "ViewBind":
		if op.Target == nil || (op.Target.Kind != "variable" && op.Target.Kind != "binding") {
			return fmt.Errorf("ViewBind %s requires an independent variable/binding identity", op.ID)
		}
		for _, ref := range op.Args {
			if ref == nil || (ref.Kind != "variable" && ref.Kind != "binding") {
				return fmt.Errorf("ViewBind %s requires existing variable identities", op.ID)
			}
		}
	case "StructuralTargetCheck":
		if op.Target == nil || (op.Target.Kind != "variable" && op.Target.Kind != "binding") {
			return fmt.Errorf("StructuralTargetCheck %s requires a variable/binding head", op.ID)
		}
	case "StructuralBind":
		if len(op.Args) < 2 || (op.Target == nil && op.Result == "") {
			return fmt.Errorf("StructuralBind %s requires a head and at least two operands", op.ID)
		}
		if op.Target != nil && op.Target.Kind != "variable" && op.Target.Kind != "binding" {
			return fmt.Errorf("StructuralBind %s requires a variable/binding head destination", op.ID)
		}
		for _, operand := range op.Args {
			if operand == nil || (operand.Kind != "variable" && operand.Kind != "binding" && operand.Kind != "value") {
				return fmt.Errorf("StructuralBind %s requires descriptor-backed operands", op.ID)
			}
		}
	case "LoadVariable":
		if op.Source == nil || op.Source.Kind != "variable" {
			return fmt.Errorf("LoadVariable %s missing variable source", op.ID)
		}
	case "StoreVariable", "StoreBinding", "StoreRegion":
		if fn != nil {
			if index == 0 || block.Operations[index-1].Kind != "PAERTouch" || !sameReference(block.Operations[index-1].Target, op.Target) {
				return fmt.Errorf("%s %s missing immediately preceding PAERTouch", op.Kind, op.ID)
			}
		}
		if op.Kind == "StoreRegion" {
			if op.Target == nil || op.Target.Kind != "variable" {
				return fmt.Errorf("StoreRegion %s missing variable target", op.ID)
			}
			if op.Source == nil || op.Left == nil || op.Right == nil {
				return fmt.Errorf("StoreRegion %s missing source, offset, or length", op.ID)
			}
			if op.Unit != "b" {
				return fmt.Errorf("StoreRegion %s only supports byte unit in Core IR V3-08", op.ID)
			}
		}
	case "GetCall", "SetCall":
		if op.Resolution == "same-module" {
			target := v.functions[op.CalleeID]
			if target == nil {
				return fmt.Errorf("resolved call %s references missing function %s", op.ID, op.CalleeID)
			}
			if len(op.Args) != len(target.InputIDs) {
				return fmt.Errorf("resolved call %s arg count mismatch", op.ID)
			}
			if op.Kind == "GetCall" && len(op.Results) != len(target.ReturnIDs) {
				return fmt.Errorf("resolved get call %s result count mismatch", op.ID)
			}
			if op.Kind == "SetCall" && len(op.Results) != 0 {
				return fmt.Errorf("resolved set call %s unexpectedly has results", op.ID)
			}
		}
	case "PAERExit":
		if fn == nil {
			return fmt.Errorf("PAERExit %s is outside function", op.ID)
		}
		bindings := map[string]bool{}
		for _, binding := range fn.Bindings {
			bindings[binding.ID] = true
		}
		for _, id := range op.ReturnIDs {
			if !bindings[id] {
				return fmt.Errorf("PAERExit %s references invalid return binding %s", op.ID, id)
			}
		}
	}
	return nil
}

func (v *verifier) verifyReference(ref *Reference, fn *Function) error {
	if ref == nil {
		return nil
	}
	switch ref.Kind {
	case "variable":
		if _, ok := v.variables[ref.ID]; !ok {
			return fmt.Errorf("missing variable %s", ref.ID)
		}
	case "binding":
		if fn == nil {
			return fmt.Errorf("binding %s used outside function", ref.ID)
		}
		for _, binding := range fn.Bindings {
			if binding.ID == ref.ID {
				return nil
			}
		}
		return fmt.Errorf("missing binding %s", ref.ID)
	case "value", "hardware", "direct-address":
		return nil
	default:
		return fmt.Errorf("invalid reference kind %q", ref.Kind)
	}
	return nil
}

func (v *verifier) claim(id string, kind string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("%s has empty stable ID", kind)
	}
	if previous, ok := v.ids[id]; ok {
		return fmt.Errorf("duplicate stable ID %s used by %s and %s", id, previous, kind)
	}
	v.ids[id] = kind
	return nil
}

func sameStrings(a []string, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func isTerminatorKind(kind string) bool {
	return kind == "Jump" || kind == "Branch" || kind == "Return" || kind == "Done"
}

func blockHasPAERExit(block *Block) bool {
	for _, op := range block.Operations {
		if op.Kind == "PAERExit" {
			return true
		}
	}
	return false
}

func sameReference(a *Reference, b *Reference) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Kind == b.Kind && a.ID == b.ID && a.HardwareName == b.HardwareName
}
