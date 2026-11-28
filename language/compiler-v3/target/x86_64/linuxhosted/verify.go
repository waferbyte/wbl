// Package linuxhosted implements the V3 development-only x86_64-linux-hosted
// target. It consumes target-neutral Core IR and keeps Linux/NASM details out
// of the universal compiler layers.
package linuxhosted

import (
	"fmt"
	"math"
	"math/big"
	"strconv"

	core "waferbyte/wbl/compiler-v3/ir"
	"waferbyte/wbl/compiler-v3/target/x86_64"
)

const (
	TargetName             = "x86_64-linux-hosted"
	FreestandingTargetName = "x86_64-freestanding"
	UEFITargetName         = "x86_64-uefi"
)

const (
	ScratchpadBytes         = 1024 * 1024
	PAERRecordQWords        = 8
	PAERRecordBytes         = PAERRecordQWords * 8
	PAERRecordCapacity      = ScratchpadBytes / PAERRecordBytes
	PAERFrameCapacity       = 1024
	MaxStaticStorageBytes   = 16 * 1024 * 1024
	MemoryBlockPayloadBytes = 4096
	MemoryBlockCount        = 4096
	MemoryArenaBytes        = MemoryBlockPayloadBytes * MemoryBlockCount
)

const (
	ContextFrameSlotOffset = 8

	ContextMagicOffset                = 0
	ContextPAERDepthOffset            = 8
	ContextPAERRecordCountOffset      = 16
	ContextCompletionClassOffset      = 24
	ContextCompletionValueOffset      = 32
	ContextFaultIDOffset              = 40
	ContextEnvironmentOffset          = 48
	ContextEntryRBPOffset             = 56
	ContextAllocatorAllocationsOffset = 64
	ContextAllocatorFreesOffset       = 72
	ContextAllocatorLiveBlocksOffset  = 80
	ContextDisplayObserverGuardOffset = 88
	ContextFaultSiteOffset            = 96
	// Persistent lifetime ticket in previously reserved header space.
	ContextIdentityOffset         = 104
	ContextHeaderBytes            = 128
	ContextPAERFrameStackOffset   = ContextHeaderBytes
	ContextPAERRecordsOffset      = ContextPAERFrameStackOffset + PAERFrameCapacity*8
	ContextMemBlockUsedOffset     = ContextPAERRecordsOffset + PAERRecordCapacity*PAERRecordBytes
	ContextMemBlockDescsOffset    = ContextMemBlockUsedOffset + MemoryBlockCount*8
	ContextMemBlockPayloadsOffset = ContextMemBlockDescsOffset + MemoryBlockCount*x86_64.DescriptorSizeBytes
	LegacyExecutionContextBytes   = ContextMemBlockPayloadsOffset + MemoryArenaBytes
	// PAER2 private append-only context extension: no descriptor/call ABI change.
	ContextJournalCursorOffset  = LegacyExecutionContextBytes
	ContextOwnerCountOffset     = ContextJournalCursorOffset + 8
	ContextJournalPeakOffset    = ContextOwnerCountOffset + 8
	ContextRestoringOffset      = ContextJournalPeakOffset + 8
	ContextReleaseOwnerOffset   = ContextRestoringOffset + 8
	ContextJournalFramesOffset  = ContextJournalCursorOffset + 64
	ContextOwnerFramesOffset    = ContextJournalFramesOffset + PAERFrameCapacity*8
	ContextReturnCountsOffset   = ContextOwnerFramesOffset + PAERFrameCapacity*8
	ContextReturnPointersOffset = ContextReturnCountsOffset + PAERFrameCapacity*8
	ContextOwnersOffset         = ContextReturnPointersOffset + PAERFrameCapacity*8
	// Match the existing record inventory: measured ordinary1000-level GET
	// recursion needs more than8192 retained private/binding owners.
	PAEROwnerCapacity                = PAERRecordCapacity
	ContextPinsOffset                = ContextOwnersOffset + PAEROwnerCapacity*8
	ContextJournalOffset             = ContextPinsOffset + MemoryBlockCount*8
	PAERJournalBytes                 = 32 * 1024 * 1024
	ContextJournalBaseOffset         = ContextJournalCursorOffset + 40
	ContextJournalCapacityOffset     = ContextJournalCursorOffset + 48
	ContextUniqueOwnershipOffset     = ContextJournalCursorOffset + 56
	ContextNativeOffset              = ContextJournalOffset
	ContextNativeRegionsOffset       = ContextNativeOffset + 32
	NativeRegionCapacity             = 256
	ContextReturnReserveOffset       = ContextNativeRegionsOffset + NativeRegionCapacity*24
	ContextReturnReserveFramesOffset = ContextReturnReserveOffset + 8
	ContextResultFramesOffset        = ContextReturnReserveFramesOffset + PAERFrameCapacity*8
	ContextNativeStackBaseOffset     = ContextResultFramesOffset + 8
	ContextNativeStackBudgetOffset   = ContextNativeStackBaseOffset + 8
	ContextSmallJournalOffset        = ContextNativeStackBudgetOffset + 8
	SmallJournalBytes                = 64 * 1024
	ExecutionContextBytes            = ContextSmallJournalOffset + SmallJournalBytes
	ExecutionContextAlignmentBytes   = 16
)

type Diagnostic struct {
	Message string
}

func (d *Diagnostic) Error() string {
	return d.Message
}

func capabilityError(format string, args ...interface{}) error {
	return &Diagnostic{Message: fmt.Sprintf(TargetName+" V3-09: "+format, args...)}
}

func Verify(program *core.Program) error {
	if err := verifyNativeBindingAliases(program); err != nil {
		return err
	}
	if _, err := x86_64.AuthenticatedNativeEffects(); err != nil {
		return capabilityError("native effect metadata: %v", err)
	}
	if program.DescriptorLayout.UnitWidth != core.DescriptorUnitWidthTargetDefined {
		return capabilityError("Core IR descriptor width must remain target-defined")
	}
	for _, module := range program.Modules {
		for _, variable := range module.Variables {
			if variable.VariableKind == "hidden-literal" {
				if variable.ExactBytes {
					if len(variable.HiddenLiteralBytes) > x86_64.FrameMaxStaticStorageBytes {
						return capabilityError("UTF-8 literal exceeds target static storage capacity")
					}
				} else if _, err := parseU64(variable.HiddenLiteralDecimal); err != nil {
					return capabilityError("hidden literal %s decimal %q is outside V3-09 x86-64 target-word capability", variable.ID, variable.HiddenLiteralDecimal)
				}
			}
			if variable.Storage != nil {
				if _, err := storageBytes(*variable.Storage); err != nil {
					return err
				}
			}
		}
		if err := verifyBlocks(moduleBlocks(module)); err != nil {
			return err
		}
	}
	for _, fn := range program.Functions {
		for _, local := range fn.Locals {
			if local.Storage != nil {
				if _, err := storageBytes(*local.Storage); err != nil {
					return err
				}
			}
		}
		if err := verifyBlocks(fn.Blocks); err != nil {
			return err
		}
	}
	return nil
}

func moduleBlocks(module *core.Module) []*core.Block {
	if len(module.InitBlocks) > 0 {
		return module.InitBlocks
	}
	if module.Init != nil {
		return []*core.Block{module.Init}
	}
	return nil
}

func verifyBlocks(blocks []*core.Block) error {
	values := map[string]bool{}
	for _, block := range blocks {
		for _, op := range block.Operations {
			if op.Result != "" {
				values[op.Result] = true
			}
		}
	}
	for _, block := range blocks {
		if err := verifyBlock(block, values); err != nil {
			return err
		}
	}
	return nil
}

func verifyBlock(block *core.Block, values map[string]bool) error {
	for _, op := range block.Operations {
		switch op.Kind {
		case "ViewBind":
			if len(op.Args) > viewMaximumReferences {
				return capabilityError("view binding exceeds x86-64 reference budget of %d", viewMaximumReferences)
			}
		case "LoadHardware":
			if err := verifyHardwareReference(op.Source, false); err != nil {
				return err
			}
		case "StoreHardware":
			if err := verifyHardwareReference(op.Target, true); err != nil {
				return err
			}
		case "DirectAddress", "StoreDirectAddress":
			if op.Kind == "StoreDirectAddress" && op.Target == nil {
				return capabilityError("direct-address store is missing target address")
			}
		case "IN", "StoreRegion":
			if op.Unit != "b" {
				return capabilityError("%s unit %q is reserved for future profile/library policy; V3-09 lowers byte-unit regions", op.Kind, op.Unit)
			}
		case "GetCall", "SetCall":
			if op.Resolution != "same-module" {
				return capabilityError("unresolved external call %q cannot be linked by hosted development target", op.CallName)
			}
			for _, ref := range op.Args {
				if ref != nil && ref.Kind == "value" && values[ref.ID] {
					continue
				}
				if ref == nil || (ref.Kind != "variable" && ref.Kind != "binding") {
					return capabilityError("call %q requires descriptor-backed variable/binding or defined value arguments", op.CallName)
				}
			}
			for _, ref := range op.Results {
				if ref == nil || (ref.Kind != "variable" && ref.Kind != "binding") {
					return capabilityError("call %q requires variable/binding result destinations", op.CallName)
				}
			}
		case "UnknownExpr":
			return capabilityError("unknown Core IR expression cannot be lowered")
		}
	}
	return nil
}

func verifyHardwareReference(ref *core.Reference, write bool) error {
	if ref == nil || ref.Kind != "hardware" {
		return capabilityError("hardware operation is missing hardware reference")
	}
	reg, ok := x86_64.LookupRegister(ref.HardwareName)
	if !ok {
		return capabilityError("unknown x86-64 hardware name %q", ref.HardwareName)
	}
	if write && !reg.CanWrite {
		return capabilityError("x86-64 hardware name %q is reserved by the WBL x86-64 ABI for stack/frame execution", ref.HardwareName)
	}
	return nil
}

func parseU64(text string) (uint64, error) {
	n := new(big.Int)
	if _, ok := n.SetString(text, 10); !ok || n.Sign() < 0 {
		return 0, fmt.Errorf("invalid decimal %q", text)
	}
	if !n.IsUint64() {
		return 0, fmt.Errorf("too large")
	}
	return n.Uint64(), nil
}

func storageBytes(storage core.Storage) (uint64, error) {
	if storage.Dynamic {
		return 0, nil
	}
	amount, err := parseU64(storage.Amount)
	if err != nil {
		return 0, capabilityError("storage amount %q is outside V3-09 capability", storage.Amount)
	}
	var scale uint64
	switch storage.Unit {
	case "b":
		scale = 1
	case "kb":
		scale = 1024
	case "mb":
		scale = 1024 * 1024
	case "gb":
		scale = 1024 * 1024 * 1024
	default:
		return 0, capabilityError("unsupported storage unit %q", storage.Unit)
	}
	if amount != 0 && scale > math.MaxUint64/amount {
		return 0, capabilityError("storage request %s%s overflows target storage calculation", storage.Amount, storage.Unit)
	}
	size := amount * scale
	if size > MaxStaticStorageBytes {
		return 0, capabilityError("storage request %s%s exceeds V3-09 x86 static storage cap of %d bytes", storage.Amount, storage.Unit, MaxStaticStorageBytes)
	}
	return size, nil
}

func decimalU64(text string) string {
	value, err := parseU64(text)
	if err != nil {
		return "0"
	}
	return strconv.FormatUint(value, 10)
}

// Bare-metal callers supply the bounded journal tail because there is no
// external allocator. Hosted/UEFI contexts acquire it lazily via their profile.
func (g *generator) executionContextBytes() int {
	bytes := g.baseContextBytes()
	if g.instance != nil {
		bytes += g.instance.bytes
	}
	return bytes
}
