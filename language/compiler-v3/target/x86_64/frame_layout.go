package x86_64

import (
	"math"
	"math/big"
	"sort"

	core "waferbyte/wbl/compiler-v3/ir"
)

const (
	FrameContextSlotOffset = 8

	FrameMemoryBlockPayloadBytes = 4096
	FrameMaxStaticStorageBytes   = 16 * 1024 * 1024
)

type FunctionFrameLayout struct {
	ValueSlots        map[string]int
	ValueDisplaySlots map[string]int
	ValueExtentSlots  map[string]int
	LocalSlots        map[string]FrameLocalSlot
	FrameSize         int
}

type FrameLocalSlot struct {
	DisplayOffset  int
	DescOffsets    []int
	StorageOffsets []int
	Chunks         []uint64
	FixedBytes     uint64
	Dynamic        bool
}

func CollectFunctionFrameLayout(fn *core.Function) FunctionFrameLayout {
	ids := map[string]bool{}
	for _, block := range fn.Blocks {
		for _, op := range block.Operations {
			if op.Result != "" {
				ids[op.Result] = true
			}
		}
	}
	var sorted []string
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Strings(sorted)

	layout := FunctionFrameLayout{ValueSlots: map[string]int{}, ValueDisplaySlots: map[string]int{}, ValueExtentSlots: map[string]int{}, LocalSlots: map[string]FrameLocalSlot{}}
	offset := FrameContextSlotOffset
	for _, id := range sorted {
		offset += DescriptorSizeBytes
		layout.ValueSlots[id] = offset
	}
	callValues := CallArgumentValues(fn.Blocks)
	for _, id := range sorted {
		if callValues[id] {
			offset += DisplayRecordBytes
			layout.ValueDisplaySlots[id] = offset
		}
	}
	copyValues := ByteCopyValues(fn.Blocks)
	for _, id := range sorted {
		if copyValues[id] && !callValues[id] {
			offset += 8
			layout.ValueExtentSlots[id] = offset
		}
	}
	for _, local := range fn.Locals {
		slot := FrameLocalSlot{}
		if local.Storage != nil {
			slot.Dynamic = local.Storage.Dynamic
			if !local.Storage.Dynamic {
				slot.FixedBytes, _ = StorageBytes(*local.Storage)
				slot.Chunks = StorageChunks(slot.FixedBytes)
			}
		}
		offset += DescriptorSizeBytes
		slot.DescOffsets = append(slot.DescOffsets, offset)
		for i := 1; i < len(slot.Chunks); i++ {
			offset += DescriptorSizeBytes
			slot.DescOffsets = append(slot.DescOffsets, offset)
		}
		offset += DisplayRecordBytes
		slot.DisplayOffset = offset
		for _, chunk := range slot.Chunks {
			offset = Align16(offset)
			offset += int(chunk)
			slot.StorageOffsets = append(slot.StorageOffsets, offset)
		}
		layout.LocalSlots[local.ID] = slot
	}
	layout.FrameSize = offset
	return layout
}

// CallArgumentValues identifies private expression descriptors exposed through
// formal bindings. They require their own Display identity for the lifetime of
// the caller activation; unrelated expression temporaries remain unchanged.
func CallArgumentValues(blocks []*core.Block) map[string]bool {
	values := map[string]bool{}
	for _, block := range blocks {
		for _, op := range block.Operations {
			if op.Kind == "StructuralBind" && op.Result != "" {
				values[op.Result] = true
			}
			if op.Kind != "GetCall" && op.Kind != "SetCall" && op.Kind != "StructuralBind" {
				continue
			}
			for _, ref := range op.Args {
				if ref != nil && ref.Kind == "value" {
					values[ref.ID] = true
				}
			}
		}
	}
	return values
}

// ByteCopyValues are the only expression operations that can transport an
// exact external extent. Arithmetic still produces ordinary target words.
func ByteCopyValues(blocks []*core.Block) map[string]bool {
	values := map[string]bool{}
	for _, b := range blocks {
		for _, op := range b.Operations {
			if op.Kind == "LoadVariable" || op.Kind == "LoadBinding" {
				values[op.Result] = true
			}
		}
	}
	return values
}

func StorageBytes(storage core.Storage) (uint64, bool) {
	if storage.Dynamic {
		return 0, true
	}
	n := new(big.Int)
	if _, ok := n.SetString(storage.Amount, 10); !ok || n.Sign() < 0 || !n.IsUint64() {
		return 0, false
	}
	amount := n.Uint64()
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
		return 0, false
	}
	if amount != 0 && scale > math.MaxUint64/amount {
		return 0, false
	}
	size := amount * scale
	if size > FrameMaxStaticStorageBytes {
		return 0, false
	}
	return size, true
}

func StorageChunks(size uint64) []uint64 {
	if size == 0 {
		return nil
	}
	var chunks []uint64
	remaining := size
	for remaining > 0 {
		chunk := uint64(FrameMemoryBlockPayloadBytes)
		if remaining < chunk {
			chunk = remaining
		}
		chunks = append(chunks, chunk)
		remaining -= chunk
	}
	return chunks
}

func Align16(n int) int {
	if n%16 == 0 {
		return n
	}
	return n + 16 - n%16
}
