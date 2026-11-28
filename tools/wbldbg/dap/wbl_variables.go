package dap

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path"
	"strconv"
	"strings"

	"waferbyte/sdk/developer-tools/wbldbg/gdbmi"
	"waferbyte/sdk/developer-tools/wbldbg/introspection"
	"waferbyte/sdk/developer-tools/wbldbg/sourcemap"
)

const (
	descriptorBytes    = 40
	displayRecordBytes = 56
	maxRegistryRecords = 1_000_000
	maxLinkedBlocks    = 1_000_000
	previewBytes       = 16
)

type wblDescriptor struct {
	Start   uint64
	Size    uint64
	Left    uint64
	Right   uint64
	Display uint64
}

type displayRecord struct {
	Address     uint64
	Descriptor  uint64
	VariableID  uint64
	ModuleID    uint64
	NamePointer uint64
	Flags       uint64
	Generation  uint64
	FixedSize   uint64
}

func (s *Session) wblScopes(ctx context.Context, frame frameRef) ([]map[string]any, error) {
	if s.debugInfo == nil || s.sourceMap == nil {
		return []map[string]any{}, nil
	}
	r, fn, ok := s.frameFunction(ctx, frame)
	if !ok {
		return []map[string]any{}, nil
	}
	_ = r
	scope := func(name, kind string, expensive bool) map[string]any {
		id := s.newScope(scopeRef{Generation: s.generation, Kind: kind, ThreadID: frame.ThreadID, FrameLevel: frame.Level, FrameRBP: frame.FrameRBP, ModuleID: fn.ModuleID, FunctionID: fn.ID})
		return map[string]any{"name": name, "variablesReference": id, "expensive": expensive}
	}
	return []map[string]any{
		scope("Inputs", "wbl-inputs", false),
		scope("Results", "wbl-results", false),
		scope("Locals", "wbl-locals", false),
		scope("Module Variables", "wbl-module", false),
		scope("Environment", "wbl-environment", true),
		scope("Hidden Values", "wbl-hidden", true),
	}, nil
}

func (s *Session) wblVariables(ctx context.Context, ref scopeRef) ([]map[string]any, error) {
	switch ref.Kind {
	case "wbl-inputs", "wbl-results", "wbl-locals":
		return s.bindingVariables(ctx, ref)
	case "wbl-module", "wbl-environment", "wbl-hidden":
		return s.staticVariableScope(ctx, ref)
	case "wblvar":
		return s.variableChildren(ctx, ref)
	default:
		return []map[string]any{}, nil
	}
}

func (s *Session) bindingVariables(ctx context.Context, ref scopeRef) ([]map[string]any, error) {
	fn, ok := s.functionByID(ref.FunctionID)
	if !ok {
		return []map[string]any{}, nil
	}
	rbp := ref.FrameRBP
	if rbp == 0 {
		var err error
		rbp, err = s.frameBase(ctx, ref.ThreadID, ref.FrameLevel)
		if err != nil {
			return nil, err
		}
	}
	out := make([]map[string]any, 0)
	for _, binding := range s.debugInfo.BindingsFor(fn) {
		if ref.Kind == "wbl-inputs" && binding.Flags&introspection.BindingFlagInput == 0 {
			continue
		}
		if ref.Kind == "wbl-results" && binding.Flags&introspection.BindingFlagResult == 0 {
			continue
		}
		if ref.Kind == "wbl-locals" && binding.Flags&introspection.BindingFlagLocal == 0 {
			continue
		}
		descAddr, err := s.bindingDescriptorAddress(ctx, rbp, binding)
		if err != nil {
			continue
		}
		item, err := s.variableItem(ctx, s.debugInfo.String(binding.NameString), descAddr, 0, binding.ID)
		if err != nil {
			item = map[string]any{"name": s.debugInfo.String(binding.NameString), "value": err.Error(), "variablesReference": 0}
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *Session) bindingDescriptorAddress(ctx context.Context, rbp uint64, binding introspection.BindingRecord) (uint64, error) {
	slot := uint64(int64(rbp) + int64(binding.FrameOffset))
	if binding.Flags&introspection.BindingFlagLocal != 0 {
		return slot, nil
	}
	raw, err := s.readRawMemory(ctx, slot, 8)
	if err != nil || len(raw) < 8 {
		return 0, fmt.Errorf("WBL binding descriptor slot unreadable")
	}
	return binary.LittleEndian.Uint64(raw), nil
}

func (s *Session) staticVariableScope(ctx context.Context, ref scopeRef) ([]map[string]any, error) {
	registry, err := s.displayRegistryForFrame(ctx, frameRef{ThreadID: ref.ThreadID, Level: ref.FrameLevel, FrameRBP: ref.FrameRBP})
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0)
	for _, variable := range s.debugInfo.Variables {
		if ref.Kind == "wbl-module" {
			if variable.ModuleID != ref.ModuleID || variable.Flags&introspection.VariableFlagSourceVisible == 0 || variable.Flags&(introspection.VariableFlagHidden|introspection.VariableFlagEnvironment) != 0 {
				continue
			}
		}
		if ref.Kind == "wbl-environment" && variable.Flags&introspection.VariableFlagEnvironment == 0 {
			continue
		}
		if ref.Kind == "wbl-hidden" && (variable.ModuleID != ref.ModuleID || variable.Flags&introspection.VariableFlagHidden == 0) {
			continue
		}
		display, ok := registry[uint64(variable.DisplayID)]
		if !ok || display.Descriptor == 0 {
			continue
		}
		item, err := s.variableItem(ctx, s.debugInfo.String(variable.NameString), display.Descriptor, display.Address, variable.ID)
		if err != nil {
			item = map[string]any{"name": s.debugInfo.String(variable.NameString), "value": err.Error(), "variablesReference": 0}
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *Session) variableItem(ctx context.Context, name string, descAddr uint64, displayAddr uint64, variableID uint64) (map[string]any, error) {
	desc, err := s.readDescriptor(ctx, descAddr)
	if err != nil {
		return nil, err
	}
	if displayAddr == 0 {
		displayAddr = desc.Display
	}
	var display displayRecord
	if displayAddr != 0 {
		display, _ = s.readDisplayRecord(ctx, displayAddr)
	}
	size, blocks, err := s.logicalSize(ctx, desc)
	if err != nil {
		return nil, err
	}
	previewCount := int(size)
	if previewCount > previewBytes {
		previewCount = previewBytes
	}
	preview, _ := s.logicalBytes(ctx, desc, 0, previewCount)
	refID := s.newScope(scopeRef{Generation: s.generation, Kind: "wblvar", DescriptorAddr: descAddr, DisplayAddr: displayAddr, Name: name, VariableID: variableID})
	return map[string]any{
		"name":               name,
		"value":              variableSummary(desc, display, size, blocks, preview),
		"type":               "WBL binary",
		"variablesReference": refID,
		"memoryReference":    fmt.Sprintf("wblvar:%d:%d", s.generation, refID),
	}, nil
}

func (s *Session) variableChildren(ctx context.Context, ref scopeRef) ([]map[string]any, error) {
	desc, err := s.readDescriptor(ctx, ref.DescriptorAddr)
	if err != nil {
		return nil, err
	}
	children := []map[string]any{
		{"name": "Start Address", "value": gdbmi.HexAddress(desc.Start), "variablesReference": 0, "memoryReference": gdbmi.HexAddress(desc.Start)},
		{"name": "Size", "value": gdbmi.HexAddress(desc.Size), "variablesReference": 0},
		{"name": "Left Link", "value": gdbmi.HexAddress(desc.Left), "variablesReference": 0, "memoryReference": gdbmi.HexAddress(desc.Left)},
		{"name": "Right Link", "value": gdbmi.HexAddress(desc.Right), "variablesReference": 0, "memoryReference": gdbmi.HexAddress(desc.Right)},
		{"name": "Display Link", "value": gdbmi.HexAddress(desc.Display), "variablesReference": 0, "memoryReference": gdbmi.HexAddress(desc.Display)},
	}
	if ref.DisplayAddr != 0 {
		if display, err := s.readDisplayRecord(ctx, ref.DisplayAddr); err == nil {
			children = append(children,
				map[string]any{"name": "Display Generation", "value": strconv.FormatUint(display.Generation, 10), "variablesReference": 0},
				map[string]any{"name": "Display Variable ID", "value": strconv.FormatUint(display.VariableID, 10), "variablesReference": 0},
			)
		}
	}
	viewFields, e := s.viewChildren(ctx, desc)
	if e != nil {
		return nil, e
	}
	children = append(children, viewFields...)
	return children, nil
}

func (s *Session) readWBLMemory(ctx context.Context, memoryReference string, offset int64, count int) (any, error) {
	parts := strings.Split(memoryReference, ":")
	if len(parts) != 3 || parts[0] != "wblvar" {
		return nil, fmt.Errorf("malformed WBL memory reference")
	}
	gen, err := strconv.Atoi(parts[1])
	if err != nil || gen != s.generation {
		return nil, fmt.Errorf("stale WBL memory reference")
	}
	id, err := strconv.Atoi(parts[2])
	if err != nil {
		return nil, fmt.Errorf("malformed WBL memory reference")
	}
	ref, ok := s.scopeIDs[id]
	if !ok || ref.Kind != "wblvar" || ref.Generation != s.generation {
		return nil, fmt.Errorf("unknown WBL memory reference")
	}
	if offset < 0 {
		return nil, fmt.Errorf("negative WBL memory offset")
	}
	desc, err := s.readDescriptor(ctx, ref.DescriptorAddr)
	if err != nil {
		return nil, err
	}
	raw, err := s.logicalBytes(ctx, desc, uint64(offset), count)
	if err != nil {
		return nil, err
	}
	return map[string]any{"address": memoryReference, "data": base64.StdEncoding.EncodeToString(raw), "unreadableBytes": max(0, count-len(raw))}, nil
}

func (s *Session) evaluateWBL(ctx context.Context, expression string, frameID int) (map[string]any, bool, error) {
	if s.debugInfo == nil {
		return nil, false, nil
	}
	frame := frameRef{Generation: s.generation, ThreadID: s.lastThreadOrOne(), Level: 0}
	if frameID != 0 {
		got, ok := s.frameIDs[frameID]
		if !ok || got.Generation != s.generation {
			return nil, true, fmt.Errorf("stale or unknown frameId")
		}
		frame = got
	}
	_, fn, ok := s.frameFunction(ctx, frame)
	if !ok {
		return nil, false, nil
	}
	name := strings.TrimSpace(expression)
	qualifier := ""
	if before, after, ok := strings.Cut(name, "."); ok {
		qualifier = strings.TrimSpace(before)
		name = strings.TrimSpace(after)
	}
	for _, binding := range s.debugInfo.BindingsFor(fn) {
		if qualifier != "" {
			continue
		}
		if s.debugInfo.String(binding.NameString) != name {
			continue
		}
		rbp, err := s.frameBase(ctx, frame.ThreadID, frame.Level)
		if err != nil {
			return nil, true, err
		}
		descAddr, err := s.bindingDescriptorAddress(ctx, rbp, binding)
		if err != nil {
			return nil, true, fmt.Errorf("WBL binding %s descriptor slot unreadable", name)
		}
		item, err := s.variableItem(ctx, name, descAddr, 0, binding.ID)
		if err != nil {
			return nil, true, err
		}
		return map[string]any{"result": item["value"], "variablesReference": item["variablesReference"], "memoryReference": item["memoryReference"]}, true, nil
	}
	registry, err := s.displayRegistryForFrame(ctx, frame)
	if err != nil {
		return nil, true, err
	}
	for _, variable := range s.debugInfo.Variables {
		if qualifier == "" && variable.ModuleID != fn.ModuleID {
			continue
		}
		if qualifier != "" && !s.moduleMatches(variable.ModuleID, qualifier) {
			continue
		}
		if s.debugInfo.String(variable.NameString) != name && s.debugInfo.String(variable.SourceNameString) != name {
			continue
		}
		display, ok := registry[uint64(variable.DisplayID)]
		if !ok {
			return nil, true, fmt.Errorf("WBL variable %s has no live Display Registry record", name)
		}
		item, err := s.variableItem(ctx, name, display.Descriptor, display.Address, variable.ID)
		if err != nil {
			return nil, true, err
		}
		return map[string]any{"result": item["value"], "variablesReference": item["variablesReference"], "memoryReference": item["memoryReference"]}, true, nil
	}
	return nil, false, nil
}

func (s *Session) moduleMatches(moduleID uint64, qualifier string) bool {
	if s.debugInfo == nil || qualifier == "" {
		return false
	}
	for _, module := range s.debugInfo.Modules {
		if module.ID != moduleID {
			continue
		}
		moduleName := s.debugInfo.String(module.ModuleIDString)
		sourcePath := s.debugInfo.String(module.SourcePathString)
		base := path.Base(sourcePath)
		baseNoExt := strings.TrimSuffix(base, path.Ext(base))
		return qualifier == moduleName || qualifier == sourcePath || qualifier == base || qualifier == baseNoExt
	}
	return false
}

func (s *Session) frameFunction(ctx context.Context, frame frameRef) (sourcemap.Range, introspection.FunctionRecord, bool) {
	if s.sourceMap == nil || s.debugInfo == nil {
		return sourcemap.Range{}, introspection.FunctionRecord{}, false
	}
	if frame.RuntimePC != 0 && frame.SyntheticRange.Size != 0 {
		if fn, ok := s.debugInfo.FunctionByCoreID(frame.SyntheticRange.FunctionID); ok {
			return frame.SyntheticRange, fn, true
		}
	}
	if frame.ThreadID != 0 {
		_, _ = s.gdb.Command(ctx, "-thread-select "+strconv.Itoa(frame.ThreadID))
	}
	rec, err := s.gdbCommandStopped(ctx, fmt.Sprintf("-stack-list-frames %d %d", frame.Level, frame.Level))
	if err != nil {
		return sourcemap.Range{}, introspection.FunctionRecord{}, false
	}
	if stack, ok := rec.Result("stack"); ok {
		for _, item := range stack.Elements() {
			fv := item
			if one, ok := item.Field("frame"); ok {
				fv = one
			}
			if addrText, ok := fv.FieldString("addr"); ok {
				if addr, err := strconv.ParseUint(addrText, 0, 64); err == nil {
					if s.mapper != nil && s.mapper.Active() {
						r, ok := s.mapper.RuntimeToSource(addr)
						if !ok {
							continue
						}
						if fn, ok := s.debugInfo.FunctionByCoreID(r.FunctionID); ok {
							return r, fn, true
						}
					}
				}
			}
		}
	}
	return sourcemap.Range{}, introspection.FunctionRecord{}, false
}

func (s *Session) functionByID(id uint64) (introspection.FunctionRecord, bool) {
	if s.debugInfo == nil {
		return introspection.FunctionRecord{}, false
	}
	for _, fn := range s.debugInfo.Functions {
		if fn.ID == id {
			return fn, true
		}
	}
	return introspection.FunctionRecord{}, false
}

func (s *Session) frameBase(ctx context.Context, threadID int, level int) (uint64, error) {
	if threadID != 0 {
		_, _ = s.gdb.Command(ctx, "-thread-select "+strconv.Itoa(threadID))
	}
	if _, err := s.gdbCommandStopped(ctx, "-stack-select-frame "+strconv.Itoa(level)); err != nil {
		return 0, err
	}
	rec, err := s.gdb.Command(ctx, "-data-evaluate-expression $rbp")
	if err != nil {
		return 0, err
	}
	value, _ := rec.Result("value")
	text, _ := value.AsString()
	return parseAddress(text)
}

func (s *Session) displayRegistryForFrame(ctx context.Context, frame frameRef) (map[uint64]displayRecord, error) {
	var baseSym, countSym uint64
	var ok bool
	if s.mapper != nil {
		baseSym, countSym, ok = s.mapper.RegistryLocators()
	}
	if !ok {
		return nil, fmt.Errorf("Display Registry locator symbols unavailable")
	}
	baseRaw, err := s.readRawMemory(ctx, baseSym, 8)
	if err != nil {
		return nil, err
	}
	countRaw, err := s.readRawMemory(ctx, countSym, 8)
	if err != nil {
		return nil, err
	}
	if len(baseRaw) < 8 || len(countRaw) < 8 {
		return nil, fmt.Errorf("Display Registry locator unreadable")
	}
	base := binary.LittleEndian.Uint64(baseRaw)
	if s.debugInfo != nil && s.debugInfo.Header.Flags&introspection.HeaderFlagContextRegistry != 0 {
		var err error
		base, err = s.frameInstanceRegistry(ctx, frame)
		if err != nil {
			return nil, err
		}
	}
	count := binary.LittleEndian.Uint64(countRaw)
	if count > maxRegistryRecords {
		return nil, fmt.Errorf("Display Registry count %d exceeds debugger limit", count)
	}
	out := map[uint64]displayRecord{}
	for i := uint64(0); i < count; i++ {
		addr := base + i*displayRecordBytes
		rec, err := s.readDisplayRecord(ctx, addr)
		if err != nil {
			return nil, err
		}
		if rec.VariableID != 0 {
			if _, exists := out[rec.VariableID]; exists {
				return nil, fmt.Errorf("duplicate Display Registry variable ID %d", rec.VariableID)
			}
			out[rec.VariableID] = rec
		}
	}
	return out, nil
}

func (s *Session) readDescriptor(ctx context.Context, addr uint64) (wblDescriptor, error) {
	raw, err := s.readRawMemory(ctx, addr, descriptorBytes)
	if err != nil {
		return wblDescriptor{}, err
	}
	if len(raw) < descriptorBytes {
		return wblDescriptor{}, fmt.Errorf("descriptor at %s unreadable", gdbmi.HexAddress(addr))
	}
	return wblDescriptor{Start: binary.LittleEndian.Uint64(raw[0:8]), Size: binary.LittleEndian.Uint64(raw[8:16]), Left: binary.LittleEndian.Uint64(raw[16:24]), Right: binary.LittleEndian.Uint64(raw[24:32]), Display: binary.LittleEndian.Uint64(raw[32:40])}, nil
}

func (s *Session) readDisplayRecord(ctx context.Context, addr uint64) (displayRecord, error) {
	raw, err := s.readRawMemory(ctx, addr, displayRecordBytes)
	if err != nil {
		return displayRecord{}, err
	}
	if len(raw) < displayRecordBytes {
		return displayRecord{}, fmt.Errorf("display record at %s unreadable", gdbmi.HexAddress(addr))
	}
	return displayRecord{Address: addr, Descriptor: binary.LittleEndian.Uint64(raw[0:8]), VariableID: binary.LittleEndian.Uint64(raw[8:16]), ModuleID: binary.LittleEndian.Uint64(raw[16:24]), NamePointer: binary.LittleEndian.Uint64(raw[24:32]), Flags: binary.LittleEndian.Uint64(raw[32:40]), Generation: binary.LittleEndian.Uint64(raw[40:48]), FixedSize: binary.LittleEndian.Uint64(raw[48:56])}, nil
}

func (s *Session) logicalSizePhysical(ctx context.Context, desc wblDescriptor) (uint64, int, error) {
	if desc.Start == 0 && desc.Right == 0 {
		return 8, 0, nil
	}
	total := uint64(0)
	blocks := 0
	seen := map[uint64]bool{}
	for cur := desc; ; {
		blocks++
		if blocks > maxLinkedBlocks {
			return 0, blocks, fmt.Errorf("linked WBL value exceeds block limit")
		}
		extent := cur.Size
		if cur.Start == 0 {
			extent = 8
		}
		if total > ^uint64(0)-extent {
			return 0, blocks, fmt.Errorf("linked WBL value size overflow")
		}
		total += extent
		if cur.Right == 0 {
			return total, blocks, nil
		}
		if seen[cur.Right] {
			return 0, blocks, fmt.Errorf("cycle in linked WBL value")
		}
		seen[cur.Right] = true
		next, err := s.readDescriptor(ctx, cur.Right)
		if err != nil {
			return 0, blocks, err
		}
		cur = next
	}
}

func (s *Session) logicalBytesPhysical(ctx context.Context, desc wblDescriptor, offset uint64, count int) ([]byte, error) {
	if count <= 0 {
		return nil, nil
	}
	if desc.Start == 0 && desc.Right == 0 {
		var inline [8]byte
		binary.LittleEndian.PutUint64(inline[:], desc.Size)
		if offset >= 8 {
			return nil, nil
		}
		start := int(offset)
		end := minInt(8, start+count)
		return append([]byte(nil), inline[start:end]...), nil
	}
	var out []byte
	skip := offset
	blocks := 0
	seen := map[uint64]bool{}
	for cur := desc; len(out) < count; {
		blocks++
		if blocks > maxLinkedBlocks {
			return out, fmt.Errorf("linked WBL value exceeds block limit")
		}
		extent := cur.Size
		if cur.Start == 0 {
			extent = 8
		}
		if skip >= extent {
			skip -= extent
		} else {
			remaining := extent - skip
			need := count - len(out)
			if remaining < uint64(need) {
				need = int(remaining)
			}
			var chunk []byte
			var err error
			if cur.Start == 0 {
				var inline [8]byte
				binary.LittleEndian.PutUint64(inline[:], cur.Size)
				chunk = inline[int(skip) : int(skip)+need]
			} else {
				if cur.Start > ^uint64(0)-skip {
					return out, fmt.Errorf("WBL payload address overflow")
				}
				chunk, err = s.readRawMemory(ctx, cur.Start+skip, need)
			}
			if err != nil {
				return out, err
			}
			out = append(out, chunk...)
			skip = 0
		}
		if cur.Right == 0 {
			return out, nil
		}
		if seen[cur.Right] {
			return out, fmt.Errorf("cycle in linked WBL value")
		}
		seen[cur.Right] = true
		next, err := s.readDescriptor(ctx, cur.Right)
		if err != nil {
			return out, err
		}
		cur = next
	}
	return out, nil
}

func (s *Session) readRawMemory(ctx context.Context, addr uint64, count int) ([]byte, error) {
	rec, err := s.gdb.Command(ctx, fmt.Sprintf("-data-read-memory-bytes %s %d", gdbmi.HexAddress(addr), count))
	if err != nil {
		return nil, err
	}
	var contents string
	if mem, ok := rec.Result("memory"); ok {
		for _, item := range mem.Elements() {
			if c, ok := item.FieldString("contents"); ok {
				contents += c
			}
		}
	}
	raw, _ := hex.DecodeString(contents)
	return raw, nil
}

func variableSummary(desc wblDescriptor, display displayRecord, size uint64, blocks int, preview []byte) string {
	rep := "external"
	if desc.Start == 0 {
		rep = "inline"
	}
	if blocks > 0 {
		rep = fmt.Sprintf("%s, %d blocks", rep, blocks)
	}
	gen := display.Generation
	return fmt.Sprintf("%s, %d B, gen %d: %s", rep, size, gen, hexPreview(preview))
}

func hexPreview(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	parts := make([]string, 0, len(raw))
	for _, b := range raw {
		parts = append(parts, fmt.Sprintf("%02x", b))
	}
	return strings.Join(parts, " ")
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// The compiler advertises this private x86-64 locator extension explicitly.
// Never substitute the default module registry when a selected frame's
// execution context is missing, stale, or belongs to another mutable instance.
func (s *Session) frameInstanceRegistry(ctx context.Context, frame frameRef) (uint64, error) {
	rbp := frame.FrameRBP
	if rbp == 0 {
		var err error
		rbp, err = s.frameBase(ctx, frame.ThreadID, frame.Level)
		if err != nil {
			return 0, err
		}
	}
	if rbp < 8 {
		return 0, fmt.Errorf("WBL frame has no execution context slot")
	}
	raw, err := s.readRawMemory(ctx, rbp-8, 8)
	if err != nil || len(raw) != 8 {
		return 0, fmt.Errorf("WBL execution context slot unreadable")
	}
	current := binary.LittleEndian.Uint64(raw)
	if current == 0 || current&15 != 0 {
		return 0, fmt.Errorf("invalid WBL execution context address")
	}
	raw, err = s.readRawMemory(ctx, current+104, 24)
	if err != nil || len(raw) != 24 {
		return 0, fmt.Errorf("WBL module-instance locator unreadable")
	}
	ticket, instance, registry := binary.LittleEndian.Uint64(raw), binary.LittleEndian.Uint64(raw[8:]), binary.LittleEndian.Uint64(raw[16:])
	if instance == 0 {
		return 0, fmt.Errorf("WBL module instance is not initialized")
	}
	owner, err := s.readRawMemory(ctx, instance, 16)
	if err != nil || len(owner) != 16 {
		return 0, fmt.Errorf("WBL module-instance owner unreadable")
	}
	return validateInstanceRegistry(current, ticket, instance, registry, binary.LittleEndian.Uint64(owner), binary.LittleEndian.Uint64(owner[8:]))
}
func validateInstanceRegistry(current, ticket, instance, registry, owner, ownerTicket uint64) (uint64, error) {
	if current == 0 || current&15 != 0 || instance&7 != 0 || ticket == 0 || instance > ^uint64(0)-64 || registry < instance+64 || registry&7 != 0 || owner != current || ownerTicket != ticket {
		return 0, fmt.Errorf("WBL module-instance ownership/registry mismatch")
	}
	return registry, nil
}
