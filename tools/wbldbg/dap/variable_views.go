package dap

import (
	"context"
	"encoding/binary"
	"fmt"
	"strconv"
)

// This is passive, bounded inspection of compiler-authenticated view metadata,
// not an evaluator and never a call into the stopped runtime.
type viewInspection struct {
	finds                                                 map[uint64]*inspectedView
	s                                                     *Session
	ctx                                                   context.Context
	base                                                  uint64
	tags, payloads, used, registry, count, blocks, ticket uint64
	sources                                               map[uint64]wblDescriptor
	sizes                                                 map[uint64]uint64
}
type inspectedView struct {
	control uint64
	refs    []uint64
}

func (s *Session) newViewInspection(ctx context.Context, d wblDescriptor) (*viewInspection, error) {
	if s.sourceMap == nil || s.sourceMap.VariableViews == nil {
		return nil, nil
	}
	l := s.sourceMap.VariableViews
	if l.Version != 1 || l.BlockCount != 4096 || l.RegistryCount > maxRegistryRecords {
		return nil, fmt.Errorf("unsupported Variable View metadata layout")
	}
	if d.Display == 0 {
		return nil, nil
	}
	record, err := s.readDisplayRecord(ctx, d.Display)
	if err != nil {
		return nil, err
	}
	// D1 already records a registry ordinal in the private Display flags. It
	// locates this descriptor's own context even when another frame is selected.
	// Views introduce no new Display flag or descriptor field.
	if record.Flags&128 == 0 {
		return nil, nil
	}
	slot := record.Flags >> 32
	if slot >= l.RegistryCount || d.Display < slot*56+l.Registry {
		return nil, fmt.Errorf("invalid Variable View Display identity")
	}
	base := d.Display - slot*56 - l.Registry
	if base == 0 || base > ^uint64(0)-l.Registry-56*l.RegistryCount {
		return nil, fmt.Errorf("invalid Variable View context")
	}
	return &viewInspection{s: s, ctx: ctx, base: base, tags: l.Tags, payloads: l.Payloads, used: l.Used, registry: l.Registry, count: l.RegistryCount, blocks: l.BlockCount, ticket: l.Ticket, sources: map[uint64]wblDescriptor{}, sizes: map[uint64]uint64{}, finds: map[uint64]*inspectedView{}}, nil
}
func (v *viewInspection) words(addr uint64, n int) ([]uint64, error) {
	b, e := v.s.readRawMemory(v.ctx, addr, n*8)
	if e != nil {
		return nil, e
	}
	if len(b) != n*8 {
		return nil, fmt.Errorf("incomplete Variable View metadata")
	}
	out := make([]uint64, n)
	for i := range out {
		out[i] = binary.LittleEndian.Uint64(b[i*8:])
	}
	return out, nil
}
func (v *viewInspection) source(id uint64) (wblDescriptor, error) {
	if d, ok := v.sources[id]; ok {
		return d, nil
	}
	if id == 0 || id > v.count {
		return wblDescriptor{}, fmt.Errorf("invalid Variable View source identity %d", id)
	}
	addr := v.base + v.registry + (id-1)*56
	r, e := v.words(addr, 7)
	if e != nil {
		return wblDescriptor{}, e
	}
	if r[0] == 0 || r[4]&64 == 0 {
		return wblDescriptor{}, fmt.Errorf("expired/private Variable View identity")
	}
	d, e := v.s.readDescriptor(v.ctx, r[0])
	if e != nil {
		return d, e
	}
	if d.Display != addr {
		return d, fmt.Errorf("Variable View source identity mismatch")
	}
	v.sources[id] = d
	return d, nil
}
func (v *viewInspection) find(d wblDescriptor) (*inspectedView, error) {
	if v == nil {
		return nil, nil
	}
	if x, ok := v.finds[d.Display]; ok {
		return x, nil
	}
	x, e := v.findUncached(d)
	if e == nil {
		v.finds[d.Display] = x
	}
	return x, e
}
func (v *viewInspection) findUncached(d wblDescriptor) (*inspectedView, error) {
	if v == nil {
		return nil, nil
	}
	pool := v.base + v.payloads
	if d.Start < pool || d.Start-pool >= v.blocks*4096 || (d.Start-pool)%4096 != 0 {
		return nil, nil
	}
	slot := (d.Start - pool) / 4096
	tags, e := v.words(v.base+v.tags+slot*8, 1)
	if e != nil {
		return nil, e
	}
	if tags[0] != slot+1 {
		return nil, nil
	}
	used, e := v.words(v.base+v.used+slot*8, 1)
	if e != nil {
		return nil, e
	}
	if used[0] != 1 {
		return nil, fmt.Errorf("retired Variable View storage")
	}
	h, e := v.words(d.Start, 8)
	if e != nil {
		return nil, e
	}
	ticket, e := v.words(v.base+v.ticket, 1)
	if e != nil {
		return nil, e
	}
	if h[1] != ticket[0] || d.Size != 0 || d.Left != 0 || d.Right != 0 || h[2] > 16384 {
		return nil, fmt.Errorf("invalid Variable View head")
	}
	owner, e := v.source(h[0])
	if e != nil {
		return nil, e
	}
	if owner.Start != d.Start || owner.Display != d.Display {
		return nil, fmt.Errorf("Variable View owner mismatch")
	}
	out := &inspectedView{control: d.Start, refs: make([]uint64, int(h[2]))}
	if h[2] <= 240 {
		w, e := v.words(d.Start+256, int(h[2])*2)
		if e != nil {
			return nil, e
		}
		for i := range out.refs {
			out.refs[i] = w[2*i]
		}
		return out, nil
	}
	blocks := (h[2] + 255) / 256
	if h[3] != blocks {
		return nil, fmt.Errorf("invalid Variable View reference directory")
	}
	directory, e := v.words(d.Start+256, int(blocks))
	if e != nil {
		return nil, e
	}
	for n, handle := range directory {
		if handle == 0 || handle > v.blocks {
			return nil, fmt.Errorf("invalid Variable View reference block")
		}
		tag, e := v.words(v.base+v.tags+(handle-1)*8, 1)
		if e != nil || tag[0] != slot+1 {
			return nil, fmt.Errorf("Variable View reference ownership mismatch")
		}
		state, e := v.words(v.base+v.used+(handle-1)*8, 1)
		if e != nil || state[0] != 1 {
			return nil, fmt.Errorf("retired Variable View reference block")
		}
		count := minInt(256, len(out.refs)-n*256)
		w, e := v.words(pool+(handle-1)*4096, count*2)
		if e != nil {
			return nil, e
		}
		for i := 0; i < count; i++ {
			out.refs[n*256+i] = w[i*2]
		}
	}
	return out, nil
}
func (v *viewInspection) size(d wblDescriptor, path map[uint64]bool, depth int) (uint64, int, error) {
	if depth > 256 {
		return 0, 0, fmt.Errorf("Variable View nesting resource limit")
	}
	if n, ok := v.sizes[d.Display]; ok {
		return n, 0, nil
	}
	view, e := v.find(d)
	if e != nil {
		return 0, 0, e
	}
	if view == nil {
		n, b, e := v.s.logicalSizePhysical(v.ctx, d)
		if e == nil && d.Display != 0 {
			v.sizes[d.Display] = n
		}
		return n, b, e
	}
	if path[d.Display] {
		return 0, 0, fmt.Errorf("cycle in Variable View references")
	}
	path[d.Display] = true
	defer delete(path, d.Display)
	total := uint64(0)
	for _, id := range view.refs {
		source, e := v.source(id)
		if e != nil {
			return 0, 0, e
		}
		n, _, e := v.size(source, path, depth+1)
		if e != nil {
			return 0, 0, e
		}
		if total > ^uint64(0)-n {
			return 0, 0, fmt.Errorf("Variable View logical length overflow")
		}
		total += n
	}
	v.sizes[d.Display] = total
	return total, len(view.refs), nil
}
func (v *viewInspection) read(d wblDescriptor, offset uint64, count int, path map[uint64]bool, depth int) ([]byte, error) {
	if depth > 256 {
		return nil, fmt.Errorf("Variable View nesting resource limit")
	}
	view, e := v.find(d)
	if e != nil {
		return nil, e
	}
	if view == nil {
		return v.s.logicalBytesPhysical(v.ctx, d, offset, count)
	}
	if path[d.Display] {
		return nil, fmt.Errorf("cycle in Variable View references")
	}
	path[d.Display] = true
	defer delete(path, d.Display)
	out := []byte{}
	for _, id := range view.refs {
		if len(out) >= count {
			break
		}
		source, e := v.source(id)
		if e != nil {
			return out, e
		}
		n, _, e := v.size(source, map[uint64]bool{}, depth+1)
		if e != nil {
			return out, e
		}
		if offset >= n {
			offset -= n
			continue
		}
		b, e := v.read(source, offset, count-len(out), path, depth+1)
		if e != nil {
			return out, e
		}
		out = append(out, b...)
		offset = 0
	}
	return out, nil
}
func (s *Session) logicalSize(ctx context.Context, d wblDescriptor) (uint64, int, error) {
	v, e := s.newViewInspection(ctx, d)
	if e != nil {
		return 0, 0, e
	}
	if v == nil {
		return s.logicalSizePhysical(ctx, d)
	}
	return v.size(d, map[uint64]bool{}, 0)
}
func (s *Session) logicalBytes(ctx context.Context, d wblDescriptor, offset uint64, count int) ([]byte, error) {
	if count <= 0 {
		return nil, nil
	}
	v, e := s.newViewInspection(ctx, d)
	if e != nil {
		return nil, e
	}
	if v == nil {
		return s.logicalBytesPhysical(ctx, d, offset, count)
	}
	return v.read(d, offset, count, map[uint64]bool{}, 0)
}
func (s *Session) viewChildren(ctx context.Context, d wblDescriptor) ([]map[string]any, error) {
	v, e := s.newViewInspection(ctx, d)
	if e != nil || v == nil {
		return nil, e
	}
	view, e := v.find(d)
	if e != nil || view == nil {
		return nil, e
	}
	out := []map[string]any{{"name": "Variable View", "value": "read-only, live, ordered references", "variablesReference": 0}}
	// Ordered identities are visible without flattening any source payload.
	for i, id := range view.refs {
		if i >= 1024 {
			out = append(out, map[string]any{"name": "Additional references", "value": strconv.Itoa(len(view.refs) - i), "variablesReference": 0})
			break
		}
		out = append(out, map[string]any{"name": fmt.Sprintf("Reference %d", i+1), "value": strconv.FormatUint(id, 10), "variablesReference": 0})
	}
	return out, nil
}
