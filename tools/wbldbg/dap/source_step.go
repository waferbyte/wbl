package dap

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"waferbyte/sdk/developer-tools/wbldbg/gdbmi"
	"waferbyte/sdk/developer-tools/wbldbg/sourcemap"
)

type sourceStepKind string

const (
	sourceStepIn   sourceStepKind = "stepIn"
	sourceStepOver sourceStepKind = "stepOver"
	sourceStepOut  sourceStepKind = "stepOut"
)

func (s *Session) sourceStep(ctx context.Context, kind sourceStepKind) error {
	if s.mapper == nil || !s.mapper.Active() || s.internalStop == nil {
		return s.execRawStep(ctx, kind)
	}
	current, haveCurrent, err := s.currentSourceFrame(ctx, 0)
	if err != nil || !haveCurrent {
		return s.execRawStep(ctx, kind)
	}
	if kind == sourceStepOut {
		return s.sourceStepOutInstruction(ctx, current.Range)
	}
	candidates, err := s.sourceStepDestinations(ctx, kind, current)
	if err != nil {
		return err
	}
	if len(candidates) == 0 {
		return s.execRawStep(ctx, kind)
	}
	var breakpointIDs []string
	defer func() {
		for _, id := range breakpointIDs {
			_, _ = s.gdb.Command(context.Background(), "-break-delete "+id)
		}
	}()
	for _, addr := range candidates {
		id, err := s.insertTemporaryBreakpoint(ctx, addr)
		if err != nil {
			return err
		}
		breakpointIDs = append(breakpointIDs, id)
	}
	s.setInternalMode(true)
	defer s.setInternalMode(false)
	s.drainInternalStops()
	if _, err := s.gdb.Command(ctx, "-exec-continue"); err != nil {
		return err
	}
	stop, err := s.waitInternalStop(ctx, 60*time.Second)
	if err != nil {
		return err
	}
	s.setInternalMode(false)
	s.handleStopped(stop)
	return nil
}

func (s *Session) sourceStepOutInstruction(ctx context.Context, current sourcemap.Range) error {
	s.setInternalMode(true)
	defer s.setInternalMode(false)
	s.drainInternalStops()
	for i := 0; i < 2048; i++ {
		if _, err := s.gdb.Command(ctx, "-exec-step-instruction"); err != nil {
			return err
		}
		stop, err := s.waitInternalStop(ctx, 10*time.Second)
		if err != nil {
			return err
		}
		if stepStopIsTerminal(stop) {
			s.setInternalMode(false)
			s.handleStopped(stop)
			return nil
		}
		if frame, ok, _ := s.currentSourceFrame(ctx, 0); ok && !sameFunction(current, frame.Range) {
			s.setInternalMode(false)
			s.handleStopped(stop)
			return nil
		}
	}
	return fmt.Errorf("source stepOut did not reach caller WBL source")
}

func (s *Session) execRawStep(ctx context.Context, kind sourceStepKind) error {
	_, err := s.gdb.Command(ctx, rawStepCommand(kind))
	return err
}

func rawStepCommand(kind sourceStepKind) string {
	switch kind {
	case sourceStepIn:
		return "-exec-step"
	case sourceStepOver:
		return "-exec-next"
	case sourceStepOut:
		return "-exec-finish"
	default:
		return "-exec-step"
	}
}

func (s *Session) waitInternalStop(ctx context.Context, timeout time.Duration) (gdbmi.Record, error) {
	select {
	case rec := <-s.internalStop:
		return rec, nil
	case <-ctx.Done():
		return gdbmi.Record{}, ctx.Err()
	case <-time.After(timeout):
		return gdbmi.Record{}, fmt.Errorf("timeout waiting for source-step stop")
	}
}

func stepStopIsTerminal(rec gdbmi.Record) bool {
	reason, _ := rec.Result("reason")
	rs, _ := reason.AsString()
	return rs == "exited" || rs == "exited-normally" || rs == "exited-signalled"
}

type sourceFrame struct {
	RuntimeAddress uint64
	Range          sourcemap.Range
}

func (s *Session) currentSourceFrame(ctx context.Context, level int) (sourceFrame, bool, error) {
	rec, err := s.gdbCommandStopped(ctx, "-stack-list-frames "+strconv.Itoa(level)+" "+strconv.Itoa(level))
	if err != nil {
		return sourceFrame{}, false, err
	}
	stack, ok := rec.Result("stack")
	if !ok {
		return sourceFrame{}, false, nil
	}
	for _, item := range stack.Elements() {
		fv := item
		if one, ok := item.Field("frame"); ok {
			fv = one
		}
		addrText, ok := fv.FieldString("addr")
		if !ok {
			continue
		}
		addr, err := strconv.ParseUint(addrText, 0, 64)
		if err != nil {
			continue
		}
		if r, ok := s.mapper.RuntimeToSource(addr); ok {
			return sourceFrame{RuntimeAddress: addr, Range: r}, true, nil
		}
	}
	return sourceFrame{}, false, nil
}

func (s *Session) sourceStepDestinations(ctx context.Context, kind sourceStepKind, current sourceFrame) ([]uint64, error) {
	switch kind {
	case sourceStepIn:
		return s.stepInDestinations(current)
	case sourceStepOver:
		return s.stepOverDestinations(current)
	case sourceStepOut:
		caller, ok, err := s.currentSourceFrame(ctx, 1)
		if err != nil || !ok {
			return nil, err
		}
		var out []uint64
		if next, ok := s.nextRangeInFunction(caller.Range); ok {
			addr, err := s.runtimeAddress(next)
			if err != nil {
				return nil, err
			}
			out = append(out, addr)
		}
		out = append(out, caller.RuntimeAddress)
		return dedupeUint64(out), nil
	default:
		return nil, nil
	}
}

func (s *Session) stepInDestinations(current sourceFrame) ([]uint64, error) {
	var out []uint64
	seen := map[uint64]bool{}
	if next, ok := s.nextRangeInFunction(current.Range); ok {
		addr, err := s.runtimeAddress(next)
		if err != nil {
			return nil, err
		}
		out = append(out, addr)
		seen[addr] = true
	}
	for _, r := range firstRangesByFunction(s.sourceMap.Ranges) {
		if sameFunction(current.Range, r) || sameRange(current.Range, r) {
			continue
		}
		addr, err := s.runtimeAddress(r)
		if err != nil {
			return nil, err
		}
		if !seen[addr] {
			out = append(out, addr)
			seen[addr] = true
		}
	}
	return out, nil
}

func (s *Session) stepOverDestinations(current sourceFrame) ([]uint64, error) {
	next, ok := s.nextRangeInFunction(current.Range)
	if !ok {
		return nil, nil
	}
	addr, err := s.runtimeAddress(next)
	if err != nil {
		return nil, err
	}
	return []uint64{addr}, nil
}

func (s *Session) nextRangeInFunction(current sourcemap.Range) (sourcemap.Range, bool) {
	var candidates []sourcemap.Range
	for _, r := range s.sourceMap.Ranges {
		if r.Generated || r.Size == 0 || !sameFunction(current, r) || sameRange(current, r) {
			continue
		}
		if compareStaticRange(r, current) > 0 {
			candidates = append(candidates, r)
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return compareStaticRange(candidates[i], candidates[j]) < 0
	})
	if len(candidates) == 0 {
		return sourcemap.Range{}, false
	}
	return candidates[0], true
}

func firstRangesByFunction(ranges []sourcemap.Range) []sourcemap.Range {
	first := map[string]sourcemap.Range{}
	for _, r := range ranges {
		if r.Generated || r.Size == 0 || r.FunctionID == "" {
			continue
		}
		if got, ok := first[r.FunctionID]; !ok || compareStaticRange(r, got) < 0 {
			first[r.FunctionID] = r
		}
	}
	out := make([]sourcemap.Range, 0, len(first))
	for _, r := range first {
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return compareStaticRange(out[i], out[j]) < 0
	})
	return out
}

func compareStaticRange(a, b sourcemap.Range) int {
	if a.Section != b.Section {
		if a.Section < b.Section {
			return -1
		}
		return 1
	}
	if a.Address < b.Address {
		return -1
	}
	if a.Address > b.Address {
		return 1
	}
	return 0
}

func dedupeUint64(in []uint64) []uint64 {
	out := in[:0]
	seen := map[uint64]bool{}
	for _, v := range in {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func (s *Session) insertTemporaryBreakpoint(ctx context.Context, addr uint64) (string, error) {
	rec, err := s.gdb.Command(ctx, "-break-insert -t *"+gdbmi.HexAddress(addr))
	if err != nil && strings.HasPrefix(s.target, "qemu-") {
		rec, err = s.gdb.Command(ctx, "-break-insert -t -h *"+gdbmi.HexAddress(addr))
	}
	if err != nil {
		return "", err
	}
	if val, ok := rec.Result("bkpt"); ok {
		if no, ok := val.FieldString("number"); ok {
			return no, nil
		}
	}
	return "", nil
}

func sameRange(a, b sourcemap.Range) bool {
	return a.Section == b.Section && a.Address == b.Address && a.Size == b.Size && a.FunctionID == b.FunctionID && a.Line == b.Line
}

func sameFunction(a, b sourcemap.Range) bool {
	return a.FunctionID != "" && a.FunctionID == b.FunctionID
}
