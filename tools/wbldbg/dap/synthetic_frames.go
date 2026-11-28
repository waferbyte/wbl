package dap

import (
	"context"
	"encoding/binary"
	"path/filepath"
	"strings"

	"waferbyte/sdk/developer-tools/wbldbg/gdbmi"
	"waferbyte/sdk/developer-tools/wbldbg/sourcemap"
)

func (s *Session) syntheticWBLCallerFrames(ctx context.Context, threadID int, startLevel int, remaining int) []map[string]any {
	if !strings.HasPrefix(s.target, "qemu-") || s.mapper == nil || !s.mapper.Active() {
		return nil
	}
	rbp, err := s.frameBase(ctx, threadID, 0)
	if err != nil || rbp == 0 {
		return nil
	}
	limit := 32
	if remaining > 0 && remaining < limit {
		limit = remaining
	}
	seen := map[uint64]bool{rbp: true}
	var out []map[string]any
	for i := 0; i < limit; i++ {
		raw, err := s.readRawMemory(ctx, rbp, 16)
		if err != nil || len(raw) < 16 {
			break
		}
		callerRBP := binary.LittleEndian.Uint64(raw[:8])
		ret := binary.LittleEndian.Uint64(raw[8:16])
		if callerRBP == 0 || callerRBP <= rbp || seen[callerRBP] {
			break
		}
		seen[callerRBP] = true
		r, pc, ok := s.sourceForReturnAddress(ret)
		if ok {
			ref := frameRef{Generation: s.generation, ThreadID: threadID, Level: startLevel + len(out), RuntimePC: pc, FrameRBP: callerRBP, SyntheticRange: r}
			id := s.frameIDFor(ref)
			src := s.sourceMap.SourcePathForRange(r)
			out = append(out, map[string]any{
				"id":                          id,
				"name":                        r.CallKind + "." + r.Function,
				"line":                        r.Line,
				"column":                      max(1, r.Column),
				"instructionPointerReference": gdbmi.HexAddress(pc),
				"source":                      map[string]any{"path": src, "name": filepath.Base(src)},
			})
		}
		rbp = callerRBP
	}
	return out
}

func (s *Session) sourceForReturnAddress(ret uint64) (sourcemap.Range, uint64, bool) {
	if r, ok := s.mapper.RuntimeToSource(ret); ok {
		return r, ret, true
	}
	if ret > 0 {
		if r, ok := s.mapper.RuntimeToSource(ret - 1); ok {
			return r, ret - 1, true
		}
	}
	return sourcemap.Range{}, 0, false
}
