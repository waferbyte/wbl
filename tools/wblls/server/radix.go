package server

import (
	"context"
	"encoding/json"
	"fmt"

	"waferbyte/sdk/developer-tools/wblls/radix"
)

// radixPlan operates only on an exact, currently owned editor revision. The
// request never reads/writes disk and never changes compiler import enforcement.
func (s *Server) radixPlan(ctx context.Context, raw json.RawMessage) (any, error) {
	var p struct {
		URI     string `json:"uri"`
		Version int    `json:"version"`
		Text    string `json:"text"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	s.stateMu.Lock()
	var text []byte
	for _, d := range s.docs {
		if d.URI == p.URI && d.Version == p.Version && string(d.Text) == p.Text {
			text = append([]byte{}, d.Text...)
			break
		}
	}
	s.stateMu.Unlock()
	if text == nil {
		return nil, fmt.Errorf("E-RADIX-STALE: document revision is not owned by this server; retry after synchronization")
	}
	plan, err := radix.Analyze(ctx, text, p.Version)
	if err != nil {
		return nil, err
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	for _, d := range s.docs {
		if d.URI == p.URI && d.Version == p.Version && string(d.Text) == p.Text {
			return plan, nil
		}
	}
	return nil, fmt.Errorf("E-RADIX-STALE: source changed during planning")
}
