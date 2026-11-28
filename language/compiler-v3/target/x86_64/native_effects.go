package x86_64

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

//go:embed native_effects.json
var nativeEffectsBytes []byte

const NativeEffectsSHA256 = "99cad40cdaa84d00ff9a841b9ef5935cb75670454541ba1b0752df54ce99f352"

type NativeParameter struct {
	Kind         string `json:"kind"`
	Direction    string `json:"direction"`
	Bytes        int    `json:"bytes"`
	Nullable     bool   `json:"nullable"`
	Terminated16 bool   `json:"terminated16"`
	Maximum      int    `json:"maximum"`
}
type NativeMethod struct {
	Name         string            `json:"name"`
	TableOffset  int               `json:"tableOffset"`
	MethodOffset int               `json:"methodOffset"`
	Phase        string            `json:"phase"`
	Return       string            `json:"return"`
	Retains      bool              `json:"retains"`
	Callbacks    bool              `json:"callbacks"`
	Parameters   []NativeParameter `json:"parameters"`
}
type NativeAdapterEffect struct {
	Operation string   `json:"operation"`
	Effects   string   `json:"effects"`
	Helpers   []string `json:"helpers"`
}
type NativeEffects struct {
	CallABI                         string                `json:"callABI"`
	UnknownMethods                  string                `json:"unknownMethods"`
	ManagedOutput                   string                `json:"managedOutput"`
	Adapters                        []NativeAdapterEffect `json:"namedAdapters"`
	Schema                          string                `json:"schema"`
	Profile                         string                `json:"profile"`
	Methods                         []NativeMethod        `json:"methods"`
	MaximumArguments                int                   `json:"maximumArguments"`
	ManagedWorkingBytesPerParameter int                   `json:"managedWorkingBytesPerParameter"`
}

// ParseNativeEffects verifies exact bytes and rejects incomplete/unimplemented
// contracts instead of interpreting missing fields as read-only privileges.
func ParseNativeEffects(raw []byte, expected string) (NativeEffects, error) {
	var c NativeEffects
	h := sha256.Sum256(raw)
	if hex.EncodeToString(h[:]) != expected {
		return c, fmt.Errorf("native effect catalog hash mismatch")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&c); err != nil {
		return c, err
	}
	if c.Schema != "wbl-native-effects-v1" || c.Profile != "x86_64-uefi" || c.MaximumArguments != 16 || c.ManagedWorkingBytesPerParameter != 512 || c.CallABI != "x64-integer-pointer-words" || c.UnknownMethods != "reject-before-invocation" {
		return c, fmt.Errorf("unsupported native effect catalog contract")
	}
	var presence struct {
		Methods []map[string]json.RawMessage `json:"methods"`
	}
	if err := json.Unmarshal(raw, &presence); err != nil {
		return c, err
	}
	for _, m := range presence.Methods {
		for _, key := range []string{"name", "tableOffset", "methodOffset", "phase", "return", "retains", "callbacks", "parameters"} {
			if _, ok := m[key]; !ok {
				return c, fmt.Errorf("missing native contract field %s", key)
			}
		}
	}
	known := map[string]bool{}
	for _, a := range c.Adapters {
		if a.Effects == "" || known[a.Operation] {
			return c, fmt.Errorf("invalid native effect closure")
		}
		known[a.Operation] = true
	}
	for _, b := range AllTrapBindings() {
		if len(b.OperationID) >= 5 && b.OperationID[:5] == "uefi_" && !known[b.OperationID] {
			return c, fmt.Errorf("missing native adapter effect %s", b.OperationID)
		}
	}
	closure := map[string][]string{}
	for _, a := range c.Adapters {
		closure[a.Operation] = a.Helpers
		for _, h := range a.Helpers {
			if !known[h] {
				return c, fmt.Errorf("unknown native helper effect %s", h)
			}
		}
	}
	visiting, visited := map[string]bool{}, map[string]bool{}
	var walk func(string) bool
	walk = func(k string) bool {
		if visiting[k] {
			return false
		}
		if visited[k] {
			return true
		}
		visiting[k] = true
		for _, h := range closure[k] {
			if !walk(h) {
				return false
			}
		}
		visiting[k] = false
		visited[k] = true
		return true
	}
	for k := range closure {
		if !walk(k) {
			return c, fmt.Errorf("unresolved native effect cycle")
		}
	}
	seen := map[[2]int]bool{}
	for _, m := range c.Methods {
		key := [2]int{m.TableOffset, m.MethodOffset}
		if seen[key] || m.Name == "" || m.Retains || m.Callbacks || m.Return != "scalar" || len(m.Parameters) > 16 || len(m.Parameters) == 0 || (m.Phase != "boot" && m.Phase != "runtime") {
			return c, fmt.Errorf("incomplete or unsupported native method %q", m.Name)
		}
		if (m.TableOffset != 64 && m.TableOffset != 88 && m.TableOffset != 96) || m.MethodOffset < 0 || m.MethodOffset%8 != 0 {
			return c, fmt.Errorf("invalid native resolver %q", m.Name)
		}
		limit := 368
		if m.TableOffset == 64 {
			limit = 72
		}
		if m.TableOffset == 88 {
			limit = 128
		}
		if m.MethodOffset > limit {
			return c, fmt.Errorf("native method offset outside table")
		}
		seen[key] = true
		for _, p := range m.Parameters {
			switch p.Kind {
			case "word", "interface":
				if p.Direction != "" || p.Bytes != 0 || p.Nullable || p.Terminated16 {
					return c, fmt.Errorf("unexpected scalar effects")
				}
			case "pointer":
				if p.Direction != "in" && p.Direction != "out" && p.Direction != "inout" {
					return c, fmt.Errorf("missing native pointer direction")
				}
				if p.Terminated16 {
					if p.Direction != "in" || p.Maximum < 2 || p.Maximum > 512 || p.Bytes != 0 {
						return c, fmt.Errorf("invalid terminated native buffer")
					}
				} else if p.Bytes < 1 || p.Bytes > 512 {
					return c, fmt.Errorf("unbounded native buffer")
				}
			default:
				return c, fmt.Errorf("unknown native parameter interpretation")
			}
		}
	}
	if len(c.Methods) == 0 {
		return c, fmt.Errorf("empty native catalog")
	}
	return c, nil
}
func AuthenticatedNativeEffects() (NativeEffects, error) {
	return ParseNativeEffects(nativeEffectsBytes, NativeEffectsSHA256)
}
