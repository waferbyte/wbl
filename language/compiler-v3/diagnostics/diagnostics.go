package diagnostics

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"waferbyte/wbl/compiler-v3/source"
)

// Diagnostic is deterministic and suitable for both CLI and editor tooling.
type Diagnostic struct {
	Category string            `json:"category"`
	Code     string            `json:"code"`
	Severity string            `json:"severity"`
	File     string            `json:"file"`
	Span     source.Span       `json:"span"`
	Message  string            `json:"message"`
	Hint     string            `json:"hint,omitempty"`
	Related  []RelatedLocation `json:"related,omitempty"`
}

type RelatedLocation struct {
	File    string      `json:"file"`
	Span    source.Span `json:"span"`
	Message string      `json:"message"`
}

func (d Diagnostic) Error() string {
	return fmt.Sprintf("%s: %s:%d:%d: %s", d.StableCode(), d.File, d.Span.Start.Line, d.Span.Start.Column, d.Message)
}

// FormatCLI returns the stable command-line diagnostic spelling.
func (d Diagnostic) FormatCLI(tool string) string {
	return d.FormatCLIWithSource(tool, "")
}

func (d Diagnostic) StableCode() string {
	if d.Code != "" {
		return d.Code
	}
	if d.Category != "" {
		return d.Category
	}
	return "E-INTERNAL"
}

func (d Diagnostic) StableSeverity() string {
	if d.Severity != "" {
		return d.Severity
	}
	return "error"
}

func (d Diagnostic) FormatCLIWithSource(tool string, text string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s: %s:%d:%d: %s", tool, d.StableCode(), d.File, d.Span.Start.Line, d.Span.Start.Column, d.Message)
	if d.Hint != "" {
		fmt.Fprintf(&b, "\nhint: %s", d.Hint)
	}
	if text != "" && d.Span.Start.Line > 0 {
		if line, ok := sourceLine(text, d.Span.Start.Line); ok {
			start := d.Span.Start.Column
			if start < 1 {
				start = 1
			}
			end := d.Span.End.Column
			if d.Span.End.Line != d.Span.Start.Line || end <= start {
				end = start + 1
			}
			if end > len([]rune(line))+1 {
				end = len([]rune(line)) + 1
			}
			fmt.Fprintf(&b, "\n    %s\n    %s%s", line, strings.Repeat(" ", start-1), strings.Repeat("^", max(1, end-start)))
		}
	}
	for _, related := range d.Related {
		fmt.Fprintf(&b, "\nrelated: %s:%d:%d: %s", related.File, related.Span.Start.Line, related.Span.Start.Column, related.Message)
	}
	return b.String()
}

func (d Diagnostic) JSON() ([]byte, error) {
	d = normalizeDiagnostic(d)
	return json.MarshalIndent(d, "", "  ")
}

// NormalizeList returns diagnostics in deterministic user-facing order.
func NormalizeList(diags []Diagnostic) []Diagnostic {
	out := make([]Diagnostic, 0, len(diags))
	for _, diag := range diags {
		out = append(out, normalizeDiagnostic(diag))
	}
	sort.SliceStable(out, func(i, j int) bool {
		left := out[i]
		right := out[j]
		if left.File != right.File {
			return left.File < right.File
		}
		if left.Span.Start.Offset != right.Span.Start.Offset {
			return left.Span.Start.Offset < right.Span.Start.Offset
		}
		if left.Span.Start.Line != right.Span.Start.Line {
			return left.Span.Start.Line < right.Span.Start.Line
		}
		if left.Span.Start.Column != right.Span.Start.Column {
			return left.Span.Start.Column < right.Span.Start.Column
		}
		if left.StableCode() != right.StableCode() {
			return left.StableCode() < right.StableCode()
		}
		return left.Message < right.Message
	})
	return out
}

// FormatCLIList renders a deterministic list through the same single-diagnostic renderer.
func FormatCLIList(tool string, diags []Diagnostic, sources map[string]string) string {
	ordered := NormalizeList(diags)
	var b strings.Builder
	for i, diag := range ordered {
		if i > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(diag.FormatCLIWithSource(tool, sources[diag.File]))
	}
	return b.String()
}

// JSONList renders diagnostics as a deterministic JSON array.
func JSONList(diags []Diagnostic) ([]byte, error) {
	return json.MarshalIndent(NormalizeList(diags), "", "  ")
}

func normalizeDiagnostic(d Diagnostic) Diagnostic {
	if d.Code == "" {
		d.Code = d.StableCode()
	}
	if d.Severity == "" {
		d.Severity = d.StableSeverity()
	}
	return d
}

func sourceLine(text string, lineNo int) (string, bool) {
	if lineNo < 1 {
		return "", false
	}
	line := 1
	start := 0
	for i, r := range text {
		if r == '\n' {
			if line == lineNo {
				return strings.TrimRight(text[start:i], "\r"), true
			}
			line++
			start = i + 1
		}
	}
	if line == lineNo {
		return strings.TrimRight(text[start:], "\r"), true
	}
	return "", false
}

func max(a int, b int) int {
	if a > b {
		return a
	}
	return b
}
