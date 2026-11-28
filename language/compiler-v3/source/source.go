package source

import (
	"os"
)

// File is immutable source text plus the diagnostic name used for spans.
type File struct {
	Name string
	Text string
}

// Position is a one-based human location plus a zero-based byte offset.
type Position struct {
	Offset int
	Line   int
	Column int
}

// Span records the half-open source range [Start, End).
type Span struct {
	Start Position
	End   Position
}

// ReadFile reads a source file without interpreting WBL syntax.
func ReadFile(path string) (File, error) {
	bytes, err := os.ReadFile(path)
	if err != nil {
		return File{}, err
	}
	return File{Name: path, Text: string(bytes)}, nil
}
