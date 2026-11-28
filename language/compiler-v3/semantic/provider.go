package semantic

import (
	"context"
	"os"
	"path/filepath"
	"strings"
)

// SourceOrigin identifies where a semantic analysis source snapshot came from.
// It is intentionally small and deterministic so tooling callers can explain
// overlay-backed diagnostics without changing build semantics.
type SourceOrigin string

const (
	SourceOriginDisk    SourceOrigin = "disk"
	SourceOriginOverlay SourceOrigin = "overlay"
)

// SourceSnapshot is the exact byte snapshot selected for analysis.
// LogicalPath is the canonical provider key. DisplayPath is the diagnostic path.
// Version is caller-owned metadata and is not part of WBL semantic identity.
type SourceSnapshot struct {
	LogicalPath string
	DisplayPath string
	Bytes       []byte
	Origin      SourceOrigin
	Version     string
}

// SourceProvider supplies exact source bytes to the semantic loader. The same
// selected Bytes are used for SHA-256 import identity and parsing.
type SourceProvider interface {
	ReadSource(ctx context.Context, logicalPath string) (SourceSnapshot, error)
	ResolveImport(ctx context.Context, importerLogicalPath string, declaredPath string) (string, error)
}

type diskSourceProvider struct {
	rootDir string
}

func (p diskSourceProvider) ReadSource(ctx context.Context, logicalPath string) (SourceSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return SourceSnapshot{}, err
	}
	clean := filepath.Clean(logicalPath)
	raw, err := os.ReadFile(clean)
	if err != nil {
		return SourceSnapshot{}, err
	}
	return SourceSnapshot{
		LogicalPath: clean,
		DisplayPath: semanticDisplayPath(p.rootDir, clean),
		Bytes:       append([]byte(nil), raw...),
		Origin:      SourceOriginDisk,
	}, nil
}

func (p diskSourceProvider) ResolveImport(ctx context.Context, importerLogicalPath string, declaredPath string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return filepath.Clean(filepath.Join(filepath.Dir(importerLogicalPath), declaredPath)), nil
}

func semanticDisplayPath(rootDir string, absPath string) string {
	rel, err := filepath.Rel(rootDir, absPath)
	if err == nil && rel != "." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".." {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(filepath.Base(absPath))
}
