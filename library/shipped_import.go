package library

import (
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const shippedLogicalPrefix = "/__wbl_shipped__/"

// KnownShippedLibraryPaths returns every importable shipped WBL library path in
// deterministic order, plus a lookup map keyed by package-relative slash path.
func KnownShippedLibraryPaths() ([]string, map[string]bool, error) {
	index, err := LoadIndex()
	if err != nil {
		return nil, nil, err
	}
	byPath := map[string]bool{}
	paths := make([]string, 0, len(index.Libraries))
	for _, meta := range index.Libraries {
		rel, ok := cleanShippedRelativePath(meta.Path)
		if !ok {
			continue
		}
		if !byPath[rel] {
			paths = append(paths, rel)
			byPath[rel] = true
		}
	}
	sort.Strings(paths)
	return paths, byPath, nil
}

// ShippedLogicalPath returns the semantic/tooling logical identity for a
// shipped WBL library. The identity is deliberately not a filesystem path.
func ShippedLogicalPath(rel string) string {
	clean, ok := cleanShippedRelativePath(rel)
	if !ok {
		return filepath.FromSlash(shippedLogicalPrefix + "invalid")
	}
	return filepath.FromSlash(shippedLogicalPrefix + clean)
}

// ShippedPathFromLogical extracts the package-relative shipped library path
// from a logical identity returned by ShippedLogicalPath.
func ShippedPathFromLogical(logicalPath string) (string, bool) {
	slash := filepath.ToSlash(filepath.Clean(logicalPath))
	if !strings.HasPrefix(slash, shippedLogicalPrefix) {
		return "", false
	}
	return cleanShippedRelativePath(strings.TrimPrefix(slash, shippedLogicalPrefix))
}

// ShippedDisplayPath keeps shipped-library debug/source-map display stable with
// previous installed SDK behavior, where these files lived outside the project
// source root and were displayed by basename.
func ShippedDisplayPath(rel string) string {
	clean, ok := cleanShippedRelativePath(rel)
	if !ok {
		return filepath.ToSlash(filepath.Base(rel))
	}
	return path.Base(clean)
}

// MatchShippedImport decides whether a source import should be satisfied from
// the shipped library catalog represented by byPath. It accepts the canonical
// package-relative spelling, relative imports between shipped libraries, and
// legacy imports that resolve under an SDK "library/<rel>" tree. The caller is
// still responsible for the WBL import SHA check.
func MatchShippedImport(importerLogicalPath string, declaredPath string, resolvedPath string, paths []string, byPath map[string]bool) (string, bool) {
	if len(byPath) == 0 {
		return "", false
	}
	if rel, ok := cleanShippedRelativePath(declaredPath); ok && byPath[rel] {
		return rel, true
	}
	if importerRel, ok := ShippedPathFromLogical(importerLogicalPath); ok {
		candidate, valid := cleanShippedRelativePath(path.Join(path.Dir(importerRel), filepath.ToSlash(declaredPath)))
		if valid && byPath[candidate] {
			return candidate, true
		}
	}
	resolved := path.Clean(filepath.ToSlash(resolvedPath))
	for _, rel := range paths {
		if resolved == rel || strings.HasSuffix(resolved, "/library/"+rel) {
			// An explicit installed-library file is its own exact import
			// authority. A newer embedded catalog must not replace it merely
			// because both SDKs use the same package-relative source name.
			if info, err := os.Stat(filepath.FromSlash(resolved)); err == nil && !info.IsDir() {
				return "", false
			}
			return rel, true
		}
	}
	return "", false
}

// MatchLockedLibraryImport resolves canonical package paths to the concrete
// source selected by the project dependency/library-root lock. Explicit existing
// importer-relative files retain their own authority. Hash verification remains
// with the semantic importer; neither a missing nor changed selected file may
// silently fall back to a different embedded source.
func MatchLockedLibraryImport(declaredPath, resolvedPath string, sources map[string]string) (string, bool) {
	rel, valid := cleanShippedRelativePath(declaredPath)
	if !valid {
		return "", false
	}
	selected, ok := sources[rel]
	if !ok {
		return "", false
	}
	if info, err := os.Stat(resolvedPath); err == nil && !info.IsDir() {
		return resolvedPath, true
	}
	return selected, true
}

func cleanShippedRelativePath(value string) (string, bool) {
	clean := path.Clean(filepath.ToSlash(strings.TrimSpace(value)))
	if clean == "." || clean == ".." || path.IsAbs(clean) || strings.HasPrefix(clean, "../") {
		return "", false
	}
	return clean, true
}
