package project

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"waferbyte/wbl/compiler-v3/library"
	"waferbyte/wbl/compiler-v3/semantic"
)

type projectSourceProvider struct {
	manifestDir   string
	rootDir       string
	shippedPaths  []string
	shippedByPath map[string]bool
	lockedSources map[string]string
	target        string
	unsupported   []library.LibraryMeta
}

func newProjectSourceProvider(rp resolvedProject) (semantic.SourceProvider, error) {
	index, err := library.LoadIndex()
	if err != nil {
		return nil, fmt.Errorf("E-LIB-INDEX: load source-provider library index: %w", err)
	}
	var unsupported []library.LibraryMeta
	for _, meta := range index.Libraries {
		if rp.Manifest.Target != "" && !libraryApplies(meta, rp.Manifest.Target) {
			unsupported = append(unsupported, meta)
		}
	}
	byPath := map[string]bool{}
	lockedSources := map[string]string{}
	paths := []string{}
	for _, lib := range rp.Lock.Libraries {
		if lib.Source != "shipped" {
			for _, meta := range index.Libraries {
				if meta.Name == lib.Name && meta.Version == lib.Version {
					lockedSources[meta.Path] = filepath.Clean(filepath.Join(rp.ManifestDir, lib.Path))
				}
			}
			continue
		}
		rel := filepath.ToSlash(filepath.Clean(lib.Path))
		if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
			continue
		}
		if !byPath[rel] {
			paths = append(paths, rel)
			byPath[rel] = true
		}
	}
	sort.Strings(paths)
	return projectSourceProvider{
		manifestDir:   rp.ManifestDir,
		rootDir:       filepath.Dir(rp.RootAbs),
		shippedPaths:  paths,
		shippedByPath: byPath,
		lockedSources: lockedSources,
		target:        rp.Manifest.Target,
		unsupported:   unsupported,
	}, nil
}

func (p projectSourceProvider) ReadSource(ctx context.Context, logicalPath string) (semantic.SourceSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return semantic.SourceSnapshot{}, err
	}
	if rel, ok := library.ShippedPathFromLogical(logicalPath); ok {
		raw, err := library.ReadShipped(rel)
		if err != nil {
			return semantic.SourceSnapshot{}, err
		}
		return semantic.SourceSnapshot{
			LogicalPath: library.ShippedLogicalPath(rel),
			DisplayPath: library.ShippedDisplayPath(rel),
			Bytes:       append([]byte(nil), raw...),
			Origin:      semantic.SourceOriginDisk,
		}, nil
	}
	clean := filepath.Clean(logicalPath)
	raw, err := os.ReadFile(clean)
	if err != nil {
		return semantic.SourceSnapshot{}, err
	}
	return semantic.SourceSnapshot{
		LogicalPath: clean,
		DisplayPath: projectDisplayPath(p.manifestDir, p.rootDir, clean),
		Bytes:       append([]byte(nil), raw...),
		Origin:      semantic.SourceOriginDisk,
	}, nil
}

func (p projectSourceProvider) ResolveImport(ctx context.Context, importerLogicalPath string, declaredPath string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	resolved := filepath.Clean(filepath.Join(filepath.Dir(importerLogicalPath), declaredPath))
	if selected, ok := library.MatchLockedLibraryImport(declaredPath, resolved, p.lockedSources); ok {
		return selected, nil
	}
	if rel, ok := library.MatchShippedImport(importerLogicalPath, declaredPath, resolved, p.shippedPaths, p.shippedByPath); ok {
		return library.ShippedLogicalPath(rel), nil
	}
	// A known module excluded by the target must not look like a missing file.
	// Explicit existing source paths retain their own exact import authority;
	// backend verification separately rejects Linux operations on other targets.
	for _, meta := range p.unsupported {
		if _, ok := library.MatchShippedImport(importerLogicalPath, declaredPath, resolved,
			[]string{meta.Path}, map[string]bool{meta.Path: true}); ok {
			return "", fmt.Errorf("E-TARGET-CAPABILITY: module %s requires %s (selected %s)", meta.Name, strings.Join(meta.Targets, " or "), p.target)
		}
	}
	return resolved, nil
}

func projectDisplayPath(manifestDir string, rootDir string, absPath string) string {
	rel, err := filepath.Rel(rootDir, absPath)
	if err == nil && rel != "." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".." {
		return filepath.ToSlash(rel)
	}
	rel, err = filepath.Rel(manifestDir, absPath)
	if err == nil {
		return filepath.ToSlash(filepath.Clean(rel))
	}
	return filepath.ToSlash(filepath.Base(absPath))
}
