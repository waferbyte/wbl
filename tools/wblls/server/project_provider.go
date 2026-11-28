package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"waferbyte/wbl/compiler-v3/library"
	"waferbyte/wbl/compiler-v3/project"
	wbltooling "waferbyte/wbl/compiler-v3/tooling"
)

type projectOverlayFile struct {
	logicalPath string
	bytes       []byte
	version     string
}

type projectOverlayProvider struct {
	fallback projectDiskProvider
	mu       sync.RWMutex
	overlays map[string]projectOverlayFile
}

type projectDiskProvider struct {
	manifestDir   string
	rootDir       string
	shippedPaths  []string
	shippedByPath map[string]bool
	lockedSources map[string]string
	target        string
	unsupported   []library.LibraryMeta
}

func newProjectAnalysisSession(manifestPath string) (analysisSession, error) {
	manifest, dir, err := project.LoadManifest(manifestPath)
	if err != nil {
		return analysisSession{}, err
	}
	if _, err := project.ValidateManifest(manifest, dir, "", ""); err != nil {
		return analysisSession{}, err
	}
	root := cleanProjectPath(dir, manifest.Root)
	provider, err := newProjectOverlayProvider(manifest, dir, root)
	if err != nil {
		return analysisSession{}, err
	}
	session, err := wbltooling.NewSession(wbltooling.SessionOptions{RootPath: root, ModuleAlias: manifest.Module, Provider: provider})
	if err != nil {
		return analysisSession{}, err
	}
	return analysisSession{session: session, overlay: provider}, nil
}

func newProjectOverlayProvider(manifest project.Manifest, manifestDir string, rootAbs string) (*projectOverlayProvider, error) {
	paths, byPath, lockedSources, err := lockedLibraryPaths(manifest, manifestDir)
	if err != nil {
		return nil, err
	}
	index, err := library.LoadIndex()
	if err != nil {
		return nil, err
	}
	var unsupported []library.LibraryMeta
	for _, meta := range index.Libraries {
		if manifest.Target != "" && !libraryAppliesToTarget(meta, manifest.Target) {
			unsupported = append(unsupported, meta)
		}
	}
	return &projectOverlayProvider{
		fallback: projectDiskProvider{
			manifestDir:   manifestDir,
			rootDir:       filepath.Dir(rootAbs),
			shippedPaths:  paths,
			shippedByPath: byPath,
			lockedSources: lockedSources,
			target:        manifest.Target,
			unsupported:   unsupported,
		},
		overlays: map[string]projectOverlayFile{},
	}, nil
}

func (p *projectOverlayProvider) SetOverlay(logicalPath string, bytes []byte, version string) error {
	clean, err := canonicalPath(logicalPath)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.overlays[clean] = projectOverlayFile{logicalPath: clean, bytes: append([]byte(nil), bytes...), version: version}
	return nil
}

func (p *projectOverlayProvider) ReadSource(ctx context.Context, logicalPath string) (wbltooling.SourceSnapshot, error) {
	if _, ok := library.ShippedPathFromLogical(logicalPath); !ok {
		clean, err := canonicalPath(logicalPath)
		if err != nil {
			return wbltooling.SourceSnapshot{}, err
		}
		p.mu.RLock()
		overlay, ok := p.overlays[clean]
		p.mu.RUnlock()
		if ok {
			if err := p.fallback.validateSourceTarget(overlay.bytes); err != nil {
				return wbltooling.SourceSnapshot{}, err
			}
			return wbltooling.SourceSnapshot{
				LogicalPath: overlay.logicalPath,
				DisplayPath: projectDisplayPath(p.fallback.manifestDir, p.fallback.rootDir, clean),
				SHA256:      sha256Hex(overlay.bytes),
				Origin:      wbltooling.SourceOriginOverlay,
				Version:     overlay.version,
				Bytes:       append([]byte(nil), overlay.bytes...),
			}, nil
		}
	}
	return p.fallback.ReadSource(ctx, logicalPath)
}

func (p *projectOverlayProvider) ResolveImport(ctx context.Context, importerLogicalPath string, declaredPath string) (string, error) {
	return p.fallback.ResolveImport(ctx, importerLogicalPath, declaredPath)
}

func (p projectDiskProvider) ReadSource(ctx context.Context, logicalPath string) (wbltooling.SourceSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return wbltooling.SourceSnapshot{}, err
	}
	if rel, ok := library.ShippedPathFromLogical(logicalPath); ok {
		raw, err := library.ReadShipped(rel)
		if err != nil {
			return wbltooling.SourceSnapshot{}, err
		}
		if err := p.validateSourceTarget(raw); err != nil {
			return wbltooling.SourceSnapshot{}, err
		}
		return wbltooling.SourceSnapshot{
			LogicalPath: library.ShippedLogicalPath(rel),
			DisplayPath: library.ShippedDisplayPath(rel),
			SHA256:      sha256Hex(raw),
			Origin:      wbltooling.SourceOriginDisk,
			Bytes:       append([]byte(nil), raw...),
		}, nil
	}
	clean, err := canonicalPath(logicalPath)
	if err != nil {
		return wbltooling.SourceSnapshot{}, err
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		return wbltooling.SourceSnapshot{}, err
	}
	if err := p.validateSourceTarget(raw); err != nil {
		return wbltooling.SourceSnapshot{}, err
	}
	return wbltooling.SourceSnapshot{
		LogicalPath: clean,
		DisplayPath: projectDisplayPath(p.manifestDir, p.rootDir, clean),
		SHA256:      sha256Hex(raw),
		Origin:      wbltooling.SourceOriginDisk,
		Bytes:       append([]byte(nil), raw...),
	}, nil
}

// Target membership comes from the compiler's exact public catalog. Explicit
// installed paths have the same restrictions as embedded shipped sources; a
// caller's unrelated same-name source is never classified by its filename.
func (p projectDiskProvider) validateSourceTarget(raw []byte) error {
	hash := sha256Hex(raw)
	for _, meta := range p.unsupported {
		if hash == meta.SHA256 {
			return p.unsupportedTarget(meta)
		}
	}
	return nil
}

func (p projectDiskProvider) unsupportedTarget(meta library.LibraryMeta) error {
	return fmt.Errorf("E-TARGET-CAPABILITY: module %s requires %s (selected %s)", meta.Name, strings.Join(meta.Targets, " or "), p.target)
}

func (p projectDiskProvider) ResolveImport(ctx context.Context, importerLogicalPath string, declaredPath string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	resolved := filepath.Clean(filepath.Join(filepath.Dir(importerLogicalPath), filepath.FromSlash(declaredPath)))
	if selected, ok := library.MatchLockedLibraryImport(declaredPath, resolved, p.lockedSources); ok {
		return selected, nil
	}
	if rel, ok := library.MatchShippedImport(importerLogicalPath, declaredPath, resolved, p.shippedPaths, p.shippedByPath); ok {
		return library.ShippedLogicalPath(rel), nil
	}
	for _, meta := range p.unsupported {
		if _, ok := library.MatchShippedImport(importerLogicalPath, declaredPath, resolved,
			[]string{meta.Path}, map[string]bool{meta.Path: true}); ok {
			return "", p.unsupportedTarget(meta)
		}
	}
	return resolved, nil
}

func lockedLibraryPaths(manifest project.Manifest, manifestDir string) ([]string, map[string]bool, map[string]string, error) {
	if err := library.ValidateIndex(); err != nil {
		return nil, nil, nil, fmt.Errorf("validate shipped library index: %w", err)
	}
	index, err := library.LoadIndex()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load shipped library index: %w", err)
	}
	byName := map[string]library.LibraryMeta{}
	for _, meta := range index.Libraries {
		byName[meta.Name+"@"+meta.Version] = meta
	}
	need := map[string]project.DependencySpec{}
	for _, dep := range manifest.Dependencies {
		key := dep.Name + "@" + dep.Version
		need[key] = dep
	}
	for _, meta := range index.Libraries {
		if !libraryAppliesToTarget(meta, manifest.Target) {
			continue
		}
		key := meta.Name + "@" + meta.Version
		if _, ok := need[key]; !ok {
			need[key] = project.DependencySpec{Name: meta.Name, Version: meta.Version, SHA256: meta.SHA256}
		}
	}

	byPath := map[string]bool{}
	lockedSources := map[string]string{}
	var paths []string
	var keys []string
	for key := range need {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		dep := need[key]
		meta, hasShipped := byName[key]
		if !hasShipped {
			continue
		}
		if dep.Path != "" {
			lockedSources[meta.Path] = cleanProjectPath(manifestDir, dep.Path)
			continue
		}
		if source, ok := findLibraryRoot(manifestDir, manifest.LibraryRoots, meta.Path, dep.SHA256); ok {
			lockedSources[meta.Path] = source
			continue
		}
		if dep.SHA256 != "" && !strings.EqualFold(dep.SHA256, meta.SHA256) {
			continue
		}
		rel := filepath.ToSlash(filepath.Clean(meta.Path))
		if rel == "." || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
			continue
		}
		if !byPath[rel] {
			byPath[rel] = true
			paths = append(paths, rel)
		}
	}
	sort.Strings(paths)
	return paths, byPath, lockedSources, nil
}

func findLibraryRoot(manifestDir string, roots []string, rel string, expected string) (string, bool) {
	if strings.TrimSpace(rel) == "" {
		return "", false
	}
	for _, root := range roots {
		candidate := cleanProjectPath(manifestDir, filepath.Join(root, filepath.FromSlash(rel)))
		raw, err := os.ReadFile(candidate)
		if err != nil {
			continue
		}
		actual := sha256Hex(raw)
		if expected != "" && !strings.EqualFold(expected, actual) {
			continue
		}
		return candidate, true
	}
	return "", false
}

func libraryAppliesToTarget(meta library.LibraryMeta, target string) bool {
	for _, t := range meta.Targets {
		if t == "portable" || t == "x86_64" || t == target {
			return true
		}
	}
	return false
}

func cleanProjectPath(dir string, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Clean(filepath.Join(dir, path))
}

func canonicalPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("empty source path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

func projectDisplayPath(manifestDir string, rootDir string, absPath string) string {
	rel, err := filepath.Rel(rootDir, absPath)
	if err == nil && rel != "." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".." {
		return filepath.ToSlash(filepath.Clean(rel))
	}
	rel, err = filepath.Rel(manifestDir, absPath)
	if err == nil {
		return filepath.ToSlash(filepath.Clean(rel))
	}
	return filepath.ToSlash(filepath.Base(absPath))
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
