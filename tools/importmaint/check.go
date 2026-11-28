package importmaint

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sort"

	"waferbyte/wbl/compiler-v3/library"
	"waferbyte/wbl/compiler-v3/project"
	"waferbyte/wbl/compiler-v3/semantic"
)

// Check uses ordinary strict analysis of disk bytes, including its hash-before-
// parse/cycle precedence. It never substitutes the proposed authoring snapshots.
func (e Engine) Check(ctx context.Context, manifest string) error {
	manifest, err := filepath.Abs(manifest)
	if err != nil {
		return err
	}
	raw, id, err := safeRead(manifest)
	if err != nil {
		return err
	}
	m, dir, err := project.LoadManifest(manifest)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(filepath.Join(dir, journalName)); err == nil {
		return problem("E-IMPORT-RECOVERY", dir, "a transaction is present; run wbl-imports recover before checking")
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, err = sourceRoots(m, dir); err != nil {
		return err
	}
	selected, err := project.OpenImportSources(manifest)
	if err != nil {
		return err
	}
	provider := &checkedProvider{base: selected.Provider, snapshots: map[string]semantic.SourceSnapshot{}, identities: map[string]Identity{}}
	_, d := semantic.AnalyzePath(selected.Root, semantic.Options{ModuleAlias: m.Module, LayoutResolver: library.MustCatalogResolver(), SourceProvider: provider, Context: ctx})
	if d != nil {
		return d
	}
	current, now, err := safeRead(manifest)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, current) || id != now {
		return problem("E-IMPORT-CONCURRENT", manifest, "manifest changed during verification")
	}
	paths := make([]string, 0, len(provider.snapshots))
	for path := range provider.snapshots {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		before := provider.snapshots[path]
		if immutable(path) {
			after, err := provider.base.ReadSource(ctx, path)
			if err != nil {
				return err
			}
			if !bytes.Equal(before.Bytes, after.Bytes) {
				return problem("E-IMPORT-CONCURRENT", path, "library source changed during verification")
			}
		} else {
			after, identity, err := safeRead(path)
			if err != nil {
				return err
			}
			if !bytes.Equal(before.Bytes, after) || identity != provider.identities[path] {
				return problem("E-IMPORT-CONCURRENT", path, "source changed during verification")
			}
		}
	}
	return nil
}

type checkedProvider struct {
	base       semantic.SourceProvider
	snapshots  map[string]semantic.SourceSnapshot
	identities map[string]Identity
}

func (p *checkedProvider) ResolveImport(ctx context.Context, from, path string) (string, error) {
	return p.base.ResolveImport(ctx, from, path)
}
func (p *checkedProvider) ReadSource(ctx context.Context, path string) (semantic.SourceSnapshot, error) {
	path = filepath.Clean(path)
	if err := ctx.Err(); err != nil {
		return semantic.SourceSnapshot{}, err
	}
	if existing, ok := p.snapshots[path]; ok {
		return existing, nil
	}
	var snap semantic.SourceSnapshot
	var err error
	if immutable(path) {
		snap, err = p.base.ReadSource(ctx, path)
	} else {
		var id Identity
		snap.Bytes, id, err = safeRead(path)
		p.identities[path] = id
		snap.LogicalPath = path
		snap.DisplayPath = path
		snap.Origin = semantic.SourceOriginDisk
	}
	if err != nil {
		return semantic.SourceSnapshot{}, err
	}
	p.snapshots[path] = snap
	return snap, nil
}
