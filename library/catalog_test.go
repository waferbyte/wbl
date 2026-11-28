package library

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"waferbyte/wbl/compiler-v3/semantic"
	"waferbyte/wbl/compiler-v3/source"
)

func TestLibraryIndexHashes(t *testing.T) {
	if err := ValidateIndex(); err != nil {
		t.Fatal(err)
	}
}

func TestExternalLibraryRootCorruptionRejected(t *testing.T) {
	root := t.TempDir()
	writeExternalLibraryTree(t, root)
	t.Setenv("WBL_HOME", root)
	if err := ValidateIndex(); err != nil {
		t.Fatalf("external library root rejected before corruption: %v", err)
	}
	path := filepath.Join(root, "library", "std/2.0/binary/binary.wbl")
	if err := os.WriteFile(path, append(mustReadFile(t, path), []byte("\n. package corruption\n")...), 0o644); err != nil {
		t.Fatalf("corrupt installed library: %v", err)
	}
	if err := ValidateIndex(); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("corrupt external installed library was not rejected: %v", err)
	}
}

func TestExternalLibraryRootMissingIndexRejected(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "library"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WBL_HOME", root)
	_, err := LoadIndex()
	if err == nil || !strings.Contains(err.Error(), "LIBRARY_INDEX.json") {
		t.Fatalf("missing external library index was not rejected clearly: %v", err)
	}
}

func TestLayoutCatalogExactHashTamperRejected(t *testing.T) {
	for _, path := range layoutCatalogPaths {
		raw, err := shipped.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := loadLayoutCatalogBytes(path, raw); err != nil {
			t.Fatalf("valid catalog rejected: %v", err)
		}
		tampered := append([]byte(nil), raw...)
		tampered[len(tampered)-2] ^= 0x01
		if _, err := loadLayoutCatalogBytes(path, tampered); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
			t.Fatalf("tampered catalog %s was not rejected by exact hash: %v", path, err)
		}
	}
	if _, err := loadLayoutCatalogBytes("layouts/unknown/catalog.json", []byte("{}")); err == nil || !strings.Contains(err.Error(), "unknown production layout catalog") {
		t.Fatalf("unknown catalog was not rejected: %v", err)
	}
}

func TestLayoutCatalogsValidateAndResolve(t *testing.T) {
	catalogs, err := LoadLayoutCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	if len(catalogs) != 5 {
		t.Fatalf("catalog count = %d, want 5", len(catalogs))
	}
	for _, catalog := range catalogs {
		if catalog.SHA256 == "" {
			t.Fatalf("%s missing content hash", catalog.CatalogID)
		}
	}
	resolver := &CatalogResolver{catalogs: catalogs}
	region, ok := resolver.ResolveLayoutPath(semantic.LayoutRequest{
		File:     "test.wbl",
		ModuleID: "module.0001",
		Segments: []semantic.LayoutSegment{
			{Name: "firmwareVendor"},
			{Name: "systemTable"},
		},
		Span: source.Span{},
	})
	if !ok {
		t.Fatalf("UEFI system table path did not resolve")
	}
	if region.SourceVariable != "systemTable" || region.Offset != "25" || region.Length != "8" || region.Unit != "b" {
		t.Fatalf("unexpected region: %#v", region)
	}
	region, ok = resolver.ResolveLayoutPath(semantic.LayoutRequest{
		File:     "test.wbl",
		ModuleID: "module.0001",
		Segments: []semantic.LayoutSegment{
			{Name: "runtimeServices"},
			{Name: "systemTable"},
		},
		Span: source.Span{},
	})
	if !ok {
		t.Fatalf("UEFI runtime services path did not resolve")
	}
	if region.SourceVariable != "systemTable" || region.Offset != "89" || region.Length != "8" || region.Unit != "b" {
		t.Fatalf("unexpected runtime services region: %#v", region)
	}
	region, ok = resolver.ResolveLayoutPath(semantic.LayoutRequest{
		File:     "test.wbl",
		ModuleID: "module.0001",
		Segments: []semantic.LayoutSegment{
			{Name: "second"},
			{Name: "efiTime"},
		},
		Span: source.Span{},
	})
	if !ok {
		t.Fatalf("UEFI EFI_TIME second path did not resolve")
	}
	if region.SourceVariable != "efiTime" || region.Offset != "7" || region.Length != "1" || region.Unit != "b" {
		t.Fatalf("unexpected EFI_TIME second region: %#v", region)
	}
}

func TestLayoutCatalogIndependentConstants(t *testing.T) {
	catalogs, err := LoadLayoutCatalogs()
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]struct {
		offset uint64
		length uint64
	}{
		"EFI_SYSTEM_TABLE|bootServices":         {97, 8},
		"EFI_SYSTEM_TABLE|runtimeServices":      {89, 8},
		"EFI_SYSTEM_TABLE|numberOfTableEntries": {105, 8},
		"EFI_SYSTEM_TABLE|configurationTable":   {113, 8},
		"EFI_BOOT_SERVICES|stall":               {249, 8},
		"EFI_RUNTIME_SERVICES|getTime":          {25, 8},
		"EFI_TIME|second":                       {7, 1},
		"EFI_MEMORY_DESCRIPTOR|numberOfPages":   {25, 8},
		"ELF64_EHDR|e_entry":                    {25, 8},
		"COFF_FILE_HEADER|machine":              {1, 2},
		"PE_OPTIONAL_HEADER64|subsystem":        {69, 2},
	}
	found := map[string]bool{}
	for _, catalog := range catalogs {
		for _, entry := range catalog.Entries {
			key := entry.View + "|" + strings.Join(entry.Path, ".")
			want, ok := checks[key]
			if !ok {
				continue
			}
			found[key] = true
			if entry.Offset != want.offset || entry.Length != want.length {
				t.Fatalf("%s = %d/%d, want %d/%d", key, entry.Offset, entry.Length, want.offset, want.length)
			}
		}
	}
	for key := range checks {
		if !found[key] {
			t.Fatalf("missing independent constant check target %s", key)
		}
	}
}

func writeExternalLibraryTree(t *testing.T, root string) {
	t.Helper()
	paths := append([]string{"LIBRARY_INDEX.json"}, layoutCatalogPaths...)
	index, err := LoadIndex()
	if err != nil {
		t.Fatal(err)
	}
	for _, meta := range index.Libraries {
		paths = append(paths, meta.Path)
	}
	for _, path := range paths {
		raw, err := shipped.ReadFile(filepath.ToSlash(path))
		if err != nil {
			t.Fatalf("read embedded %s: %v", path, err)
		}
		out := filepath.Join(root, "library", filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(out), err)
		}
		if err := os.WriteFile(out, raw, 0o644); err != nil {
			t.Fatalf("write %s: %v", out, err)
		}
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}
