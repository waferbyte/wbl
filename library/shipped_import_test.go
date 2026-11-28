package library

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExplicitInstalledLibraryRetainsExactFileAuthority(t *testing.T) {
	dir := t.TempDir()
	rel := "std/1.0/sync/sync.wbl"
	old := filepath.Join(dir, "old-sdk", "library", filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(old), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("get from Historical for to value\n    value = 7\ndone\n"), 0644); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{rel: true}
	importer := filepath.Join(dir, "project", "main.wbl")
	if got, ok := MatchShippedImport(importer, "../old-sdk/library/"+rel, old, []string{rel}, known); ok {
		t.Fatalf("explicit old SDK file was replaced by shipped %q", got)
	}
	if got, ok := MatchShippedImport(importer, rel, filepath.Join(dir, rel), []string{rel}, known); !ok || got != rel {
		t.Fatalf("canonical shipped import no longer resolves: %q %v", got, ok)
	}
}

func TestLockedLibraryCanonicalImportAuthority(t *testing.T) {
	dir := t.TempDir()
	rel := "platform/linux/1.0/host.wbl"
	selected := filepath.Join(dir, "SDK with spaces", "library", filepath.FromSlash(rel))
	local := filepath.Join(dir, "app", filepath.FromSlash(rel))
	sources := map[string]string{rel: selected}
	if got, ok := MatchLockedLibraryImport(rel, local, sources); !ok || got != selected {
		t.Fatalf("locked source was not selected: %q %t", got, ok)
	}
	// Missing selected content remains missing; it must not acquire a different
	// authority merely because an embedded module has the same canonical name.
	if _, ok := MatchLockedLibraryImport("../other/"+rel, local, sources); ok {
		t.Fatal("an unrelated explicit path was replaced by the locked module")
	}
	if err := os.MkdirAll(filepath.Dir(local), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(local, []byte("controlled local source"), 0644); err != nil {
		t.Fatal(err)
	}
	if got, ok := MatchLockedLibraryImport(rel, local, sources); !ok || got != local {
		t.Fatalf("explicit local source lost authority: %q %t", got, ok)
	}
}
