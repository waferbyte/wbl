package library

import (
	"encoding/json"
	"testing"

	"waferbyte/wbl/compiler-v3/semantic"
)

func FuzzLibraryIndexAndManifestParser(f *testing.F) {
	f.Add([]byte(`{"schema":"wbl-library-index-v1","languageVersion":"1.0","libraries":[]}`))
	f.Add([]byte(`{"libraries":[{"name":"std.binary","version":"1.0","path":"../../escape","sha256":"bad","publicCalls":["Copy"]}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			t.Skip()
		}
		var index Index
		_ = json.Unmarshal(data, &index)
		for _, meta := range index.Libraries {
			if len(meta.Path) > 4096 || len(meta.PublicCalls) > 4096 {
				t.Skip()
			}
		}
	})
}

func FuzzLayoutCatalogResolver(f *testing.F) {
	f.Add([]byte(`{"schema":"wbl-layout-catalog-v1","catalogID":"fuzz","version":"1.0","targetProfile":"x86_64","entries":[{"view":"EFI_SYSTEM_TABLE","path":["BootServices"],"offset":97,"length":8,"unit":"byte","viewSize":120}]}`))
	f.Add([]byte(`{"schema":"bad","entries":[{"view":"","path":[],"offset":18446744073709551615,"length":9,"unit":"","viewSize":1}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			t.Skip()
		}
		var catalog LayoutCatalog
		if err := json.Unmarshal(data, &catalog); err != nil {
			return
		}
		if len(catalog.Entries) > 4096 {
			t.Skip()
		}
		_ = validateCatalog(catalog)
		resolver := CatalogResolver{catalogs: []LayoutCatalog{catalog}}
		_, _ = resolver.ResolveLayoutPath(semantic.LayoutRequest{Segments: []semantic.LayoutSegment{{Name: "BootServices"}, {Name: "EFI_SYSTEM_TABLE"}}})
	})
}
