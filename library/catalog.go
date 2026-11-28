// Package library contains shipped WBL public-library metadata and production
// layout catalogs. It deliberately remains outside the universal WBL grammar.
package library

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"waferbyte/wbl/compiler-v3/semantic"
)

//go:embed LIBRARY_INDEX.json layouts/*/catalog.json std/1.0/*/*.wbl std/2.0/*/*.wbl target/x86_64/1.0/*.wbl platform/*/1.0/*.wbl platform/*/2.0/*.wbl
var shipped embed.FS

type Index struct {
	Schema          string        `json:"schema"`
	LanguageVersion string        `json:"languageVersion"`
	Libraries       []LibraryMeta `json:"libraries"`
}

type LibraryMeta struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Path         string   `json:"path"`
	SHA256       string   `json:"sha256"`
	License      string   `json:"license"`
	Targets      []string `json:"targets"`
	Dependencies []string `json:"dependencies"`
	PublicCalls  []string `json:"publicCalls"`
}

type LayoutCatalog struct {
	Schema        string        `json:"schema"`
	CatalogID     string        `json:"catalogID"`
	Version       string        `json:"version"`
	TargetProfile string        `json:"targetProfile"`
	Entries       []LayoutEntry `json:"entries"`
	SHA256        string        `json:"-"`
}

type LayoutEntry struct {
	View     string   `json:"view"`
	Path     []string `json:"path"`
	Offset   uint64   `json:"offset"`
	Length   uint64   `json:"length"`
	Unit     string   `json:"unit"`
	ViewSize uint64   `json:"viewSize"`
}

type CatalogResolver struct {
	catalogs []LayoutCatalog
}

var layoutCatalogPaths = []string{
	"layouts/x86_64/catalog.json",
	"layouts/uefi_x86_64/catalog.json",
	"layouts/elf64/catalog.json",
	"layouts/coff_amd64/catalog.json",
	"layouts/pe32plus/catalog.json",
}

var expectedLayoutCatalogSHA256 = map[string]string{
	"layouts/x86_64/catalog.json":      "17979f5177afaa2bd731661e99afce12c900964542f63398ec4a2edb5ff5b904",
	"layouts/uefi_x86_64/catalog.json": "b2a206696cab71093838edeeb14a99def80d54c89a9c6c9d74adcbf5668e93da",
	"layouts/elf64/catalog.json":       "2bdfd8f5ff3881dcccf903a267736cee32477610ce79980727206854b5eed226",
	"layouts/coff_amd64/catalog.json":  "ff7677002345457a370c2a63610d9702c4b87a0bca8d724d093696e42aa46a9e",
	"layouts/pe32plus/catalog.json":    "418eff8218d03d8bbd156fa17db10053a9b0e925c08848c1101ff5fe98a7f9cc",
}

func LoadIndex() (Index, error) {
	raw, err := IndexBytes()
	if err != nil {
		return Index{}, err
	}
	var index Index
	if err := json.Unmarshal(raw, &index); err != nil {
		return Index{}, err
	}
	return index, nil
}

func IndexBytes() ([]byte, error) {
	if root, ok := externalLibraryRoot(); ok {
		raw, err := os.ReadFile(filepath.Join(root, "LIBRARY_INDEX.json"))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(root, "LIBRARY_INDEX.json"), err)
		}
		return raw, nil
	}
	raw, err := shipped.ReadFile("LIBRARY_INDEX.json")
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), raw...), nil
}

func IndexSHA256() (string, error) {
	raw, err := IndexBytes()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func ReadShipped(path string) ([]byte, error) {
	if root, ok := externalLibraryRoot(); ok {
		clean := filepath.Clean(filepath.FromSlash(path))
		if clean == "." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
			return nil, fmt.Errorf("invalid shipped library path %q", path)
		}
		raw, err := os.ReadFile(filepath.Join(root, clean))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(root, clean), err)
		}
		return raw, nil
	}
	raw, err := shipped.ReadFile(filepath.ToSlash(path))
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), raw...), nil
}

func ValidateIndex() error {
	index, err := LoadIndex()
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, entry := range index.Libraries {
		key := entry.Name + "@" + entry.Version
		if seen[key] {
			return fmt.Errorf("duplicate library metadata %s", key)
		}
		seen[key] = true
		raw, err := ReadShipped(entry.Path)
		if err != nil {
			return fmt.Errorf("%s: %w", entry.Path, err)
		}
		sum := sha256.Sum256(raw)
		actual := hex.EncodeToString(sum[:])
		if actual != entry.SHA256 {
			return fmt.Errorf("%s hash mismatch: manifest %s actual %s", entry.Name, entry.SHA256, actual)
		}
	}
	return nil
}

func LoadLayoutCatalogs() ([]LayoutCatalog, error) {
	out := make([]LayoutCatalog, 0, len(layoutCatalogPaths))
	for _, path := range layoutCatalogPaths {
		raw, err := ReadShipped(path)
		if err != nil {
			return nil, err
		}
		catalog, err := loadLayoutCatalogBytes(path, raw)
		if err != nil {
			return nil, err
		}
		out = append(out, catalog)
	}
	return out, nil
}

func externalLibraryRoot() (string, bool) {
	if root := strings.TrimSpace(os.Getenv("WBL_HOME")); root != "" {
		return filepath.Join(root, "library"), true
	}
	exe, err := os.Executable()
	if err != nil {
		return "", false
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	exeDir := filepath.Dir(exe)
	candidates := []string{
		filepath.Join(exeDir, "..", "library"),
		filepath.Join(exeDir, "library"),
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return filepath.Clean(candidate), true
		}
	}
	return "", false
}

func loadLayoutCatalogBytes(path string, raw []byte) (LayoutCatalog, error) {
	sum := sha256.Sum256(raw)
	actual := hex.EncodeToString(sum[:])
	expected, ok := expectedLayoutCatalogSHA256[path]
	if !ok {
		return LayoutCatalog{}, fmt.Errorf("%s: unknown production layout catalog", path)
	}
	if actual != expected {
		return LayoutCatalog{}, fmt.Errorf("%s: catalog hash mismatch: expected %s actual %s", path, expected, actual)
	}
	var catalog LayoutCatalog
	if err := json.Unmarshal(raw, &catalog); err != nil {
		return LayoutCatalog{}, fmt.Errorf("%s: %w", path, err)
	}
	catalog.SHA256 = actual
	if err := validateCatalog(catalog); err != nil {
		return LayoutCatalog{}, fmt.Errorf("%s: %w", path, err)
	}
	return catalog, nil
}

func NewCatalogResolver() (*CatalogResolver, error) {
	catalogs, err := LoadLayoutCatalogs()
	if err != nil {
		return nil, err
	}
	return &CatalogResolver{catalogs: catalogs}, nil
}

func MustCatalogResolver() *CatalogResolver {
	resolver, err := NewCatalogResolver()
	if err != nil {
		panic(err)
	}
	return resolver
}

func (r *CatalogResolver) ResolveLayoutPath(request semantic.LayoutRequest) (semantic.LayoutRegion, bool) {
	if r == nil || len(request.Segments) < 2 {
		return semantic.LayoutRegion{}, false
	}
	root := request.Segments[len(request.Segments)-1].Name
	path := make([]string, 0, len(request.Segments)-1)
	for _, segment := range request.Segments[:len(request.Segments)-1] {
		path = append(path, segment.Name)
	}
	views := viewsForRoot(root)
	for _, catalog := range r.catalogs {
		for _, entry := range catalog.Entries {
			if !viewMatches(entry.View, views) || !samePath(entry.Path, path) {
				continue
			}
			return semantic.LayoutRegion{
				SourceVariable: root,
				Offset:         fmt.Sprintf("%d", entry.Offset),
				Length:         fmt.Sprintf("%d", entry.Length),
				Unit:           entry.Unit,
			}, true
		}
	}
	return semantic.LayoutRegion{}, false
}

func validateCatalog(catalog LayoutCatalog) error {
	if catalog.Schema != "wbl-layout-catalog-v1" {
		return fmt.Errorf("unsupported schema %q", catalog.Schema)
	}
	seen := map[string]bool{}
	for _, entry := range catalog.Entries {
		if entry.View == "" || len(entry.Path) == 0 {
			return fmt.Errorf("layout entry missing view/path")
		}
		if entry.Unit == "" {
			return fmt.Errorf("%s.%s missing unit", entry.View, strings.Join(entry.Path, "."))
		}
		if entry.Offset == 0 || entry.Length == 0 {
			return fmt.Errorf("%s.%s has non-positive one-based offset/length", entry.View, strings.Join(entry.Path, "."))
		}
		end := entry.Offset + entry.Length - 1
		if end < entry.Offset || (entry.ViewSize != 0 && end > entry.ViewSize) {
			return fmt.Errorf("%s.%s range %d..%d exceeds view size %d", entry.View, strings.Join(entry.Path, "."), entry.Offset, end, entry.ViewSize)
		}
		key := entry.View + "|" + strings.Join(entry.Path, "/")
		if seen[key] {
			return fmt.Errorf("duplicate layout path %s", key)
		}
		seen[key] = true
	}
	return nil
}

func viewsForRoot(root string) []string {
	lower := strings.ToLower(root)
	switch lower {
	case "systemtable", "efi_system_table":
		return []string{"EFI_SYSTEM_TABLE"}
	case "bootservices", "efi_boot_services":
		return []string{"EFI_BOOT_SERVICES"}
	case "runtimeservices", "efi_runtime_services":
		return []string{"EFI_RUNTIME_SERVICES"}
	case "memorydescriptor", "efi_memory_descriptor":
		return []string{"EFI_MEMORY_DESCRIPTOR"}
	case "efitime", "efi_time":
		return []string{"EFI_TIME"}
	case "configurationtable", "efi_configuration_table":
		return []string{"EFI_CONFIGURATION_TABLE"}
	case "loadedimage", "efi_loaded_image_protocol":
		return []string{"EFI_LOADED_IMAGE_PROTOCOL"}
	case "gdtr", "idtr", "descriptorpointer":
		return []string{"descriptor_table_pointer"}
	case "gdt", "gdtdescriptor":
		return []string{"gdt_descriptor"}
	case "idtgate":
		return []string{"idt_gate"}
	case "tss", "tss64":
		return []string{"tss64"}
	case "pageentry", "pml4e", "pdpte", "pde", "pte":
		return []string{"page_entry"}
	case "elfheader":
		return []string{"ELF64_EHDR"}
	case "programheader":
		return []string{"ELF64_PHDR"}
	case "sectionheader":
		return []string{"ELF64_SHDR", "COFF_SECTION_HEADER", "PE_SECTION_HEADER"}
	case "elfsymbol":
		return []string{"ELF64_SYM"}
	case "rela":
		return []string{"ELF64_RELA"}
	case "coffheader":
		return []string{"COFF_FILE_HEADER"}
	case "coffrelocation":
		return []string{"COFF_RELOCATION"}
	case "coffsymbol":
		return []string{"COFF_SYMBOL"}
	case "dosheader":
		return []string{"DOS_HEADER"}
	case "peoptionalheader":
		return []string{"PE_OPTIONAL_HEADER64"}
	case "perelocblock":
		return []string{"PE_BASE_RELOCATION_BLOCK"}
	default:
		return []string{root}
	}
}

func viewMatches(view string, candidates []string) bool {
	for _, candidate := range candidates {
		if strings.EqualFold(view, candidate) {
			return true
		}
	}
	return false
}

func samePath(left []string, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if !strings.EqualFold(left[i], right[i]) {
			return false
		}
	}
	return true
}
