// Package project implements WBL V3-14 project manifests, deterministic
// lockfiles, source maps, and the project-local compiler cache. It wraps the
// existing compiler pipeline without adding source-language package syntax.
package project

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"waferbyte/wbl/compiler-v3/debugintrospection"
	core "waferbyte/wbl/compiler-v3/ir"
	"waferbyte/wbl/compiler-v3/library"
	"waferbyte/wbl/compiler-v3/semantic"
	"waferbyte/wbl/compiler-v3/systemdebugmap"
	"waferbyte/wbl/compiler-v3/target/x86_64/elf"
	"waferbyte/wbl/compiler-v3/target/x86_64/freestanding"
	"waferbyte/wbl/compiler-v3/target/x86_64/linuxhosted"
	"waferbyte/wbl/compiler-v3/target/x86_64/machine"
	"waferbyte/wbl/compiler-v3/target/x86_64/pe"
	"waferbyte/wbl/compiler-v3/target/x86_64/uefi"
	"waferbyte/wbl/compiler-v3/token"
)

const (
	SchemaManifest = "wbl-project-v1"
	SchemaLock     = "wbl-lock-v1"
	SchemaMap      = "wbl-source-map-v1"
	SchemaCache    = "wbl-module-token-cache-v1"

	ModuleTokenCacheVersion = "1"

	CompilerVersion = "wblc 1.2.0"
	LanguageVersion = "1.2"

	ProfileDebug   = "debug"
	ProfileRelease = "release"
	ProfileChecked = "checked"

	ExitSuccess    = 0
	ExitDiagnostic = 1
	ExitConfig     = 2
	ExitInternal   = 3
)

type Manifest struct {
	Schema          string           `json:"schema"`
	Name            string           `json:"name"`
	Version         string           `json:"version"`
	Root            string           `json:"root"`
	Module          string           `json:"module"`
	Target          string           `json:"target"`
	Entry           string           `json:"entry"`
	EntryKind       string           `json:"entryKind"`
	Sources         []string         `json:"sources"`
	LibraryRoots    []string         `json:"libraryRoots"`
	Dependencies    []DependencySpec `json:"dependencies"`
	LayoutCatalogs  []CatalogSpec    `json:"layoutCatalogs"`
	Profile         string           `json:"profile"`
	Output          string           `json:"output"`
	Optimization    string           `json:"optimization"`
	DebugMetadata   *bool            `json:"debugMetadata,omitempty"`
	DebugRendezvous string           `json:"debugRendezvous,omitempty"`
	Cache           CacheConfig      `json:"cache"`
}

type CacheConfig struct {
	Enabled bool   `json:"enabled"`
	Path    string `json:"path"`
}

type DependencySpec struct {
	Alias   string `json:"alias"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Path    string `json:"path,omitempty"`
	SHA256  string `json:"sha256"`
}

type CatalogSpec struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Profile string `json:"profile"`
	SHA256  string `json:"sha256"`
}

type Lockfile struct {
	Schema          string        `json:"schema"`
	Compiler        string        `json:"compiler"`
	LanguageVersion string        `json:"languageVersion"`
	ProjectName     string        `json:"projectName"`
	ProjectVersion  string        `json:"projectVersion"`
	Target          string        `json:"target"`
	Profile         string        `json:"profile"`
	Root            LockSource    `json:"root"`
	Sources         []LockSource  `json:"sources"`
	Libraries       []LockLibrary `json:"libraries"`
	LayoutCatalogs  []LockCatalog `json:"layoutCatalogs"`
	Options         LockOptions   `json:"options"`
}

type LockOptions struct {
	Optimization    string `json:"optimization"`
	DebugMetadata   bool   `json:"debugMetadata"`
	DebugRendezvous string `json:"debugRendezvous,omitempty"`
}

type LockSource struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type LockLibrary struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Source  string `json:"source"`
	Path    string `json:"path"`
}

type LockCatalog struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Profile string `json:"profile"`
	SHA256  string `json:"sha256"`
}

type SourceMap struct {
	Schema         string        `json:"schema"`
	FormatVersion  string        `json:"formatVersion"`
	Language       string        `json:"language"`
	Compiler       string        `json:"compiler"`
	ArtifactSHA256 string        `json:"artifactSHA256"`
	Target         string        `json:"target"`
	Profile        string        `json:"profile"`
	AddressUnit    string        `json:"addressUnit"`
	Sources        []LockSource  `json:"sources"`
	Functions      []FunctionMap `json:"functions"`
	Ranges         []RangeMap    `json:"ranges"`
	VariableViews  *ViewLayout   `json:"variableViews,omitempty"`
}

type ViewLayout struct {
	Version       uint64 `json:"version"`
	Tags          uint64 `json:"tags"`
	Payloads      uint64 `json:"payloads"`
	Used          uint64 `json:"used"`
	Registry      uint64 `json:"registry"`
	RegistryCount uint64 `json:"registryCount"`
	BlockCount    uint64 `json:"blockCount"`
	Ticket        uint64 `json:"ticket"`
}

func viewLayout(encoded machine.EncodedProgram) *ViewLayout {
	for _, s := range encoded.Symbols {
		if s.Name == "wbl_view_debug_layout" {
			for _, sec := range encoded.Sections {
				if sec.Name == s.Section && s.Offset >= 0 && s.Offset+64 <= len(sec.Bytes) {
					b := sec.Bytes[s.Offset : s.Offset+64]
					v := make([]uint64, 8)
					for i := range v {
						v[i] = binary.LittleEndian.Uint64(b[i*8:])
					}
					return &ViewLayout{v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]}
				}
			}
		}
	}
	return nil
}

type FunctionMap struct {
	Symbol     string `json:"symbol"`
	ModuleID   string `json:"moduleID"`
	ModulePath string `json:"modulePath"`
	FunctionID string `json:"functionID"`
	Function   string `json:"function"`
	CallKind   string `json:"callKind"`
	Address    uint64 `json:"address"`
	Size       uint64 `json:"size"`
	Line       int    `json:"line"`
	Column     int    `json:"column"`
	EndLine    int    `json:"endLine"`
	EndColumn  int    `json:"endColumn"`
}

type RangeMap struct {
	Section     string `json:"section,omitempty"`
	Address     uint64 `json:"address"`
	Size        uint64 `json:"size"`
	ModuleID    string `json:"moduleID"`
	ModulePath  string `json:"modulePath"`
	FunctionID  string `json:"functionID"`
	Function    string `json:"function"`
	CallKind    string `json:"callKind"`
	StartOffset int    `json:"startOffset"`
	EndOffset   int    `json:"endOffset"`
	Line        int    `json:"line"`
	Column      int    `json:"column"`
	EndLine     int    `json:"endLine"`
	EndColumn   int    `json:"endColumn"`
	Generated   bool   `json:"generated"`
	Internal    string `json:"internal,omitempty"`
}

type BuildOptions struct {
	ManifestPath    string
	Profile         string
	Output          string
	Diagnostics     string
	Verbose         bool
	Quiet           bool
	NoCache         bool
	DebugRendezvous string
}

type BuildResult struct {
	Target       string
	Profile      string
	Output       string
	ArtifactSize int64
	ArtifactSHA  string
	Modules      int
	Elapsed      time.Duration
	CacheKey     string
	CacheHit     bool
	LockPath     string
	SourceMap    string
	Timings      []StageTiming
	ModuleCache  ModuleCacheStats
}

type ImportVerifyResult struct {
	Project        string
	Sources        int
	Modules        int
	Libraries      int
	LayoutCatalogs int
}

type ModuleCacheStats struct {
	Hits           int
	Misses         int
	Writes         int
	Corrupt        int
	HitModules     []string
	MissModules    []string
	WrittenModules []string
	CorruptModules []string
}

type StageTiming struct {
	Name    string        `json:"name"`
	Elapsed time.Duration `json:"-"`
	Millis  int64         `json:"millis"`
}

type resolvedProject struct {
	Manifest        Manifest
	ManifestDir     string
	RootAbs         string
	OutputAbs       string
	LockAbs         string
	CacheDir        string
	Profile         string
	DebugMetadata   bool
	DebugRendezvous string
	Lock            Lockfile
}

func LoadManifest(path string) (Manifest, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, "", fmt.Errorf("E-BUILD-MANIFEST-READ: read project manifest: %w", err)
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return Manifest{}, "", err
	}
	var manifest Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return Manifest{}, "", fmt.Errorf("E-BUILD-MANIFEST-JSON: malformed project manifest: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return Manifest{}, "", fmt.Errorf("E-BUILD-MANIFEST-PATH: resolve manifest path: %w", err)
	}
	return manifest, filepath.Dir(abs), nil
}

func ValidateManifest(manifest Manifest, dir string, overrideProfile string, overrideOutput string) (resolvedProject, error) {
	return validateManifest(manifest, dir, overrideProfile, overrideOutput, "")
}

func validateManifest(manifest Manifest, dir string, overrideProfile string, overrideOutput string, overrideDebugRendezvous string) (resolvedProject, error) {
	var errs []string
	require := func(field string, value string) {
		if strings.TrimSpace(value) == "" {
			errs = append(errs, field+" is required")
		}
	}
	if manifest.Schema != "" && manifest.Schema != SchemaManifest {
		errs = append(errs, fmt.Sprintf("unsupported schema %q", manifest.Schema))
	}
	require("name", manifest.Name)
	require("version", manifest.Version)
	require("root", manifest.Root)
	require("module", manifest.Module)
	require("target", manifest.Target)
	require("entry", manifest.Entry)
	require("entryKind", manifest.EntryKind)
	require("output", manifest.Output)
	profile := manifest.Profile
	if overrideProfile != "" {
		profile = overrideProfile
	}
	if profile == "" {
		errs = append(errs, "profile is required")
	} else if !validProfile(profile) {
		errs = append(errs, fmt.Sprintf("unsupported profile %q", profile))
	}
	if manifest.EntryKind != "" && manifest.EntryKind != "get" && manifest.EntryKind != "set" {
		errs = append(errs, "entryKind must be get or set")
	}
	if !validTarget(manifest.Target) {
		errs = append(errs, fmt.Sprintf("unsupported target %q", manifest.Target))
	}
	debugRendezvous := strings.TrimSpace(manifest.DebugRendezvous)
	if overrideDebugRendezvous != "" {
		debugRendezvous = overrideDebugRendezvous
	}
	if debugRendezvous != "" {
		if debugRendezvous != "qemu" {
			errs = append(errs, fmt.Sprintf("unsupported debugRendezvous %q", debugRendezvous))
		}
		if manifest.Target == linuxhosted.TargetName {
			errs = append(errs, "debug rendezvous is only supported for x86_64-uefi and x86_64-freestanding")
		}
		if profile != ProfileDebug {
			errs = append(errs, "debug rendezvous requires debug profile")
		}
	}
	rootAbs := cleanProjectPath(dir, manifest.Root)
	if manifest.Root != "" {
		if st, err := os.Stat(rootAbs); err != nil || st.IsDir() {
			errs = append(errs, fmt.Sprintf("root %q must be an existing WBL file", manifest.Root))
		}
	}
	if len(manifest.Sources) == 0 {
		errs = append(errs, "sources must list at least one source root")
	}
	for _, src := range manifest.Sources {
		abs := cleanProjectPath(dir, src)
		if st, err := os.Stat(abs); err != nil || !st.IsDir() {
			errs = append(errs, fmt.Sprintf("source root %q must be an existing directory", src))
		}
	}
	aliases := map[string]string{}
	for _, dep := range manifest.Dependencies {
		if dep.Alias == "" {
			errs = append(errs, "dependency alias is required")
		}
		if dep.Name == "" {
			errs = append(errs, "dependency name is required")
		}
		if prev, ok := aliases[dep.Alias]; ok {
			errs = append(errs, fmt.Sprintf("duplicate dependency alias %q for %s and %s", dep.Alias, prev, dep.Name))
		}
		aliases[dep.Alias] = dep.Name
	}
	output := manifest.Output
	if overrideOutput != "" {
		output = overrideOutput
	}
	outputAbs := cleanProjectPath(dir, output)
	if st, err := os.Stat(outputAbs); err == nil && st.IsDir() {
		errs = append(errs, fmt.Sprintf("output %q is a directory", output))
	}
	cacheDir := cleanProjectPath(dir, manifest.Cache.Path)
	if manifest.Cache.Path == "" {
		cacheDir = filepath.Join(dir, ".wbl-cache")
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		return resolvedProject{}, fmt.Errorf("E-BUILD-PROJECT: %s", strings.Join(errs, "; "))
	}
	debugMetadata := profile == ProfileDebug || profile == ProfileChecked
	if manifest.DebugMetadata != nil {
		debugMetadata = *manifest.DebugMetadata
	}
	rp := resolvedProject{
		Manifest:        manifest,
		ManifestDir:     dir,
		RootAbs:         rootAbs,
		OutputAbs:       outputAbs,
		LockAbs:         filepath.Join(dir, "wbl.lock"),
		CacheDir:        cacheDir,
		Profile:         profile,
		DebugMetadata:   debugMetadata,
		DebugRendezvous: debugRendezvous,
	}
	lock, err := BuildLockfile(rp)
	if err != nil {
		return resolvedProject{}, err
	}
	rp.Lock = lock
	return rp, nil
}

func BuildProject(options BuildOptions) (BuildResult, error) {
	start := time.Now()
	timings := stageTimer{}
	timings.start("manifest-lock")
	manifest, dir, err := LoadManifest(options.ManifestPath)
	if err != nil {
		return BuildResult{}, err
	}
	rp, err := validateManifest(manifest, dir, options.Profile, options.Output, options.DebugRendezvous)
	if err != nil {
		return BuildResult{}, err
	}
	cacheKey, err := CacheKey(rp)
	if err != nil {
		return BuildResult{}, err
	}
	timings.stop()
	useCache := rp.Manifest.Cache.Enabled && !options.NoCache
	var moduleCache *moduleTokenCache
	var tokenCache semantic.TokenCache
	if useCache {
		moduleCache = newModuleTokenCache(filepath.Join(rp.CacheDir, "modules"))
		tokenCache = moduleCache
	}
	timings.start("frontend")
	provider, err := newProjectSourceProvider(rp)
	if err != nil {
		return BuildResult{}, err
	}
	result, diag := semantic.AnalyzePath(rp.RootAbs, semantic.Options{ModuleAlias: rp.Manifest.Module, LayoutResolver: library.MustCatalogResolver(), SourceProvider: provider, TokenCache: tokenCache})
	if diag != nil {
		return BuildResult{}, diag
	}
	timings.stop()
	timings.start("core-ir")
	program, err := core.Lower(result.Program)
	if err != nil {
		return BuildResult{}, fmt.Errorf("E-IR-LOWER: lower Core IR: %w", err)
	}
	if err := core.Verify(program); err != nil {
		return BuildResult{}, fmt.Errorf("E-IR-VERIFY: verify Core IR: %w", err)
	}
	timings.stop()
	moduleCacheStats := ModuleCacheStats{}
	if moduleCache != nil {
		moduleCacheStats = moduleCache.Stats()
	}
	cacheHit := moduleCacheStats.Hits > 0
	timings.start("target")
	encoded, image, addressUnit, err := buildArtifact(program, rp)
	if err != nil {
		return BuildResult{}, err
	}
	timings.stop()
	timings.start("write")
	if err := os.MkdirAll(filepath.Dir(rp.OutputAbs), 0o755); err != nil {
		return BuildResult{}, fmt.Errorf("E-IO-MKDIR: create output directory: %w", err)
	}
	perm := os.FileMode(0o644)
	if rp.Manifest.Target == linuxhosted.TargetName {
		perm = 0o755
	}
	if err := writeFileAtomic(rp.OutputAbs, image, perm); err != nil {
		return BuildResult{}, fmt.Errorf("E-IO-WRITE: write artifact: %w", err)
	}
	artifactSHA := sha256Hex(image)
	if err := WriteLockfile(rp.LockAbs, rp.Lock); err != nil {
		return BuildResult{}, err
	}
	mapPath := ""
	if rp.DebugMetadata {
		mapPath = rp.OutputAbs + ".wblmap"
		sm := BuildSourceMap(program, encoded, rp.Lock.Sources, artifactSHA, rp.Manifest.Target, rp.Profile, addressUnit)
		if err := WriteSourceMap(mapPath, sm); err != nil {
			return BuildResult{}, err
		}
	}
	timings.stop()
	info, err := os.Stat(rp.OutputAbs)
	if err != nil {
		return BuildResult{}, fmt.Errorf("E-IO-STAT: stat artifact: %w", err)
	}
	return BuildResult{
		Target:       rp.Manifest.Target,
		Profile:      rp.Profile,
		Output:       rp.OutputAbs,
		ArtifactSize: info.Size(),
		ArtifactSHA:  artifactSHA,
		Modules:      program.Totals.Modules,
		Elapsed:      time.Since(start),
		CacheKey:     cacheKey,
		CacheHit:     cacheHit,
		LockPath:     rp.LockAbs,
		SourceMap:    mapPath,
		Timings:      timings.timings,
		ModuleCache:  moduleCacheStats,
	}, nil
}

func SourceSHA256(path string) (string, error) {
	return fileSHA256(path)
}

func VerifyImports(manifestPath string) (ImportVerifyResult, error) {
	manifest, dir, err := LoadManifest(manifestPath)
	if err != nil {
		return ImportVerifyResult{}, err
	}
	rp, err := ValidateManifest(manifest, dir, "", "")
	if err != nil {
		return ImportVerifyResult{}, err
	}
	provider, err := newProjectSourceProvider(rp)
	if err != nil {
		return ImportVerifyResult{}, err
	}
	result, diag := semantic.AnalyzePath(rp.RootAbs, semantic.Options{ModuleAlias: rp.Manifest.Module, LayoutResolver: library.MustCatalogResolver(), SourceProvider: provider})
	if diag != nil {
		return ImportVerifyResult{}, diag
	}
	return ImportVerifyResult{
		Project:        rp.Manifest.Name,
		Sources:        len(rp.Lock.Sources),
		Modules:        result.Program.Totals.Modules,
		Libraries:      len(rp.Lock.Libraries),
		LayoutCatalogs: len(rp.Lock.LayoutCatalogs),
	}, nil
}

func BuildLockfile(rp resolvedProject) (Lockfile, error) {
	sources, err := collectSources(rp.ManifestDir, rp.Manifest.Sources)
	if err != nil {
		return Lockfile{}, err
	}
	rootRel := relSlash(rp.ManifestDir, rp.RootAbs)
	rootSHA, err := fileSHA256(rp.RootAbs)
	if err != nil {
		return Lockfile{}, err
	}
	libraries, err := resolveLibraries(rp)
	if err != nil {
		return Lockfile{}, err
	}
	catalogs, err := resolveCatalogs(rp.Manifest.LayoutCatalogs)
	if err != nil {
		return Lockfile{}, err
	}
	return Lockfile{
		Schema:          SchemaLock,
		Compiler:        CompilerVersion,
		LanguageVersion: LanguageVersion,
		ProjectName:     rp.Manifest.Name,
		ProjectVersion:  rp.Manifest.Version,
		Target:          rp.Manifest.Target,
		Profile:         rp.Profile,
		Root:            LockSource{Path: rootRel, SHA256: rootSHA},
		Sources:         sources,
		Libraries:       libraries,
		LayoutCatalogs:  catalogs,
		Options:         LockOptions{Optimization: optimizationFor(rp), DebugMetadata: rp.DebugMetadata, DebugRendezvous: rp.DebugRendezvous},
	}, nil
}

func WriteLockfile(path string, lock Lockfile) error {
	raw, err := json.MarshalIndent(lock, "", "  ")
	if err != nil {
		return fmt.Errorf("E-BUILD-LOCK: encode lockfile: %w", err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return fmt.Errorf("E-BUILD-LOCK: write lockfile: %w", err)
	}
	return nil
}

func WriteSourceMap(path string, sm SourceMap) error {
	raw, err := json.MarshalIndent(sm, "", "  ")
	if err != nil {
		return fmt.Errorf("E-BUILD-SOURCEMAP: encode source map: %w", err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return fmt.Errorf("E-BUILD-SOURCEMAP: write source map: %w", err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func CacheKey(rp resolvedProject) (string, error) {
	raw, err := json.Marshal(rp.Lock)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func buildArtifact(program *core.Program, rp resolvedProject) (machine.EncodedProgram, []byte, string, error) {
	switch rp.Manifest.Target {
	case linuxhosted.TargetName:
		x86Program, err := linuxhosted.GenerateX86Program(program, linuxhosted.AssemblyOptions{SourcePath: relSlash(rp.ManifestDir, rp.RootAbs), Entry: rp.Manifest.Entry, EntryKind: rp.Manifest.EntryKind})
		if err != nil {
			return machine.EncodedProgram{}, nil, "", err
		}
		x86Program = optimizeProgramForProfile(x86Program, rp)
		if rp.DebugMetadata {
			x86Program, err = appendDebugIntrospection(x86Program, program, rp.Manifest.Target, rp.Manifest.Profile, "elf64-virtual-address")
			if err != nil {
				return machine.EncodedProgram{}, nil, "", err
			}
		}
		encoded, err := machine.EncodeProgram(x86Program)
		if err != nil {
			return machine.EncodedProgram{}, nil, "", fmt.Errorf("E-TARGET-ENCODE: native encode x86 program: %w", err)
		}
		var debug *elf.DebugInfo
		if rp.DebugMetadata {
			debug = &elf.DebugInfo{
				Enabled:         true,
				Producer:        CompilerVersion,
				CompilationUnit: rp.Manifest.Name,
				Ranges:          encoded.SourceRanges,
			}
		}
		image, err := elf.WriteExecutableWithDebug(encoded, "_start", debug)
		if err != nil {
			return machine.EncodedProgram{}, nil, "", fmt.Errorf("E-ARTIFACT-ELF: write hosted ELF: %w", err)
		}
		return encoded, image, "elf64-virtual-address", nil
	case freestanding.TargetName:
		x86Program, err := linuxhosted.GenerateFreestandingX86Program(program, linuxhosted.AssemblyOptions{SourcePath: relSlash(rp.ManifestDir, rp.RootAbs), Entry: rp.Manifest.Entry, EntryKind: rp.Manifest.EntryKind, DebugRendezvous: rp.DebugRendezvous})
		if err != nil {
			return machine.EncodedProgram{}, nil, "", err
		}
		x86Program = optimizeProgramForProfile(x86Program, rp)
		if rp.DebugMetadata {
			x86Program, err = appendDebugIntrospection(x86Program, program, rp.Manifest.Target, rp.Manifest.Profile, "section-offset")
			if err != nil {
				return machine.EncodedProgram{}, nil, "", err
			}
		}
		if rp.DebugRendezvous != "" {
			x86Program, err = appendSystemDebugMap(x86Program, program, rp.Manifest.Target, rp.Manifest.Profile)
			if err != nil {
				return machine.EncodedProgram{}, nil, "", err
			}
		}
		encoded, err := machine.EncodeProgram(x86Program)
		if err != nil {
			return machine.EncodedProgram{}, nil, "", fmt.Errorf("E-TARGET-ENCODE: native encode x86 program: %w", err)
		}
		if rp.DebugRendezvous != "" {
			if err := systemdebugmap.FinalizeEncodedSectionOffsets(&encoded); err != nil {
				return machine.EncodedProgram{}, nil, "", fmt.Errorf("E-SYSTEM-DEBUG-MAP: finalize freestanding rendezvous: %w", err)
			}
		}
		object, err := elf.WriteRelocatable(encoded)
		if err != nil {
			return machine.EncodedProgram{}, nil, "", fmt.Errorf("E-ARTIFACT-ELF: write freestanding ELF relocatable: %w", err)
		}
		return encoded, object, "section-offset", nil
	case uefi.TargetName:
		x86Program, err := linuxhosted.GenerateUEFIX86Program(program, linuxhosted.AssemblyOptions{SourcePath: relSlash(rp.ManifestDir, rp.RootAbs), Entry: rp.Manifest.Entry, EntryKind: rp.Manifest.EntryKind, DebugRendezvous: rp.DebugRendezvous})
		if err != nil {
			return machine.EncodedProgram{}, nil, "", err
		}
		x86Program = optimizeProgramForProfile(x86Program, rp)
		if rp.DebugMetadata {
			x86Program, err = appendDebugIntrospection(x86Program, program, rp.Manifest.Target, rp.Manifest.Profile, "pe32plus-rva")
			if err != nil {
				return machine.EncodedProgram{}, nil, "", err
			}
		}
		if rp.DebugRendezvous != "" {
			x86Program, err = appendSystemDebugMap(x86Program, program, rp.Manifest.Target, rp.Manifest.Profile)
			if err != nil {
				return machine.EncodedProgram{}, nil, "", err
			}
		}
		encoded, err := machine.EncodeProgram(x86Program)
		if err != nil {
			return machine.EncodedProgram{}, nil, "", fmt.Errorf("E-TARGET-ENCODE: native encode x86 program: %w", err)
		}
		image, err := pe.WriteEFI(encoded, pe.Options{EntrySymbol: "wbl_uefi_entry"})
		if err != nil {
			return machine.EncodedProgram{}, nil, "", fmt.Errorf("E-ARTIFACT-PE: write UEFI PE32+: %w", err)
		}
		return encoded, image, "pe32plus-rva", nil
	default:
		return machine.EncodedProgram{}, nil, "", fmt.Errorf("E-TARGET-UNKNOWN: unsupported target %q", rp.Manifest.Target)
	}
}

func appendDebugIntrospection(program machine.Program, coreProgram *core.Program, target string, profile string, addressModel string) (machine.Program, error) {
	return debugintrospection.AppendSection(program, coreProgram, debugintrospection.Options{Target: target, Profile: profile, AddressModel: addressModel})
}

func appendSystemDebugMap(program machine.Program, coreProgram *core.Program, target string, profile string) (machine.Program, error) {
	imageID, err := systemdebugmap.DebugImageID(coreProgram, target, profile)
	if err != nil {
		return machine.Program{}, fmt.Errorf("derive system debug image ID: %w", err)
	}
	switch target {
	case uefi.TargetName:
		return systemdebugmap.AppendSection(program, imageID, systemdebugmap.TargetUEFI), nil
	case freestanding.TargetName:
		return systemdebugmap.AppendSection(program, imageID, systemdebugmap.TargetFreestanding), nil
	default:
		return machine.Program{}, fmt.Errorf("system debug rendezvous unsupported for target %q", target)
	}
}

func optimizeProgramForProfile(program machine.Program, rp resolvedProject) machine.Program {
	if optimizationFor(rp) == "baseline" {
		return machine.OptimizeBaseline(program)
	}
	return program
}

func BuildSourceMap(program *core.Program, encoded machine.EncodedProgram, sources []LockSource, artifactSHA string, target string, profile string, addressUnit string) SourceMap {
	modules := map[string]*core.Module{}
	for _, module := range program.Modules {
		modules[module.ID] = module
	}
	symbols := map[string]machine.SymbolInfo{}
	for _, sym := range encoded.Symbols {
		symbols[sym.Name] = sym
	}
	sectionBase := sourceMapSectionBase(target)
	var fns []FunctionMap
	for _, fn := range program.Functions {
		symbolName := functionSymbol(fn.ID)
		sym, ok := symbols[symbolName]
		if !ok {
			continue
		}
		modulePath := ""
		if module := modules[fn.ModuleID]; module != nil {
			modulePath = module.Path
		}
		fns = append(fns, FunctionMap{
			Symbol:     symbolName,
			ModuleID:   fn.ModuleID,
			ModulePath: modulePath,
			FunctionID: fn.ID,
			Function:   fn.Name,
			CallKind:   fn.CallKind,
			Address:    sectionBase + uint64(sym.Offset),
			Line:       fn.Span.Start.Line,
			Column:     fn.Span.Start.Column,
			EndLine:    fn.Span.End.Line,
			EndColumn:  fn.Span.End.Column,
		})
	}
	sort.Slice(fns, func(i, j int) bool {
		if fns[i].Address == fns[j].Address {
			return fns[i].Symbol < fns[j].Symbol
		}
		return fns[i].Address < fns[j].Address
	})
	for i := range fns {
		if i+1 < len(fns) && fns[i+1].Address > fns[i].Address {
			fns[i].Size = fns[i+1].Address - fns[i].Address
		}
	}
	ranges := buildRangeMap(encoded, target)
	applyFunctionRangeSizes(fns, ranges)
	return SourceMap{
		Schema:         SchemaMap,
		FormatVersion:  "1",
		Language:       LanguageVersion,
		Compiler:       CompilerVersion,
		ArtifactSHA256: artifactSHA,
		Target:         target,
		Profile:        profile,
		AddressUnit:    addressUnit,
		Sources:        sources,
		Functions:      fns,
		Ranges:         ranges,
		VariableViews:  viewLayout(encoded),
	}
}

func applyFunctionRangeSizes(functions []FunctionMap, ranges []RangeMap) {
	byFunction := map[string][2]uint64{}
	for _, r := range ranges {
		if r.FunctionID == "" {
			continue
		}
		span := byFunction[r.FunctionID]
		end := r.Address + r.Size
		if span[0] == 0 || r.Address < span[0] {
			span[0] = r.Address
		}
		if end > span[1] {
			span[1] = end
		}
		byFunction[r.FunctionID] = span
	}
	for i := range functions {
		span, ok := byFunction[functions[i].FunctionID]
		if ok && span[1] > span[0] {
			functions[i].Address = span[0]
			functions[i].Size = span[1] - span[0]
		}
	}
}

func buildRangeMap(encoded machine.EncodedProgram, target string) []RangeMap {
	base := sourceMapSectionBase(target)
	ranges := make([]RangeMap, 0, len(encoded.SourceRanges))
	for _, r := range encoded.SourceRanges {
		if r.Source.StartLine == 0 && !r.Source.Generated {
			continue
		}
		address := uint64(r.Offset)
		if r.Section == ".text" {
			address += base
		}
		ranges = append(ranges, RangeMap{
			Section:     r.Section,
			Address:     address,
			Size:        uint64(r.Size),
			ModuleID:    r.Source.ModuleID,
			ModulePath:  filepath.ToSlash(r.Source.ModulePath),
			FunctionID:  r.Source.FunctionID,
			Function:    r.Source.Function,
			CallKind:    r.Source.CallKind,
			StartOffset: r.Source.StartOffset,
			EndOffset:   r.Source.EndOffset,
			Line:        r.Source.StartLine,
			Column:      r.Source.StartColumn,
			EndLine:     r.Source.EndLine,
			EndColumn:   r.Source.EndColumn,
			Generated:   r.Source.Generated,
			Internal:    r.Source.Internal,
		})
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].Address == ranges[j].Address {
			return ranges[i].Section < ranges[j].Section
		}
		return ranges[i].Address < ranges[j].Address
	})
	return ranges
}

func Summary(result BuildResult) string {
	return fmt.Sprintf("target=%s profile=%s output=%s size=%d sha256=%s modules=%d elapsed=%s cacheHit=%t", result.Target, result.Profile, result.Output, result.ArtifactSize, result.ArtifactSHA, result.Modules, result.Elapsed.Round(time.Millisecond), result.CacheHit)
}

func VerboseSummary(result BuildResult) string {
	var b strings.Builder
	b.WriteString(Summary(result))
	fmt.Fprintf(&b, "\nmodule-cache: hits=%d misses=%d writes=%d corrupt=%d", result.ModuleCache.Hits, result.ModuleCache.Misses, result.ModuleCache.Writes, result.ModuleCache.Corrupt)
	for _, timing := range result.Timings {
		fmt.Fprintf(&b, "\n%s: %s", timing.Name, timing.Elapsed.Round(time.Millisecond))
	}
	if result.LockPath != "" {
		fmt.Fprintf(&b, "\nlock: %s", result.LockPath)
	}
	if result.SourceMap != "" {
		fmt.Fprintf(&b, "\nsource-map: %s", result.SourceMap)
	}
	return b.String()
}

func cleanProjectPath(dir string, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Clean(filepath.Join(dir, path))
}

func validProfile(profile string) bool {
	return profile == ProfileDebug || profile == ProfileRelease || profile == ProfileChecked
}

func validTarget(target string) bool {
	return target == linuxhosted.TargetName || target == freestanding.TargetName || target == uefi.TargetName
}

func optimizationFor(rp resolvedProject) string {
	if rp.Manifest.Optimization != "" {
		return rp.Manifest.Optimization
	}
	switch rp.Profile {
	case ProfileRelease:
		return "baseline"
	case ProfileChecked:
		return "conservative"
	default:
		return "0"
	}
}

func resolveLibraries(rp resolvedProject) ([]LockLibrary, error) {
	if err := library.ValidateIndex(); err != nil {
		return nil, fmt.Errorf("E-LIB-INDEX: validate shipped library index: %w", err)
	}
	index, err := library.LoadIndex()
	if err != nil {
		return nil, fmt.Errorf("E-LIB-INDEX: load shipped library index: %w", err)
	}
	byName := map[string]library.LibraryMeta{}
	for _, meta := range index.Libraries {
		byName[meta.Name+"@"+meta.Version] = meta
	}
	need := map[string]DependencySpec{}
	for _, dep := range rp.Manifest.Dependencies {
		key := dep.Name + "@" + dep.Version
		if prior, ok := need[key]; ok && prior.SHA256 != "" && dep.SHA256 != "" && !strings.EqualFold(prior.SHA256, dep.SHA256) {
			return nil, fmt.Errorf("E-LIB-CONFLICT: dependency %s requires both %s and %s", key, prior.SHA256, dep.SHA256)
		}
		need[key] = dep
	}
	for _, meta := range index.Libraries {
		if libraryApplies(meta, rp.Manifest.Target) {
			key := meta.Name + "@" + meta.Version
			if _, ok := need[key]; !ok {
				need[key] = DependencySpec{Name: meta.Name, Version: meta.Version, SHA256: meta.SHA256}
			}
		}
	}
	keys := make([]string, 0, len(need))
	for key := range need {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]LockLibrary, 0, len(keys))
	for _, key := range keys {
		dep := need[key]
		meta, hasShipped := byName[key]
		source := "shipped"
		path := ""
		sha := ""
		if dep.Path != "" {
			pathAbs := cleanProjectPath(rp.ManifestDir, dep.Path)
			actual, err := fileSHA256(pathAbs)
			if err != nil {
				return nil, fmt.Errorf("E-LIB-DEPENDENCY: hash dependency %s: %w", dep.Alias, err)
			}
			if dep.SHA256 != "" && !strings.EqualFold(dep.SHA256, actual) {
				return nil, fmt.Errorf("E-LIB-HASH: dependency %s hash mismatch: expected %s actual %s", dep.Name, dep.SHA256, actual)
			}
			source = "project"
			path = relSlash(rp.ManifestDir, pathAbs)
			sha = actual
		} else if localPath, actual, ok := findLibraryRoot(rp, meta.Path, dep.SHA256); ok {
			source = "libraryRoot"
			path = relSlash(rp.ManifestDir, localPath)
			sha = actual
		} else if hasShipped {
			if dep.SHA256 != "" && !strings.EqualFold(dep.SHA256, meta.SHA256) {
				return nil, fmt.Errorf("E-LIB-HASH: shipped dependency %s hash mismatch: expected %s actual %s", dep.Name, dep.SHA256, meta.SHA256)
			}
			path = meta.Path
			sha = meta.SHA256
		} else {
			return nil, fmt.Errorf("E-LIB-UNKNOWN: unknown dependency %s", key)
		}
		out = append(out, LockLibrary{Name: dep.Name, Version: dep.Version, SHA256: sha, Source: source, Path: filepath.ToSlash(path)})
	}
	return out, nil
}

func findLibraryRoot(rp resolvedProject, rel string, expected string) (string, string, bool) {
	if rel == "" {
		return "", "", false
	}
	for _, root := range rp.Manifest.LibraryRoots {
		candidate := cleanProjectPath(rp.ManifestDir, filepath.Join(root, rel))
		sha, err := fileSHA256(candidate)
		if err != nil {
			continue
		}
		if expected != "" && !strings.EqualFold(expected, sha) {
			continue
		}
		return candidate, sha, true
	}
	return "", "", false
}

func resolveCatalogs(specs []CatalogSpec) ([]LockCatalog, error) {
	catalogs, err := library.LoadLayoutCatalogs()
	if err != nil {
		return nil, fmt.Errorf("E-LAYOUT-CATALOG: load catalogs: %w", err)
	}
	byID := map[string]library.LayoutCatalog{}
	for _, catalog := range catalogs {
		byID[catalog.CatalogID+"@"+catalog.Version] = catalog
	}
	if len(specs) == 0 {
		out := make([]LockCatalog, 0, len(catalogs))
		for _, catalog := range catalogs {
			out = append(out, LockCatalog{ID: catalog.CatalogID, Version: catalog.Version, Profile: catalog.TargetProfile, SHA256: catalog.SHA256})
		}
		sortCatalogs(out)
		return out, nil
	}
	out := make([]LockCatalog, 0, len(specs))
	seen := map[string]bool{}
	for _, spec := range specs {
		key := spec.ID + "@" + spec.Version
		catalog, ok := byID[key]
		if !ok {
			return nil, fmt.Errorf("E-LAYOUT-CATALOG: unknown layout catalog %s", key)
		}
		if spec.Profile != "" && spec.Profile != catalog.TargetProfile {
			return nil, fmt.Errorf("E-LAYOUT-CATALOG: catalog %s profile mismatch: expected %s actual %s", spec.ID, spec.Profile, catalog.TargetProfile)
		}
		if spec.SHA256 != "" && !strings.EqualFold(spec.SHA256, catalog.SHA256) {
			return nil, fmt.Errorf("E-LAYOUT-HASH: catalog %s hash mismatch: expected %s actual %s", spec.ID, spec.SHA256, catalog.SHA256)
		}
		if seen[key] {
			return nil, fmt.Errorf("E-LAYOUT-CATALOG: duplicate layout catalog %s", key)
		}
		seen[key] = true
		out = append(out, LockCatalog{ID: catalog.CatalogID, Version: catalog.Version, Profile: catalog.TargetProfile, SHA256: catalog.SHA256})
	}
	sortCatalogs(out)
	return out, nil
}

func sortCatalogs(catalogs []LockCatalog) {
	sort.Slice(catalogs, func(i, j int) bool {
		return catalogs[i].ID+"@"+catalogs[i].Version < catalogs[j].ID+"@"+catalogs[j].Version
	})
}

func libraryApplies(meta library.LibraryMeta, target string) bool {
	for _, t := range meta.Targets {
		if t == "portable" || t == "x86_64" || t == target {
			return true
		}
	}
	return false
}

func collectSources(dir string, roots []string) ([]LockSource, error) {
	var out []LockSource
	seen := map[string]bool{}
	for _, root := range roots {
		absRoot := cleanProjectPath(dir, root)
		err := filepath.WalkDir(absRoot, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if filepath.Ext(path) != ".wbl" {
				return nil
			}
			rel := relSlash(dir, path)
			if seen[rel] {
				return nil
			}
			sha, err := fileSHA256(path)
			if err != nil {
				return err
			}
			seen[rel] = true
			out = append(out, LockSource{Path: rel, SHA256: sha})
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("E-BUILD-SOURCES: walk source root %q: %w", root, err)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func fileSHA256(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return sha256Hex(raw), nil
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func relSlash(base string, path string) string {
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return filepath.ToSlash(filepath.Clean(path))
	}
	return filepath.ToSlash(rel)
}

type moduleTokenCache struct {
	dir   string
	stats ModuleCacheStats
}

type moduleTokenCacheKey struct {
	Schema       string `json:"schema"`
	Format       string `json:"format"`
	Compiler     string `json:"compiler"`
	Language     string `json:"language"`
	ModulePath   string `json:"modulePath"`
	SourceSHA256 string `json:"sourceSHA256"`
}

type moduleTokenCacheEntry struct {
	Key         moduleTokenCacheKey `json:"key"`
	TokenSHA256 string              `json:"tokenSHA256"`
	TokenCount  int                 `json:"tokenCount"`
	Tokens      []token.Token       `json:"tokens"`
}

func newModuleTokenCache(dir string) *moduleTokenCache {
	return &moduleTokenCache{dir: dir}
}

func (c *moduleTokenCache) LoadTokens(displayPath string, sourceSHA256 string) ([]token.Token, bool) {
	key := makeModuleTokenCacheKey(displayPath, sourceSHA256)
	path := c.pathForKey(key)
	raw, err := os.ReadFile(path)
	if err != nil {
		c.recordMiss(displayPath)
		return nil, false
	}
	var entry moduleTokenCacheEntry
	if err := json.Unmarshal(raw, &entry); err != nil || !validModuleTokenCacheEntry(entry, key) {
		c.stats.Corrupt++
		c.stats.CorruptModules = appendUniqueSorted(c.stats.CorruptModules, displayPath)
		_ = os.Remove(path)
		c.recordMiss(displayPath)
		return nil, false
	}
	c.stats.Hits++
	c.stats.HitModules = appendUniqueSorted(c.stats.HitModules, displayPath)
	return append([]token.Token(nil), entry.Tokens...), true
}

func (c *moduleTokenCache) StoreTokens(displayPath string, sourceSHA256 string, tokens []token.Token) {
	key := makeModuleTokenCacheKey(displayPath, sourceSHA256)
	entry := moduleTokenCacheEntry{
		Key:         key,
		TokenSHA256: tokenPayloadSHA256(tokens),
		TokenCount:  len(tokens),
		Tokens:      append([]token.Token(nil), tokens...),
	}
	if err := os.MkdirAll(c.dir, 0o755); err != nil {
		return
	}
	path := c.pathForKey(key)
	tmp, err := os.CreateTemp(c.dir, ".tokens-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(entry); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Close(); err != nil {
		return
	}
	if err := os.Rename(tmpName, path); err != nil {
		return
	}
	c.stats.Writes++
	c.stats.WrittenModules = appendUniqueSorted(c.stats.WrittenModules, displayPath)
}

func (c *moduleTokenCache) Stats() ModuleCacheStats {
	out := c.stats
	out.HitModules = append([]string(nil), out.HitModules...)
	out.MissModules = append([]string(nil), out.MissModules...)
	out.WrittenModules = append([]string(nil), out.WrittenModules...)
	out.CorruptModules = append([]string(nil), out.CorruptModules...)
	return out
}

func (c *moduleTokenCache) recordMiss(displayPath string) {
	c.stats.Misses++
	c.stats.MissModules = appendUniqueSorted(c.stats.MissModules, displayPath)
}

func (c *moduleTokenCache) pathForKey(key moduleTokenCacheKey) string {
	return filepath.Join(c.dir, moduleTokenCacheDigest(key)+".tokens.json")
}

func makeModuleTokenCacheKey(displayPath string, sourceSHA256 string) moduleTokenCacheKey {
	return moduleTokenCacheKey{
		Schema:       SchemaCache,
		Format:       ModuleTokenCacheVersion,
		Compiler:     CompilerVersion,
		Language:     LanguageVersion,
		ModulePath:   filepath.ToSlash(displayPath),
		SourceSHA256: strings.ToLower(sourceSHA256),
	}
}

func moduleTokenCacheDigest(key moduleTokenCacheKey) string {
	raw, _ := json.Marshal(key)
	return sha256Hex(raw)
}

func validModuleTokenCacheEntry(entry moduleTokenCacheEntry, key moduleTokenCacheKey) bool {
	if entry.Key != key || entry.TokenCount != len(entry.Tokens) || len(entry.Tokens) == 0 {
		return false
	}
	return entry.TokenSHA256 == tokenPayloadSHA256(entry.Tokens)
}

func tokenPayloadSHA256(tokens []token.Token) string {
	raw, _ := json.Marshal(tokens)
	return sha256Hex(raw)
}

func appendUniqueSorted(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	values = append(values, value)
	sort.Strings(values)
	return values
}

func readCachedIR(path string) (*core.Program, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var program core.Program
	if err := json.Unmarshal(raw, &program); err != nil {
		return nil, err
	}
	return &program, nil
}

func writeCachedIR(path string, program *core.Program) error {
	raw, err := json.Marshal(program)
	if err != nil {
		return fmt.Errorf("E-CACHE-WRITE: encode cache entry: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("E-CACHE-WRITE: create cache directory: %w", err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return fmt.Errorf("E-CACHE-WRITE: write cache entry: %w", err)
	}
	return nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	type frame struct {
		object    bool
		keys      map[string]bool
		expectKey bool
	}
	var stack []frame
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("E-BUILD-MANIFEST-JSON: malformed project manifest: %w", err)
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{':
				stack = append(stack, frame{object: true, keys: map[string]bool{}, expectKey: true})
			case '}':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
					if len(stack) > 0 && !stack[len(stack)-1].expectKey {
						stack[len(stack)-1].expectKey = true
					}
				}
			case '[':
				stack = append(stack, frame{})
			case ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
					if len(stack) > 0 && stack[len(stack)-1].object && !stack[len(stack)-1].expectKey {
						stack[len(stack)-1].expectKey = true
					}
				}
			}
		case string:
			if len(stack) == 0 || !stack[len(stack)-1].object {
				continue
			}
			top := &stack[len(stack)-1]
			if top.expectKey {
				if top.keys[v] {
					return fmt.Errorf("E-BUILD-MANIFEST-DUPLICATE-FIELD: duplicate JSON field %q", v)
				}
				top.keys[v] = true
				top.expectKey = false
			} else {
				top.expectKey = true
			}
		default:
			if len(stack) > 0 && stack[len(stack)-1].object && !stack[len(stack)-1].expectKey {
				stack[len(stack)-1].expectKey = true
			}
		}
	}
}

func functionSymbol(id string) string {
	var b strings.Builder
	b.WriteString("fn_")
	for _, r := range id {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func sourceMapSectionBase(target string) uint64 {
	switch target {
	case linuxhosted.TargetName:
		return 0x401000
	case uefi.TargetName:
		return 0x1000
	default:
		return 0
	}
}

type stageTimer struct {
	name    string
	started time.Time
	timings []StageTiming
}

func (t *stageTimer) start(name string) {
	t.name = name
	t.started = time.Now()
}

func (t *stageTimer) stop() {
	if t.name == "" {
		return
	}
	elapsed := time.Since(t.started)
	t.timings = append(t.timings, StageTiming{Name: t.name, Elapsed: elapsed, Millis: elapsed.Milliseconds()})
	t.name = ""
}
