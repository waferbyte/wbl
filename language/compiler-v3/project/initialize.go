package project

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"waferbyte/wbl/compiler-v3/library"
)

// InitOptions selects an existing project format and target; it changes no language semantics.
type InitOptions struct {
	Name     string `json:"name"`
	Target   string `json:"target"`
	Template string `json:"template"`
	Source   string `json:"source"`
}
type InitResult struct {
	Directory string      `json:"directory"`
	Manifest  string      `json:"manifest"`
	Options   InitOptions `json:"options"`
	Files     []string    `json:"files"`
}
type initJournal struct {
	Schema  string            `json:"schema"`
	Options InitOptions       `json:"options"`
	Files   map[string]string `json:"files"`
}

const initStage = ".wbl-init"

// Initialize creates a project without replacing existing files. Interrupted
// publication leaves a journal for RecoverInitialization; it never deletes user files.
func Initialize(destination string, options InitOptions) (InitResult, error) {
	return initialize(destination, options, false, nil)
}

// RecoverInitialization completes a previously journaled creation, refusing changes.
func RecoverInitialization(destination string) (InitResult, error) {
	return initialize(destination, InitOptions{}, true, nil)
}

func initOptions(destination string, o InitOptions) (InitOptions, error) {
	if o.Name == "" {
		abs, e := filepath.Abs(destination)
		if e != nil {
			return o, fmt.Errorf("E-INIT-PATH: %w", e)
		}
		o.Name = filepath.Base(abs)
	}
	if !utf8.ValidString(o.Name) || utf8.RuneCountInString(o.Name) > 80 || o.Name == "" {
		return o, fmt.Errorf("E-INIT-NAME: name must contain 1–80 Unicode characters")
	}
	for i, r := range o.Name {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || (i > 0 && (unicode.IsMark(r) || r == ' ' || r == '_' || r == '-' || r == '.'))) {
			return o, fmt.Errorf("E-INIT-NAME: name must start with a letter or digit and use letters, digits, spaces, _, - or .")
		}
	}
	if o.Target == "" {
		o.Target = "x86_64-linux-hosted"
	}
	switch o.Target {
	case "x86_64-linux-hosted", "x86_64-uefi", "x86_64-freestanding":
	default:
		return o, fmt.Errorf("E-INIT-TARGET: unsupported target %q", o.Target)
	}
	if o.Template == "" {
		o.Template = "basic"
	}
	if o.Template != "basic" && o.Template != "modules" {
		return o, fmt.Errorf("E-INIT-TEMPLATE: unsupported template %q", o.Template)
	}
	if o.Source == "" {
		o.Source = "src/main.wbl"
	}
	if !utf8.ValidString(o.Source) || path.Clean(o.Source) != o.Source || !filepath.IsLocal(o.Source) || strings.ContainsAny(o.Source, "\\:\x00\r\n") || path.Ext(o.Source) != ".wbl" {
		return o, fmt.Errorf("E-INIT-SOURCE: source must be a clean relative .wbl path")
	}
	for _, part := range strings.Split(o.Source, "/") {
		if strings.HasPrefix(part, ".") || part == "build" || part == "lib" || part == "README.md" || part == "wbl.json" {
			return o, fmt.Errorf("E-INIT-SOURCE: reserved source path component %q", part)
		}
	}
	return o, nil
}
func initSHA(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func initFiles(o InitOptions) (map[string][]byte, error) {
	debug := true
	output := "build/app"
	if o.Target == "x86_64-uefi" {
		output += ".efi"
	}
	if o.Target == "x86_64-freestanding" {
		output += ".o"
	}
	m := Manifest{Schema: SchemaManifest, Name: o.Name, Version: "0.1.0", Root: o.Source, Module: "app", Target: o.Target, Entry: "app.Start", EntryKind: "set", Sources: []string{path.Dir(o.Source)}, LibraryRoots: []string{}, Dependencies: []DependencySpec{}, LayoutCatalogs: []CatalogSpec{}, Profile: ProfileDebug, Output: output, Optimization: "0", DebugMetadata: &debug, Cache: CacheConfig{Enabled: true, Path: ".wbl-cache"}}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("E-INIT-MANIFEST: %w", err)
	}
	files := map[string][]byte{"wbl.json": append(raw, '\n'), ".gitignore": []byte("/build/\n/.wbl-cache/\n/.wbl-init/\n"), o.Source: []byte("set to Start for\n    success 0\ndone\n")}
	if o.Template == "modules" {
		leaf := []byte("get from Answer to result\n    result = 42\ndone\n")
		middle := []byte(fmt.Sprintf("import value.wbl %s as internal as value\n\nget from Answer to result\n    get call value.Answer to result\ndone\n", initSHA(leaf)))
		files[path.Join(path.Dir(o.Source), "lib/value.wbl")] = leaf
		files[path.Join(path.Dir(o.Source), "lib/message.wbl")] = middle
		files[o.Source] = []byte(fmt.Sprintf("import lib/message.wbl %s as internal as message\n\nset to Start for\n    get call message.Answer to answer\n    status = answer - 42\n    success status\ndone\n", initSHA(middle)))
	}
	run := "Run the hosted application with `./build/app` (exit status 0)."
	switch o.Target {
	case "x86_64-uefi":
		run = "The build produces `build/app.efi`, a UEFI application. Execute it in a qualified UEFI environment or the supported QEMU/OVMF debugger; it is not a hosted executable."
	case "x86_64-freestanding":
		run = "The build produces `build/app.o`, a native embedding object. Link it with a caller that supplies aligned context storage. Query `wbl_execution_context_size` and `wbl_execution_context_alignment` for this program; initialize the entire context to zero. Never reuse historical context sizes. Follow the native ABI 1 caller-provisioned journal and checked-stack/emergency-headroom requirements."
	}
	readme := fmt.Sprintf("# %s\n\nWBL 1.2 project; requires wblc 1.2.0 and its authenticated SDK resources. SDK 2.0.0 remains unreleased.\n\nBuild from this directory:\n\n```sh\nwblc imports verify --project wbl.json\nwblc build --project wbl.json\n```\n\n%s\n\nTarget: `%s`. Entry: `app.Start` (`set`) in `%s`; its success completion supplies the process/target status. `wbl.json` uses the existing wbl-project-v1 schema. Source paths, target and output are separate. Build output and cache are disposable; retain source, manifest and generated wbl.lock. No machine-specific paths are required.\n\nOpen this folder in the qualified editor extension. Its existing Build Project, Verify Imports, and default WBL debugger configuration discover wbl.json. Firmware/freestanding debugging uses the qualified target environment. Literal-input normalization and import-hash maintenance are explicit editor commands; ordinary Save does not apply hash updates.\n\nExact import hashes authenticate raw source bytes. For project-owned dependency changes, run `wbl-imports check --project wbl.json`, then `wbl-imports plan --project wbl.json --out reviewed.json --json`. Review the plan and apply it with `wbl-imports apply --project wbl.json --plan reviewed.json --expect-plan PLAN_ID`; check again and rebuild. External updates require separate explicit consent; never modify SDK library sources. Use `wbl-imports recover --project wbl.json` for an interrupted hash transaction.\n\nInitialization is create-only. Do not rename the destination during creation. After an interrupted creation, use `wblc init --recover DIRECTORY`. Conflicts are preserved; recovery refuses changed files. A private .wbl-init without a valid journal requires inspection rather than automatic deletion.\n", o.Name, run, o.Target, o.Source)
	files["README.md"] = []byte(readme)
	return files, nil
}

// openInitRoot pins every existing ancestor and refuses symlink traversal.
func openInitRoot(destination string, create bool) (*os.Root, string, error) {
	for _, part := range strings.Split(filepath.ToSlash(destination), "/") {
		if part == ".." {
			return nil, "", fmt.Errorf("E-INIT-PATH: parent traversal is forbidden")
		}
	}
	abs, err := filepath.Abs(destination)
	if err != nil {
		return nil, "", fmt.Errorf("E-INIT-PATH: %w", err)
	}
	root, err := os.OpenRoot(string(filepath.Separator))
	if err != nil {
		return nil, "", fmt.Errorf("E-INIT-PATH: %w", err)
	}
	parts := strings.Split(strings.TrimPrefix(abs, string(filepath.Separator)), string(filepath.Separator))
	for i, part := range parts {
		if part == "" {
			continue
		}
		before, e := root.Lstat(part)
		if os.IsNotExist(e) && create && i == len(parts)-1 {
			e = root.Mkdir(part, 0755)
			if e == nil {
				before, e = root.Lstat(part)
			}
		}
		if e != nil {
			root.Close()
			return nil, "", fmt.Errorf("E-INIT-PATH: %w", e)
		}
		if !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
			root.Close()
			return nil, "", fmt.Errorf("E-INIT-PATH: destination and ancestors must be real directories")
		}
		next, e := root.OpenRoot(part)
		if e != nil {
			root.Close()
			return nil, "", fmt.Errorf("E-INIT-PATH: %w", e)
		}
		after, e := next.Stat(".")
		root.Close()
		if e != nil || !os.SameFile(before, after) {
			next.Close()
			return nil, "", fmt.Errorf("E-INIT-PATH: directory identity changed")
		}
		root = next
	}
	return root, abs, nil
}
func initRootUnchanged(root *os.Root, abs string) error {
	a, e := root.Stat(".")
	if e != nil {
		return fmt.Errorf("E-INIT-PATH: %w", e)
	}
	b, e := os.Lstat(abs)
	if e != nil || !b.IsDir() || b.Mode()&os.ModeSymlink != 0 || !os.SameFile(a, b) {
		return fmt.Errorf("E-INIT-PATH: destination identity changed")
	}
	return nil
}
func initMkdir(root *os.Root, name string) error {
	if name == "." {
		return nil
	}
	parent := ""
	for _, part := range strings.Split(name, "/") {
		parent = path.Join(parent, part)
		e := root.Mkdir(parent, 0755)
		if e != nil && !os.IsExist(e) {
			return fmt.Errorf("E-INIT-WRITE: %w", e)
		}
		info, e := root.Lstat(parent)
		if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("E-INIT-PATH: unsafe directory %s", parent)
		}
	}
	return nil
}
func initWrite(root *os.Root, name string, b []byte) error {
	if err := initMkdir(root, path.Dir(name)); err != nil {
		return err
	}
	f, e := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return fmt.Errorf("E-INIT-WRITE: %w", e)
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		return fmt.Errorf("E-INIT-WRITE: %w", e)
	}
	parent, e := root.Open(path.Dir(name))
	if e != nil {
		return fmt.Errorf("E-INIT-SYNC: %w", e)
	}
	defer parent.Close()
	if e = parent.Sync(); e != nil {
		return fmt.Errorf("E-INIT-SYNC: %w", e)
	}
	return nil
}
func initRead(root *os.Root, name string) ([]byte, os.FileInfo, error) {
	before, e := root.Lstat(name)
	if e != nil {
		return nil, nil, fmt.Errorf("E-INIT-STATE: %w", e)
	}
	if !before.Mode().IsRegular() || before.Size() > 128*1024 {
		return nil, nil, fmt.Errorf("E-INIT-STATE: invalid file %s", name)
	}
	f, e := root.Open(name)
	if e != nil {
		return nil, nil, fmt.Errorf("E-INIT-STATE: %w", e)
	}
	defer f.Close()
	after, e := f.Stat()
	if e != nil || !os.SameFile(before, after) {
		return nil, nil, fmt.Errorf("E-INIT-STATE: identity changed %s", name)
	}
	b, e := io.ReadAll(io.LimitReader(f, 128*1024+1))
	if e != nil || len(b) > 128*1024 {
		return nil, nil, fmt.Errorf("E-INIT-STATE: cannot read bounded file %s", name)
	}
	return b, after, nil
}
func initSync(root *os.Root) error {
	f, e := root.Open(".")
	if e != nil {
		return fmt.Errorf("E-INIT-SYNC: %w", e)
	}
	defer f.Close()
	if e = f.Sync(); e != nil {
		return fmt.Errorf("E-INIT-SYNC: %w", e)
	}
	return nil
}

// The hook is per invocation and test-only: failures exercise real journal boundaries.
func initialize(destination string, o InitOptions, recovering bool, hook func(string) error) (InitResult, error) {
	result := InitResult{}
	step := func(s string) error {
		if hook != nil {
			return hook(s)
		}
		return nil
	}
	var err error
	if !recovering {
		o, err = initOptions(destination, o)
		if err != nil {
			return result, err
		}
	}
	if err = library.ValidateIndex(); err != nil {
		return result, err
	}
	if _, err = library.NewCatalogResolver(); err != nil {
		return result, err
	}
	root, abs, err := openInitRoot(destination, !recovering)
	if err != nil {
		return result, err
	}
	defer root.Close()
	if !recovering {
		f, e := root.Open(".")
		if e != nil {
			return result, fmt.Errorf("E-INIT-PATH: %w", e)
		}
		entries, e := f.ReadDir(1)
		f.Close()
		if e != nil && e != io.EOF {
			return result, fmt.Errorf("E-INIT-PATH: %w", e)
		}
		if len(entries) != 0 {
			return result, fmt.Errorf("E-INIT-EXISTS: destination must be empty; use --recover only for a journaled creation")
		}
		if err = step("before-stage"); err != nil {
			return result, err
		}
		if err = root.Mkdir(initStage, 0700); err != nil {
			return result, fmt.Errorf("E-INIT-WRITE: %w", err)
		}
	}
	stageInfo, err := root.Lstat(initStage)
	if err != nil || !stageInfo.IsDir() || stageInfo.Mode()&os.ModeSymlink != 0 {
		return result, fmt.Errorf("E-INIT-STATE: missing or unsafe .wbl-init directory")
	}
	stage, err := root.OpenRoot(initStage)
	if err != nil {
		return result, fmt.Errorf("E-INIT-STATE: %w", err)
	}
	defer stage.Close()
	var journal initJournal
	if recovering {
		b, _, e := initRead(stage, "journal.json")
		if e != nil {
			return result, e
		}
		decoder := json.NewDecoder(bytes.NewReader(b))
		decoder.DisallowUnknownFields()
		if e = decoder.Decode(&journal); e != nil {
			return result, fmt.Errorf("E-INIT-STATE: invalid journal: %w", e)
		}
		if e = decoder.Decode(new(any)); e != io.EOF || journal.Schema != "wbl-init-journal-v1" {
			return result, fmt.Errorf("E-INIT-STATE: invalid journal schema or trailing data")
		}
		o, e = initOptions(abs, journal.Options)
		if e != nil {
			return result, e
		}
	}
	files, err := initFiles(o)
	if err != nil {
		return result, err
	}
	names := make([]string, 0, len(files))
	hashes := map[string]string{}
	for name, b := range files {
		names = append(names, name)
		hashes[name] = initSHA(b)
	}
	sort.Strings(names)
	// A manifest marks a ready project and is always the last published file.
	for i, name := range names {
		if name == "wbl.json" {
			names = append(append(names[:i:i], names[i+1:]...), name)
			break
		}
	}
	if recovering {
		expected, _ := json.Marshal(hashes)
		actual, _ := json.Marshal(journal.Files)
		if !bytes.Equal(expected, actual) {
			return result, fmt.Errorf("E-INIT-STATE: journal differs from qualified template")
		}
	} else {
		for _, name := range names {
			if err = initWrite(stage, name, files[name]); err != nil {
				return result, err
			}
			if err = step("stage:" + name); err != nil {
				return result, err
			}
		}
		if _, err = VerifyImports(filepath.Join(abs, initStage, "wbl.json")); err != nil {
			return result, err
		}
		journal = initJournal{Schema: "wbl-init-journal-v1", Options: o, Files: hashes}
		b, _ := json.MarshalIndent(journal, "", "  ")
		if err = initWrite(stage, "journal.json", append(b, '\n')); err != nil {
			return result, err
		}
		if err = initSync(stage); err != nil {
			return result, err
		}
		if err = initSync(root); err != nil {
			return result, err
		}
	}

	// Refuse unknown entries during recovery without following symlinks.
	allowed := map[string]bool{".": true, initStage: true, initStage + "/journal.json": true}
	for _, name := range names {
		for _, n := range []string{name, path.Join(initStage, name)} {
			allowed[n] = true
			for d := path.Dir(n); d != "."; d = path.Dir(d) {
				allowed[d] = true
			}
		}
	}
	if err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, e error) error {
		if e != nil {
			return fmt.Errorf("E-INIT-STATE: %w", e)
		}
		if !allowed[name] || d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("E-INIT-CONFLICT: unknown or symlink entry %s; preserved", name)
		}
		return nil
	}); err != nil {
		return result, err
	}
	if err = step("journal"); err != nil {
		return result, err
	}
	for _, name := range names {
		if err = initRootUnchanged(root, abs); err != nil {
			return result, err
		}
		if err = initMkdir(root, path.Dir(name)); err != nil {
			return result, err
		}
		existing, e := root.Lstat(name)
		if e == nil {
			b, info, e := initRead(root, name)
			if e != nil {
				return result, e
			}
			if !recovering || initSHA(b) != hashes[name] {
				return result, fmt.Errorf("E-INIT-CONFLICT: existing file %s changed; all files preserved", name)
			}
			_, staged, se := initRead(stage, name)
			if se == nil && !os.SameFile(staged, info) {
				return result, fmt.Errorf("E-INIT-CONFLICT: published identity changed %s", name)
			}
			if se != nil && !errors.Is(se, os.ErrNotExist) {
				return result, se
			}
			_ = existing
		} else {
			if !os.IsNotExist(e) {
				return result, fmt.Errorf("E-INIT-STATE: %w", e)
			}
			b, info, e := initRead(stage, name)
			if e != nil {
				return result, e
			}
			if initSHA(b) != hashes[name] {
				return result, fmt.Errorf("E-INIT-CONFLICT: staged file changed %s", name)
			}
			if err = step("before-link:" + name); err != nil {
				return result, err
			}
			if err = root.Link(path.Join(initStage, name), name); err != nil {
				return result, fmt.Errorf("E-INIT-PUBLISH: %w", err)
			}
			b, published, e := initRead(root, name)
			if e != nil {
				return result, e
			}
			if !os.SameFile(info, published) || initSHA(b) != hashes[name] {
				return result, fmt.Errorf("E-INIT-CONFLICT: publication identity changed %s", name)
			}
		}
		parent, e := root.Open(path.Dir(name))
		if e != nil {
			return result, fmt.Errorf("E-INIT-SYNC: %w", e)
		}
		e = parent.Sync()
		parent.Close()
		if e != nil {
			return result, fmt.Errorf("E-INIT-SYNC: %w", e)
		}
		if err = initSync(root); err != nil {
			return result, err
		}
		if err = step("published:" + name); err != nil {
			return result, err
		}
	}
	if err = initRootUnchanged(root, abs); err != nil {
		return result, err
	}
	if _, err = VerifyImports(filepath.Join(abs, "wbl.json")); err != nil {
		return result, err
	}
	if err = step("cleanup"); err != nil {
		return result, err
	}
	// Only known private links are removed; public files and pre-existing files are never removed.
	for _, name := range names {
		if err = stage.Remove(name); err != nil && !os.IsNotExist(err) {
			return result, fmt.Errorf("E-INIT-CLEANUP: %w", err)
		}
	}
	dirs := map[string]bool{}
	for _, name := range names {
		for d := path.Dir(name); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	sorted := []string{}
	for d := range dirs {
		sorted = append(sorted, d)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(sorted)))
	for _, d := range sorted {
		if err = stage.Remove(d); err != nil && !os.IsNotExist(err) {
			return result, fmt.Errorf("E-INIT-CLEANUP: %w", err)
		}
	}
	if err = stage.Remove("journal.json"); err != nil {
		return result, fmt.Errorf("E-INIT-CLEANUP: %w", err)
	}
	if err = root.Remove(initStage); err != nil {
		return result, fmt.Errorf("E-INIT-CLEANUP: %w", err)
	}
	if err = initSync(root); err != nil {
		return result, err
	}
	result = InitResult{Directory: abs, Manifest: "wbl.json", Options: o, Files: names}
	return result, nil
}
