package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"waferbyte/wbl/compiler-v3/ast"
	"waferbyte/wbl/compiler-v3/diagnostics"
	"waferbyte/wbl/compiler-v3/hir"
	"waferbyte/wbl/compiler-v3/ir"
	"waferbyte/wbl/compiler-v3/lexer"
	"waferbyte/wbl/compiler-v3/library"
	"waferbyte/wbl/compiler-v3/parser"
	"waferbyte/wbl/compiler-v3/project"
	"waferbyte/wbl/compiler-v3/semantic"
	"waferbyte/wbl/compiler-v3/source"
	"waferbyte/wbl/compiler-v3/target/x86_64/freestanding"
	"waferbyte/wbl/compiler-v3/target/x86_64/linuxhosted"
	"waferbyte/wbl/compiler-v3/target/x86_64/uefi"
	"waferbyte/wbl/compiler-v3/token"
	"waferbyte/wbl/compiler-v3/tooling"
)

const toolName = "wblc"

func main() {
	defer recoverInternalCompilerError()
	if len(os.Args) < 2 {
		usage()
		os.Exit(project.ExitConfig)
	}
	switch os.Args[1] {
	case "--version", "version":
		runVersion()
	case "--help", "help":
		usage()
	case "init":
		if code := runInit(os.Args[2:], os.Stdout, os.Stderr); code != 0 {
			os.Exit(code)
		}
	case "targets":
		runTargets()
	case "libraries":
		runLibraries()
	case "tooling-info":
		if len(os.Args) != 3 || os.Args[2] != "--json" {
			usage()
			os.Exit(project.ExitConfig)
		}
		runToolingInfoJSON()
	case "hash":
		if len(os.Args) != 3 {
			usage()
			os.Exit(project.ExitConfig)
		}
		runHash(os.Args[2])
	case "imports":
		if len(os.Args) < 3 || os.Args[2] != "verify" {
			usage()
			os.Exit(project.ExitConfig)
		}
		path, ok := parseImportsVerifyCommand(os.Args[3:])
		if !ok {
			usage()
			os.Exit(project.ExitConfig)
		}
		runImportsVerify(path)
	case "tokens":
		if len(os.Args) != 3 {
			usage()
			os.Exit(project.ExitConfig)
		}
		runTokens(os.Args[2])
	case "ast":
		if len(os.Args) != 3 {
			usage()
			os.Exit(project.ExitConfig)
		}
		runAST(os.Args[2])
	case "check":
		module, path, ok := parseModuleCommand(os.Args[2:])
		if !ok {
			usage()
			os.Exit(project.ExitConfig)
		}
		runCheck(module, path)
	case "hir":
		module, path, ok := parseModuleCommand(os.Args[2:])
		if !ok {
			usage()
			os.Exit(project.ExitConfig)
		}
		runHIR(module, path)
	case "ir":
		module, path, ok := parseModuleCommand(os.Args[2:])
		if !ok {
			usage()
			os.Exit(project.ExitConfig)
		}
		runIR(module, path)
	case "asm":
		options, ok := parseTargetCommand(os.Args[2:], false)
		if !ok {
			usage()
			os.Exit(project.ExitConfig)
		}
		runASM(options)
	case "build":
		if hasFlagValue(os.Args[2:], "--project") {
			options, ok := parseProjectBuildCommand(os.Args[2:])
			if !ok {
				usage()
				os.Exit(project.ExitConfig)
			}
			runProjectBuild(options)
			return
		}
		options, ok := parseTargetCommand(os.Args[2:], true)
		if !ok {
			usage()
			os.Exit(project.ExitConfig)
		}
		runBuild(options)
	case "run":
		options, ok := parseTargetCommand(os.Args[2:], false)
		if !ok {
			usage()
			os.Exit(project.ExitConfig)
		}
		runHosted(options)
	default:
		usage()
		os.Exit(project.ExitConfig)
	}
}

func recoverInternalCompilerError() {
	if recovered := recover(); recovered != nil {
		fmt.Fprint(os.Stderr, formatInternalCompilerError(recovered))
		os.Exit(project.ExitInternal)
	}
}

func formatInternalCompilerError(recovered any) string {
	return fmt.Sprintf("%s: E-INTERNAL-PANIC: INTERNAL COMPILER ERROR in %s: %v\nreport this compiler bug with the command and source that triggered it\n", toolName, project.CompilerVersion, recovered)
}

func usage() {
	fmt.Fprintf(os.Stderr, "usage: wblc init [--name NAME] [--target TARGET] [--template basic|modules] [--source src/main.wbl] [--json] DIRECTORY; wblc init --recover DIRECTORY\n")
	fmt.Fprintf(os.Stderr, "usage: %s --version\n       %s targets\n       %s libraries\n       %s tooling-info --json\n       %s hash <file.wbl>\n       %s imports verify --project wbl.json\n       %s tokens <file.wbl>\n       %s ast <file.wbl>\n       %s check --module <alias> <file.wbl>\n       %s hir --module <alias> <file.wbl>\n       %s ir --module <alias> <file.wbl>\n       %s asm --module <alias> --target x86_64-linux-hosted|x86_64-freestanding|x86_64-uefi [--entry alias.Callable] [--entry-kind get|set] [--out <file.asm>] <file.wbl>\n       %s build --project wbl.json [--profile debug|release|checked] [--debug-rendezvous=qemu] [--out <output>] [--no-cache] [--diagnostics=json] [--verbose|--quiet]\n       %s build --module <alias> --target x86_64-linux-hosted|x86_64-freestanding|x86_64-uefi [--entry alias.Callable] [--entry-kind get|set] --out <output> <file.wbl>\n       %s run --module <alias> --target x86_64-linux-hosted [--entry alias.Callable] [--entry-kind get|set] <file.wbl>\n", toolName, toolName, toolName, toolName, toolName, toolName, toolName, toolName, toolName, toolName, toolName, toolName, toolName, toolName, toolName)
}

func parseModuleCommand(args []string) (string, string, bool) {
	if len(args) == 1 {
		return "", args[0], true
	}
	if len(args) == 3 && args[0] == "--module" {
		return args[1], args[2], true
	}
	return "", "", false
}

type targetCommand struct {
	Module    string
	Target    string
	Out       string
	Path      string
	Entry     string
	EntryKind string
}

type projectBuildCommand struct {
	Manifest        string
	Profile         string
	Out             string
	DebugRendezvous string
	Diagnostics     string
	Verbose         bool
	Quiet           bool
	NoCache         bool
}

func parseTargetCommand(args []string, requireOut bool) (targetCommand, bool) {
	var options targetCommand
	for len(args) > 0 {
		switch args[0] {
		case "--module":
			if len(args) < 2 {
				return options, false
			}
			options.Module = args[1]
			args = args[2:]
		case "--target":
			if len(args) < 2 {
				return options, false
			}
			options.Target = args[1]
			args = args[2:]
		case "--out":
			if len(args) < 2 {
				return options, false
			}
			options.Out = args[1]
			args = args[2:]
		case "--entry":
			if len(args) < 2 {
				return options, false
			}
			options.Entry = args[1]
			args = args[2:]
		case "--entry-kind":
			if len(args) < 2 || (args[1] != "get" && args[1] != "set") {
				return options, false
			}
			options.EntryKind = args[1]
			args = args[2:]
		default:
			if strings.HasPrefix(args[0], "--") || options.Path != "" {
				return options, false
			}
			options.Path = args[0]
			args = args[1:]
		}
	}
	if options.Module == "" || options.Target == "" || options.Path == "" {
		return options, false
	}
	if requireOut && options.Out == "" {
		return options, false
	}
	return options, true
}

func hasFlagValue(args []string, flag string) bool {
	for i := 0; i < len(args); i++ {
		if args[i] == flag || strings.HasPrefix(args[i], flag+"=") {
			return true
		}
	}
	return false
}

func parseProjectBuildCommand(args []string) (projectBuildCommand, bool) {
	var options projectBuildCommand
	for len(args) > 0 {
		if value, ok := flagAssignment(args[0], "--project"); ok {
			options.Manifest = value
			args = args[1:]
			continue
		}
		if value, ok := flagAssignment(args[0], "--profile"); ok {
			options.Profile = value
			args = args[1:]
			continue
		}
		if value, ok := flagAssignment(args[0], "--out"); ok {
			options.Out = value
			args = args[1:]
			continue
		}
		if value, ok := flagAssignment(args[0], "--debug-rendezvous"); ok {
			options.DebugRendezvous = value
			args = args[1:]
			continue
		}
		if value, ok := flagAssignment(args[0], "--diagnostics"); ok {
			options.Diagnostics = value
			args = args[1:]
			continue
		}
		switch args[0] {
		case "--project":
			if len(args) < 2 {
				return options, false
			}
			options.Manifest = args[1]
			args = args[2:]
		case "--profile":
			if len(args) < 2 {
				return options, false
			}
			options.Profile = args[1]
			args = args[2:]
		case "--out":
			if len(args) < 2 {
				return options, false
			}
			options.Out = args[1]
			args = args[2:]
		case "--debug-rendezvous":
			if len(args) < 2 {
				return options, false
			}
			options.DebugRendezvous = args[1]
			args = args[2:]
		case "--diagnostics":
			if len(args) < 2 {
				return options, false
			}
			options.Diagnostics = args[1]
			args = args[2:]
		case "--verbose":
			options.Verbose = true
			args = args[1:]
		case "--quiet":
			options.Quiet = true
			args = args[1:]
		case "--no-cache":
			options.NoCache = true
			args = args[1:]
		default:
			return options, false
		}
	}
	if options.Manifest == "" {
		return options, false
	}
	if options.Diagnostics != "" && options.Diagnostics != "json" {
		return options, false
	}
	if options.Verbose && options.Quiet {
		return options, false
	}
	return options, true
}

func parseImportsVerifyCommand(args []string) (string, bool) {
	if len(args) == 1 {
		if value, ok := flagAssignment(args[0], "--project"); ok {
			return value, true
		}
	}
	if len(args) == 1 {
		return args[0], true
	}
	if len(args) == 2 && args[0] == "--project" {
		return args[1], true
	}
	return "", false
}

func flagAssignment(arg string, flag string) (string, bool) {
	prefix := flag + "="
	if !strings.HasPrefix(arg, prefix) {
		return "", false
	}
	return strings.TrimPrefix(arg, prefix), true
}

func readLex(path string) (source.File, []token.Token, error) {
	file, err := source.ReadFile(path)
	if err != nil {
		return source.File{}, nil, err
	}
	tokens, diag := lexer.ScanAll(file)
	if diag != nil {
		printDiagnostic(diag, file.Text, "")
		os.Exit(project.ExitDiagnostic)
	}
	return file, tokens, nil
}

func runTokens(path string) {
	_, tokens, err := readLex(path)
	if err != nil {
		exitWithDiagnostic("E-IO", path, err.Error(), project.ExitDiagnostic)
	}
	for index, tok := range tokens {
		fmt.Printf(
			"%04d %04d:%03d-%04d:%03d @%06d..%06d %-22s %q\n",
			index,
			tok.Span.Start.Line,
			tok.Span.Start.Column,
			tok.Span.End.Line,
			tok.Span.End.Column,
			tok.Span.Start.Offset,
			tok.Span.End.Offset,
			tok.Kind.String(),
			tok.Lexeme,
		)
	}
}

func runAST(path string) {
	file, tokens, err := readLex(path)
	if err != nil {
		exitWithDiagnostic("E-IO", path, err.Error(), project.ExitDiagnostic)
	}
	program, diag := parser.Parse(file, tokens)
	if diag != nil {
		printDiagnostic(diag, file.Text, "")
		os.Exit(project.ExitDiagnostic)
	}
	bytes, err := ast.DumpJSON(program)
	if err != nil {
		exitWithDiagnostic("E-INTERNAL", path, err.Error(), project.ExitInternal)
	}
	fmt.Println(string(bytes))
}

func runCheck(module string, path string) {
	result, diag := semantic.AnalyzePath(path, semanticOptions(module))
	if diag != nil {
		printDiagnostic(diag, "", "")
		os.Exit(project.ExitDiagnostic)
	}
	fmt.Println("semantic check: PASS")
	fmt.Printf("modules: %d\n", result.Program.Totals.Modules)
	fmt.Printf("variables: %d\n", result.Program.Totals.Variables)
	fmt.Printf("functions: %d\n", result.Program.Totals.GetFunctions+result.Program.Totals.SetFunctions)
	fmt.Printf("hidden literals: %d\n", result.Program.Totals.HiddenLiterals)
}

func runHIR(module string, path string) {
	result, diag := semantic.AnalyzePath(path, semanticOptions(module))
	if diag != nil {
		printDiagnostic(diag, "", "")
		os.Exit(project.ExitDiagnostic)
	}
	bytes, err := hir.DumpJSON(result.Program)
	if err != nil {
		exitWithDiagnostic("E-INTERNAL", path, err.Error(), project.ExitInternal)
	}
	fmt.Println(string(bytes))
}

func runIR(module string, path string) {
	program := compileCoreIR(module, path)
	bytes, err := ir.DumpJSON(program)
	if err != nil {
		exitWithDiagnostic("E-INTERNAL", path, err.Error(), project.ExitInternal)
	}
	fmt.Println(string(bytes))
}

func compileCoreIR(module string, path string) *ir.Program {
	result, diag := semantic.AnalyzePath(path, semanticOptions(module))
	if diag != nil {
		printDiagnostic(diag, "", "")
		os.Exit(project.ExitDiagnostic)
	}
	program, err := ir.Lower(result.Program)
	if err != nil {
		exitWithDiagnostic("E-IR", path, err.Error(), project.ExitInternal)
	}
	if err := ir.Verify(program); err != nil {
		exitWithDiagnostic("E-IR", path, err.Error(), project.ExitInternal)
	}
	return program
}

func semanticOptions(module string) semantic.Options {
	return semantic.Options{ModuleAlias: module, LayoutResolver: library.MustCatalogResolver()}
}

func runASM(options targetCommand) {
	if options.Target != linuxhosted.TargetName && options.Target != freestanding.TargetName && options.Target != uefi.TargetName {
		exitWithDiagnostic("E-TARGET", options.Path, fmt.Sprintf("unsupported target %q", options.Target), project.ExitConfig)
	}
	program := compileCoreIR(options.Module, options.Path)
	var (
		asmText string
		err     error
	)
	switch options.Target {
	case uefi.TargetName:
		asmText, err = uefi.GenerateAssembly(program, uefi.AssemblyOptions{SourcePath: options.Path, Entry: options.Entry, EntryKind: options.EntryKind})
	case freestanding.TargetName:
		asmText, err = freestanding.GenerateAssembly(program, freestanding.AssemblyOptions{SourcePath: options.Path, Entry: options.Entry, EntryKind: options.EntryKind})
	default:
		asmText, err = linuxhosted.GenerateAssembly(program, linuxhosted.AssemblyOptions{SourcePath: options.Path, Entry: options.Entry, EntryKind: options.EntryKind})
	}
	if err != nil {
		exitWithDiagnostic("E-TARGET", options.Path, err.Error(), project.ExitDiagnostic)
	}
	if options.Out != "" {
		if err := os.WriteFile(options.Out, []byte(asmText), 0o644); err != nil {
			exitWithDiagnostic("E-IO", options.Out, err.Error(), project.ExitDiagnostic)
		}
		return
	}
	fmt.Print(asmText)
}

func runBuild(options targetCommand) {
	if options.Target != linuxhosted.TargetName && options.Target != freestanding.TargetName && options.Target != uefi.TargetName {
		exitWithDiagnostic("E-TARGET", options.Path, fmt.Sprintf("unsupported target %q", options.Target), project.ExitConfig)
	}
	program := compileCoreIR(options.Module, options.Path)
	var err error
	switch options.Target {
	case uefi.TargetName:
		err = uefi.Build(program, uefi.BuildOptions{SourcePath: options.Path, OutputPath: options.Out, Entry: options.Entry, EntryKind: options.EntryKind})
	case freestanding.TargetName:
		err = freestanding.Build(program, freestanding.BuildOptions{SourcePath: options.Path, OutputPath: options.Out, Entry: options.Entry, EntryKind: options.EntryKind})
	default:
		err = linuxhosted.Build(program, linuxhosted.BuildOptions{SourcePath: options.Path, OutputPath: options.Out, Entry: options.Entry, EntryKind: options.EntryKind})
	}
	if err != nil {
		exitWithDiagnostic("E-TARGET", options.Path, err.Error(), project.ExitDiagnostic)
	}
	printSingleBuildSummary(options.Out, options.Target)
}

func runHosted(options targetCommand) {
	if options.Target == freestanding.TargetName {
		exitWithDiagnostic("E-TARGET", options.Path, fmt.Sprintf("%s cannot run without an environment harness; use build to produce a relocatable object", freestanding.TargetName), project.ExitConfig)
	}
	if options.Target == uefi.TargetName {
		exitWithDiagnostic("E-TARGET", options.Path, fmt.Sprintf("%s requires firmware/OVMF; use build to produce BOOTX64.EFI", uefi.TargetName), project.ExitConfig)
	}
	if options.Target != linuxhosted.TargetName {
		exitWithDiagnostic("E-TARGET", options.Path, fmt.Sprintf("unsupported target %q", options.Target), project.ExitConfig)
	}
	output := filepath.Join(os.TempDir(), "wblc-run-"+filepath.Base(options.Path))
	program := compileCoreIR(options.Module, options.Path)
	if err := linuxhosted.Build(program, linuxhosted.BuildOptions{SourcePath: options.Path, OutputPath: output, Entry: options.Entry, EntryKind: options.EntryKind}); err != nil {
		exitWithDiagnostic("E-TARGET", options.Path, err.Error(), project.ExitDiagnostic)
	}
	cmd := exec.Command(output)
	err := cmd.Run()
	if err == nil {
		fmt.Println("exit: 0")
		return
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		fmt.Printf("exit: %d\n", exitErr.ExitCode())
		return
	}
	exitWithDiagnostic("E-RUN", options.Path, err.Error(), project.ExitDiagnostic)
}

func runProjectBuild(options projectBuildCommand) {
	result, err := project.BuildProject(project.BuildOptions{
		ManifestPath:    options.Manifest,
		Profile:         options.Profile,
		Output:          options.Out,
		DebugRendezvous: options.DebugRendezvous,
		Diagnostics:     options.Diagnostics,
		Verbose:         options.Verbose,
		Quiet:           options.Quiet,
		NoCache:         options.NoCache,
	})
	if err != nil {
		printProjectError(err, options.Diagnostics)
		os.Exit(exitCodeForError(err))
	}
	if options.Quiet {
		return
	}
	if options.Verbose {
		fmt.Println(project.VerboseSummary(result))
		return
	}
	fmt.Println(project.Summary(result))
}

func runVersion() {
	fmt.Printf("%s\nWaferbyte Language %s\ntargets: %s, %s, %s\n", project.CompilerVersion, project.LanguageVersion, linuxhosted.TargetName, freestanding.TargetName, uefi.TargetName)
}

func runTargets() {
	fmt.Println(linuxhosted.TargetName)
	fmt.Println(freestanding.TargetName)
	fmt.Println(uefi.TargetName)
}

func runLibraries() {
	if err := library.ValidateIndex(); err != nil {
		exitWithDiagnostic("E-LIB-INDEX", "<libraries>", err.Error(), project.ExitConfig)
	}
	index, err := library.LoadIndex()
	if err != nil {
		exitWithDiagnostic("E-LIB-INDEX", "<libraries>", err.Error(), project.ExitInternal)
	}
	for _, meta := range index.Libraries {
		fmt.Printf("%s %s %s %s\n", meta.Name, meta.Version, meta.SHA256, strings.Join(meta.Targets, ","))
	}
}

func runToolingInfoJSON() {
	root := discoverInstallRoot()
	info := tooling.ToolingInfo(root, filepath.Join(root, "library"), filepath.Join(root, "specification", "WBL_1.2_STRING_LITERAL_AMENDMENT.md"))
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(info); err != nil {
		exitWithDiagnostic("E-INTERNAL", "<tooling-info>", err.Error(), project.ExitInternal)
	}
}

func discoverInstallRoot() string {
	exe, err := os.Executable()
	if err != nil {
		cwd, _ := os.Getwd()
		return filepath.Clean(cwd)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	exeDir := filepath.Dir(exe)
	candidates := []string{filepath.Join(exeDir, ".."), exeDir}
	for _, candidate := range candidates {
		if info, err := os.Stat(filepath.Join(candidate, "library")); err == nil && info.IsDir() {
			return filepath.Clean(candidate)
		}
	}
	return filepath.Clean(exeDir)
}

func runHash(path string) {
	sum, err := project.SourceSHA256(path)
	if err != nil {
		exitWithDiagnostic("E-IO", path, err.Error(), project.ExitDiagnostic)
	}
	fmt.Printf("%s  %s\n", sum, path)
}

func runImportsVerify(path string) {
	result, err := project.VerifyImports(path)
	if err != nil {
		printProjectError(err, "")
		os.Exit(exitCodeForError(err))
	}
	fmt.Println("imports verify: PASS")
	fmt.Printf("project=%s\n", result.Project)
	fmt.Printf("sources=%d\n", result.Sources)
	fmt.Printf("modules=%d\n", result.Modules)
	fmt.Printf("libraries=%d\n", result.Libraries)
	fmt.Printf("layout-catalogs=%d\n", result.LayoutCatalogs)
}

func printSingleBuildSummary(output string, target string) {
	if output == "" {
		return
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		return
	}
	fmt.Printf("target=%s output=%s size=%d sha256=%s\n", target, output, len(raw), sha256Hex(raw))
}

func printDiagnostic(diag *diagnostics.Diagnostic, text string, mode string) {
	if mode == "json" {
		raw, err := diag.JSON()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: E-INTERNAL: encode diagnostic: %v\n", toolName, err)
			return
		}
		fmt.Fprintln(os.Stderr, string(raw))
		return
	}
	fmt.Fprintln(os.Stderr, diag.FormatCLIWithSource(toolName, text))
}

func exitWithDiagnostic(code string, file string, message string, exitCode int) {
	diag := diagnostics.Diagnostic{
		Category: code,
		Code:     code,
		Severity: "error",
		File:     file,
		Span:     commandSpan(),
		Message:  message,
	}
	printDiagnostic(&diag, "", "")
	os.Exit(exitCode)
}

func commandSpan() source.Span {
	pos := source.Position{Line: 1, Column: 1}
	return source.Span{Start: pos, End: pos}
}

func printProjectError(err error, mode string) {
	if diag, ok := err.(*diagnostics.Diagnostic); ok {
		printDiagnostic(diag, "", mode)
		return
	}
	diag := diagnostics.Diagnostic{Category: codeFromError(err), Code: codeFromError(err), Severity: "error", File: "<project>", Span: commandSpan(), Message: stripCode(err)}
	printDiagnostic(&diag, "", mode)
}

func exitCodeForError(err error) int {
	code := codeFromError(err)
	if strings.HasPrefix(code, "E-BUILD") || strings.HasPrefix(code, "E-LIB") || strings.HasPrefix(code, "E-LAYOUT") {
		return project.ExitConfig
	}
	if strings.HasPrefix(code, "E-INTERNAL") || strings.HasPrefix(code, "E-IR") || strings.HasPrefix(code, "E-CACHE") {
		return project.ExitInternal
	}
	return project.ExitDiagnostic
}

func codeFromError(err error) string {
	text := err.Error()
	if i := strings.Index(text, ":"); i > 0 && strings.HasPrefix(text[:i], "E-") {
		return text[:i]
	}
	return "E-INTERNAL"
}

func stripCode(err error) string {
	text := err.Error()
	if i := strings.Index(text, ":"); i > 0 && strings.HasPrefix(text[:i], "E-") {
		return strings.TrimSpace(text[i+1:])
	}
	return text
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
