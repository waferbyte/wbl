package toolchain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	ExpectedSchema     = "wbl-tooling-info-v1"
	ExpectedLanguage   = "1.2"
	ExpectedToolingAPI = "1"
)

type Options struct {
	CompilerPath string
	InitPath     string
}

type Info struct {
	Schema                string   `json:"schema"`
	CompilerVersion       string   `json:"compilerVersion"`
	LanguageVersion       string   `json:"languageVersion"`
	ToolingAPIVersion     string   `json:"toolingApiVersion"`
	DebugIntrospectionABI any      `json:"debugIntrospectionAbi"`
	InstallRoot           string   `json:"installRoot"`
	LibraryRoot           string   `json:"libraryRoot"`
	SpecificationPath     string   `json:"specificationPath"`
	SupportedTargets      []string `json:"supportedTargets"`
	CompilerPath          string   `json:"-"`
}

func Discover(ctx context.Context, options Options) (Info, error) {
	candidates := candidatePaths(options)
	var failures []string
	for _, candidate := range candidates {
		path, err := resolveCandidate(candidate)
		if err != nil {
			failures = append(failures, candidate+": "+err.Error())
			continue
		}
		info, err := readToolingInfo(ctx, path)
		if err != nil {
			failures = append(failures, path+": "+err.Error())
			continue
		}
		if err := Validate(info); err != nil {
			failures = append(failures, path+": "+err.Error())
			continue
		}
		info.CompilerPath = path
		return info, nil
	}
	return Info{}, fmt.Errorf("compatible wblc not found; tried %s", strings.Join(failures, "; "))
}

func Validate(info Info) error {
	if info.Schema != ExpectedSchema {
		return fmt.Errorf("tooling-info schema %q is incompatible", info.Schema)
	}
	if info.LanguageVersion != ExpectedLanguage {
		return fmt.Errorf("Waferbyte Language %q is incompatible with the WBLLS 0.3 policy; require language 1.2/compiler 1.2.x; select preserved WBLLS 0.2 for WBL 1.1 or WBLLS 0.1.5 with legacy SDK 1.0.22", info.LanguageVersion)
	}
	if info.ToolingAPIVersion != ExpectedToolingAPI {
		return fmt.Errorf("Tooling API %q is incompatible", info.ToolingAPIVersion)
	}
	if !compatibleCompilerVersion(info.CompilerVersion) {
		return fmt.Errorf("wblc %q is incompatible; require >=1.2.0 and <1.3.0 for language 1.2", info.CompilerVersion)
	}
	if info.InstallRoot == "" || info.LibraryRoot == "" || info.SpecificationPath == "" {
		return errors.New("tooling-info omitted required installation paths")
	}
	return nil
}

func candidatePaths(options Options) []string {
	// An explicit selection owns the workspace. Never substitute a different
	// compiler from the environment after a pinned selection fails validation.
	if strings.TrimSpace(options.CompilerPath) != "" {
		return []string{options.CompilerPath}
	}
	if strings.TrimSpace(options.InitPath) != "" {
		return []string{options.InitPath}
	}
	if home := os.Getenv("WBL_HOME"); strings.TrimSpace(home) != "" {
		return []string{filepath.Join(home, "bin", "wblc")}
	}
	var out []string
	add := func(path string) {
		if strings.TrimSpace(path) == "" {
			return
		}
		for _, existing := range out {
			if existing == path {
				return
			}
		}
		out = append(out, path)
	}
	add(options.CompilerPath)
	add(options.InitPath)
	if home := os.Getenv("WBL_HOME"); home != "" {
		add(filepath.Join(home, "bin", "wblc"))
	}
	add("wblc")
	return out
}

func resolveCandidate(candidate string) (string, error) {
	if strings.ContainsRune(candidate, os.PathSeparator) {
		info, err := os.Stat(candidate)
		if err != nil {
			return "", err
		}
		if info.IsDir() {
			candidate = filepath.Join(candidate, "bin", "wblc")
		}
		abs, err := filepath.Abs(candidate)
		if err != nil {
			return "", err
		}
		return abs, nil
	}
	path, err := exec.LookPath(candidate)
	if err != nil {
		return "", err
	}
	return path, nil
}

func readToolingInfo(ctx context.Context, compiler string) (Info, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, compiler, "tooling-info", "--json")
	raw, err := cmd.CombinedOutput()
	if err != nil {
		if runCtx.Err() != nil {
			return Info{}, runCtx.Err()
		}
		return Info{}, fmt.Errorf("tooling-info failed: %v: %s", err, strings.TrimSpace(string(raw)))
	}
	var info Info
	if err := json.Unmarshal(raw, &info); err != nil {
		return Info{}, fmt.Errorf("decode tooling-info JSON: %w", err)
	}
	return info, nil
}

func compatibleCompilerVersion(version string) bool {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return false
		}
		for _, digit := range part {
			if digit < '0' || digit > '9' {
				return false
			}
		}
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	patch, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	if major != 1 || minor != 2 {
		return false
	}
	return patch >= 0
}
