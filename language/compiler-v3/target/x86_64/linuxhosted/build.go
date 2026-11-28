package linuxhosted

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	core "waferbyte/wbl/compiler-v3/ir"
	"waferbyte/wbl/compiler-v3/target/x86_64/elf"
	"waferbyte/wbl/compiler-v3/target/x86_64/machine"
)

type BuildOptions struct {
	SourcePath string
	OutputPath string
	Entry      string
	EntryKind  string
}

func Build(program *core.Program, options BuildOptions) error {
	if strings.TrimSpace(options.OutputPath) == "" {
		return capabilityError("missing --out for build")
	}
	x86Program, err := GenerateX86Program(program, AssemblyOptions{SourcePath: options.SourcePath, Entry: options.Entry, EntryKind: options.EntryKind})
	if err != nil {
		return err
	}
	encoded, err := machine.EncodeProgram(x86Program)
	if err != nil {
		return fmt.Errorf("native encode x86 program: %w", err)
	}
	image, err := elf.WriteExecutable(encoded, "_start")
	if err != nil {
		return fmt.Errorf("write native ELF executable: %w", err)
	}
	if err := os.WriteFile(options.OutputPath, image, 0o755); err != nil {
		return fmt.Errorf("write native ELF executable: %w", err)
	}
	return nil
}

func ShortHashForBuild(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])[:16]
}
