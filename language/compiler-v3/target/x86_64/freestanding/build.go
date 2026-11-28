// Package freestanding implements the V3 x86_64-freestanding profile. It emits
// Linux-free assembly for inspection and native ELF64 relocatable objects for
// an external environment harness or later freestanding loader.
package freestanding

import (
	"fmt"
	"os"
	"strings"

	core "waferbyte/wbl/compiler-v3/ir"
	"waferbyte/wbl/compiler-v3/target/x86_64/elf"
	"waferbyte/wbl/compiler-v3/target/x86_64/linuxhosted"
	"waferbyte/wbl/compiler-v3/target/x86_64/machine"
)

const TargetName = linuxhosted.FreestandingTargetName

type AssemblyOptions = linuxhosted.AssemblyOptions

type BuildOptions struct {
	SourcePath string
	OutputPath string
	Entry      string
	EntryKind  string
}

func GenerateAssembly(program *core.Program, options AssemblyOptions) (string, error) {
	return linuxhosted.GenerateFreestandingAssembly(program, options)
}

func Build(program *core.Program, options BuildOptions) error {
	if strings.TrimSpace(options.OutputPath) == "" {
		return fmt.Errorf("%s V3-09: missing --out for build", TargetName)
	}
	x86Program, err := linuxhosted.GenerateFreestandingX86Program(program, AssemblyOptions{
		SourcePath: options.SourcePath,
		Entry:      options.Entry,
		EntryKind:  options.EntryKind,
	})
	if err != nil {
		return err
	}
	encoded, err := machine.EncodeProgram(x86Program)
	if err != nil {
		return fmt.Errorf("native encode x86 program: %w", err)
	}
	object, err := elf.WriteRelocatable(encoded)
	if err != nil {
		return fmt.Errorf("write native ELF relocatable: %w", err)
	}
	if err := os.WriteFile(options.OutputPath, object, 0o644); err != nil {
		return fmt.Errorf("write native ELF relocatable: %w", err)
	}
	return nil
}
