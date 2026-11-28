// Package uefi implements the V3 x86_64-uefi profile. It reuses the common
// x86-64 WBL runtime ABI and emits native PE32+ EFI applications.
package uefi

import (
	"fmt"
	"os"
	"strings"

	core "waferbyte/wbl/compiler-v3/ir"
	"waferbyte/wbl/compiler-v3/systemdebugmap"
	"waferbyte/wbl/compiler-v3/target/x86_64/linuxhosted"
	"waferbyte/wbl/compiler-v3/target/x86_64/machine"
	"waferbyte/wbl/compiler-v3/target/x86_64/pe"
)

const TargetName = linuxhosted.UEFITargetName

type AssemblyOptions = linuxhosted.AssemblyOptions

type BuildOptions struct {
	SourcePath      string
	OutputPath      string
	Entry           string
	EntryKind       string
	TestMode        bool
	DebugRendezvous string
}

func GenerateAssembly(program *core.Program, options AssemblyOptions) (string, error) {
	return linuxhosted.GenerateUEFIAssembly(program, options)
}

func Build(program *core.Program, options BuildOptions) error {
	if strings.TrimSpace(options.OutputPath) == "" {
		return fmt.Errorf("%s V3-10: missing --out for build", TargetName)
	}
	if options.DebugRendezvous != "" && options.DebugRendezvous != "qemu" {
		return fmt.Errorf("%s: unsupported debug rendezvous mode %q", TargetName, options.DebugRendezvous)
	}
	x86Program, err := linuxhosted.GenerateUEFIX86Program(program, AssemblyOptions{
		SourcePath:      options.SourcePath,
		Entry:           options.Entry,
		EntryKind:       options.EntryKind,
		UEFITest:        options.TestMode,
		DebugRendezvous: options.DebugRendezvous,
	})
	if err != nil {
		return err
	}
	if options.DebugRendezvous != "" {
		imageID, err := systemdebugmap.DebugImageID(program, TargetName, "debug")
		if err != nil {
			return fmt.Errorf("derive system debug image ID: %w", err)
		}
		x86Program = systemdebugmap.AppendSection(x86Program, imageID, systemdebugmap.TargetUEFI)
	}
	encoded, err := machine.EncodeProgram(x86Program)
	if err != nil {
		return fmt.Errorf("native encode x86 program: %w", err)
	}
	image, err := pe.WriteEFI(encoded, pe.Options{EntrySymbol: "wbl_uefi_entry"})
	if err != nil {
		return fmt.Errorf("write native PE32+ EFI image: %w", err)
	}
	if err := os.WriteFile(options.OutputPath, image, 0o644); err != nil {
		return fmt.Errorf("write native PE32+ EFI image: %w", err)
	}
	return nil
}
