package artifact

import (
	debugelf "debug/elf"
	debugpe "debug/pe"
	"fmt"

	"waferbyte/sdk/developer-tools/wbldbg/introspection"
	"waferbyte/sdk/developer-tools/wbldbg/systemdebugmap"
)

type HostedInfo struct {
	Path          string
	HasDWARF      bool
	Entry         uint64
	Executable    bool
	Introspection *introspection.Payload
	Symbols       map[string]uint64
}

type SystemInfo struct {
	Path          string
	Target        string
	Introspection *introspection.Payload
	Rendezvous    *systemdebugmap.Payload
	RendezvousRaw []byte
	Symbols       map[string]uint64
	Entry         uint64
	ImageBase     uint64
}

func InspectHostedELF(path string) (HostedInfo, error) {
	file, err := debugelf.Open(path)
	if err != nil {
		return HostedInfo{}, fmt.Errorf("open ELF: %w", err)
	}
	defer file.Close()
	if file.Class != debugelf.ELFCLASS64 || file.Data != debugelf.ELFDATA2LSB {
		return HostedInfo{}, fmt.Errorf("unsupported ELF class/data: %s/%s", file.Class, file.Data)
	}
	if file.Machine != debugelf.EM_X86_64 {
		return HostedInfo{}, fmt.Errorf("unsupported ELF machine: %s", file.Machine)
	}
	if file.Type != debugelf.ET_EXEC {
		return HostedInfo{}, fmt.Errorf("unsupported ELF type: %s", file.Type)
	}
	for _, name := range []string{".debug_info", ".debug_abbrev", ".debug_line", ".debug_str"} {
		if file.Section(name) == nil {
			return HostedInfo{}, fmt.Errorf("hosted debug ELF missing %s", name)
		}
	}
	if file.Section(".text") == nil {
		return HostedInfo{}, fmt.Errorf("hosted ELF missing .text")
	}
	symbols := map[string]uint64{}
	if syms, err := file.Symbols(); err == nil {
		for _, sym := range syms {
			if sym.Name != "" {
				symbols[sym.Name] = sym.Value
			}
		}
	}
	if syms, err := file.DynamicSymbols(); err == nil {
		for _, sym := range syms {
			if sym.Name != "" {
				symbols[sym.Name] = sym.Value
			}
		}
	}
	var payload *introspection.Payload
	if section := file.Section(introspection.SectionName); section != nil {
		raw, err := section.Data()
		if err != nil {
			return HostedInfo{}, fmt.Errorf("read %s: %w", introspection.SectionName, err)
		}
		payload, err = introspection.Parse(raw)
		if err != nil {
			return HostedInfo{}, fmt.Errorf("parse %s: %w", introspection.SectionName, err)
		}
	}
	return HostedInfo{Path: path, Entry: file.Entry, Executable: true, HasDWARF: true, Introspection: payload, Symbols: symbols}, nil
}

func InspectUEFIPE(path string) (SystemInfo, error) {
	file, err := debugpe.Open(path)
	if err != nil {
		return SystemInfo{}, fmt.Errorf("open PE: %w", err)
	}
	defer file.Close()
	if file.Machine != debugpe.IMAGE_FILE_MACHINE_AMD64 {
		return SystemInfo{}, fmt.Errorf("unsupported PE machine: %#x", file.Machine)
	}
	opt, ok := file.OptionalHeader.(*debugpe.OptionalHeader64)
	if !ok {
		return SystemInfo{}, fmt.Errorf("unsupported PE optional header")
	}
	if opt.Subsystem != debugpe.IMAGE_SUBSYSTEM_EFI_APPLICATION {
		return SystemInfo{}, fmt.Errorf("PE is not an EFI application: subsystem %#x", opt.Subsystem)
	}
	payload, _, err := readPEIntrospection(file)
	if err != nil {
		return SystemInfo{}, err
	}
	rdv, rdvRaw, err := readPERendezvous(file)
	if err != nil {
		return SystemInfo{}, err
	}
	return SystemInfo{Path: path, Target: "x86_64-uefi", Entry: uint64(opt.AddressOfEntryPoint), ImageBase: opt.ImageBase, Introspection: payload, Rendezvous: rdv, RendezvousRaw: rawOrFull(rdvRaw, rdv), Symbols: map[string]uint64{}}, nil
}

func InspectFreestandingELF(path string) (SystemInfo, error) {
	file, err := debugelf.Open(path)
	if err != nil {
		return SystemInfo{}, fmt.Errorf("open ELF: %w", err)
	}
	defer file.Close()
	if file.Class != debugelf.ELFCLASS64 || file.Data != debugelf.ELFDATA2LSB {
		return SystemInfo{}, fmt.Errorf("unsupported ELF class/data: %s/%s", file.Class, file.Data)
	}
	if file.Machine != debugelf.EM_X86_64 {
		return SystemInfo{}, fmt.Errorf("unsupported ELF machine: %s", file.Machine)
	}
	if file.Type != debugelf.ET_REL {
		return SystemInfo{}, fmt.Errorf("unsupported freestanding ELF type: %s", file.Type)
	}
	payload, err := readELFIntrospection(file)
	if err != nil {
		return SystemInfo{}, err
	}
	rdv, rdvRaw, err := readELFRendezvous(file)
	if err != nil {
		return SystemInfo{}, err
	}
	symbols := map[string]uint64{}
	if syms, err := file.Symbols(); err == nil {
		for _, sym := range syms {
			if sym.Name != "" {
				symbols[sym.Name] = sym.Value
			}
		}
	}
	return SystemInfo{Path: path, Target: "x86_64-freestanding", Introspection: payload, Rendezvous: rdv, RendezvousRaw: rawOrFull(rdvRaw, rdv), Symbols: symbols}, nil
}

func readELFIntrospection(file *debugelf.File) (*introspection.Payload, error) {
	section := file.Section(introspection.SectionName)
	if section == nil {
		return nil, nil
	}
	raw, err := section.Data()
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", introspection.SectionName, err)
	}
	payload, err := introspection.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", introspection.SectionName, err)
	}
	return payload, nil
}

func readELFRendezvous(file *debugelf.File) (*systemdebugmap.Payload, []byte, error) {
	section := file.Section(systemdebugmap.SectionName)
	if section == nil {
		return nil, nil, fmt.Errorf("system debug artifact missing %s", systemdebugmap.SectionName)
	}
	raw, err := section.Data()
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", systemdebugmap.SectionName, err)
	}
	payload, err := systemdebugmap.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("parse %s: %w", systemdebugmap.SectionName, err)
	}
	return payload, raw, nil
}

func readPEIntrospection(file *debugpe.File) (*introspection.Payload, []byte, error) {
	for _, section := range file.Sections {
		if section.Name != introspection.SectionName {
			continue
		}
		raw, err := section.Data()
		if err != nil {
			return nil, nil, fmt.Errorf("read %s: %w", introspection.SectionName, err)
		}
		payload, err := introspection.Parse(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("parse %s: %w", introspection.SectionName, err)
		}
		return payload, raw, nil
	}
	return nil, nil, nil
}

func readPERendezvous(file *debugpe.File) (*systemdebugmap.Payload, []byte, error) {
	for _, section := range file.Sections {
		if section.Name != systemdebugmap.SectionName {
			continue
		}
		raw, err := section.Data()
		if err != nil {
			return nil, nil, fmt.Errorf("read %s: %w", systemdebugmap.SectionName, err)
		}
		payload, err := systemdebugmap.Parse(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("parse %s: %w", systemdebugmap.SectionName, err)
		}
		return payload, raw, nil
	}
	return nil, nil, fmt.Errorf("system debug artifact missing %s", systemdebugmap.SectionName)
}

func rawOrFull(raw []byte, payload *systemdebugmap.Payload) []byte {
	if payload == nil {
		return nil
	}
	need := payload.StaticPayloadSize()
	if len(raw) >= need {
		return append([]byte(nil), raw[:need]...)
	}
	return append([]byte(nil), raw...)
}
