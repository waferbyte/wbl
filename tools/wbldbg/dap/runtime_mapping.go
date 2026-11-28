package dap

import (
	"fmt"

	"waferbyte/sdk/developer-tools/wbldbg/sourcemap"
	"waferbyte/sdk/developer-tools/wbldbg/systemdebugmap"
)

type runtimeAddress uint64

type runtimeMapper interface {
	Active() bool
	StaticToRuntime(sourcemap.Range) (uint64, error)
	RuntimeToSource(uint64) (sourcemap.Range, bool)
	RegistryLocators() (uint64, uint64, bool)
	LoadGeneration() uint64
}

type hostedMapper struct {
	sourceMap *sourcemap.Map
	symbols   map[string]uint64
}

func (m hostedMapper) Active() bool { return true }

func (m hostedMapper) StaticToRuntime(r sourcemap.Range) (uint64, error) {
	return r.Address, nil
}

func (m hostedMapper) RuntimeToSource(pc uint64) (sourcemap.Range, bool) {
	if m.sourceMap == nil {
		return sourcemap.Range{}, false
	}
	return m.sourceMap.LookupAddress(pc)
}

func (m hostedMapper) RegistryLocators() (uint64, uint64, bool) {
	base := m.symbols["wbl_display_registry_base"]
	count := m.symbols["wbl_display_registry_count"]
	return base, count, base != 0 && count != 0
}

func (m hostedMapper) LoadGeneration() uint64 { return 1 }

type uefiMapper struct {
	sourceMap            *sourcemap.Map
	imageBase            uint64
	registryBaseLocator  uint64
	registryCountLocator uint64
	loadGeneration       uint64
}

func (m uefiMapper) Active() bool { return m.imageBase != 0 }

func (m uefiMapper) StaticToRuntime(r sourcemap.Range) (uint64, error) {
	return checkedAdd(m.imageBase, r.Address)
}

func (m uefiMapper) RuntimeToSource(pc uint64) (sourcemap.Range, bool) {
	if m.sourceMap == nil || pc < m.imageBase {
		return sourcemap.Range{}, false
	}
	return m.sourceMap.LookupAddress(pc - m.imageBase)
}

func (m uefiMapper) RegistryLocators() (uint64, uint64, bool) {
	return m.registryBaseLocator, m.registryCountLocator, m.registryBaseLocator != 0 && m.registryCountLocator != 0
}

func (m uefiMapper) LoadGeneration() uint64 { return m.loadGeneration }

type freestandingMapper struct {
	sourceMap            *sourcemap.Map
	sections             map[string]systemdebugmap.SectionRecord
	registryBaseLocator  uint64
	registryCountLocator uint64
	loadGeneration       uint64
}

func (m freestandingMapper) Active() bool { return len(m.sections) > 0 }

func (m freestandingMapper) StaticToRuntime(r sourcemap.Range) (uint64, error) {
	section, ok := m.sections[r.Section]
	if !ok {
		return 0, fmt.Errorf("section %s is not loaded", r.Section)
	}
	if section.RuntimeBase == 0 {
		return 0, fmt.Errorf("section %s has no runtime base", r.Section)
	}
	if r.Address > section.RuntimeSize || r.Size > section.RuntimeSize-r.Address {
		return 0, fmt.Errorf("section %s offset range outside loaded section", r.Section)
	}
	return checkedAdd(section.RuntimeBase, r.Address)
}

func (m freestandingMapper) RuntimeToSource(pc uint64) (sourcemap.Range, bool) {
	if m.sourceMap == nil {
		return sourcemap.Range{}, false
	}
	for _, section := range m.sections {
		if section.RuntimeBase == 0 || section.RuntimeSize == 0 {
			continue
		}
		if pc < section.RuntimeBase || pc-section.RuntimeBase >= section.RuntimeSize {
			continue
		}
		if r, ok := m.sourceMap.LookupSectionAddress(section.Name, pc-section.RuntimeBase); ok {
			return r, true
		}
	}
	return sourcemap.Range{}, false
}

func (m freestandingMapper) RegistryLocators() (uint64, uint64, bool) {
	return m.registryBaseLocator, m.registryCountLocator, m.registryBaseLocator != 0 && m.registryCountLocator != 0
}

func (m freestandingMapper) LoadGeneration() uint64 { return m.loadGeneration }

func checkedAdd(base, off uint64) (uint64, error) {
	if off > ^uint64(0)-base {
		return 0, fmt.Errorf("runtime address overflow")
	}
	return base + off, nil
}
