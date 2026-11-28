package sourcemap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const Schema = "wbl-source-map-v1"

type Map struct {
	Schema        string      `json:"schema"`
	FormatVersion string      `json:"formatVersion"`
	Language      string      `json:"language"`
	Compiler      string      `json:"compiler"`
	ArtifactSHA   string      `json:"artifactSHA256"`
	Target        string      `json:"target"`
	Profile       string      `json:"profile"`
	AddressUnit   string      `json:"addressUnit"`
	Sources       []Source    `json:"sources"`
	Functions     []Function  `json:"functions"`
	Ranges        []Range     `json:"ranges"`
	VariableViews *ViewLayout `json:"variableViews,omitempty"`

	path         string
	project      string
	sourceByRel  map[string]Source
	relByModule  map[string]string
	relByAbs     map[string]string
	rangesByAddr []Range
	rangesByLine map[string]map[int][]Range
	maxRangeSize uint64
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
type Source struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type Function struct {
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

type Range struct {
	Section     string `json:"section"`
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
}

func Load(path, artifact, projectRoot string) (*Map, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Map
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse .wblmap: %w", err)
	}
	m.path = path
	m.project = projectRoot
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if artifact != "" {
		sum, err := fileSHA256(artifact)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(sum, m.ArtifactSHA) {
			return nil, fmt.Errorf("stale .wblmap: artifact SHA %s does not match map %s", sum, m.ArtifactSHA)
		}
	}
	m.index(projectRoot)
	return &m, nil
}

func Discover(program, explicit string) string {
	if explicit != "" {
		return explicit
	}
	return program + ".wblmap"
}

func (m *Map) Validate() error {
	if l := m.VariableViews; l != nil {
		if l.Version != 1 || l.BlockCount != 4096 || l.RegistryCount > 1000000 || l.Ticket != 104 || l.Registry > 1<<30 || l.Tags > l.Registry || l.Registry-l.Tags < 4096*8 || l.Payloads > l.Tags || l.Tags-l.Payloads < 4096*4096 || l.Used > l.Payloads || l.Payloads-l.Used < 4096*8 {
			return fmt.Errorf("unsupported Variable View source-map layout")
		}
	}

	if m.Schema != Schema {
		return fmt.Errorf("unsupported source map schema %q", m.Schema)
	}
	if m.FormatVersion != "1" {
		return fmt.Errorf("unsupported source map version %q", m.FormatVersion)
	}
	switch {
	case m.Target == "x86_64-linux-hosted" && m.AddressUnit == "elf64-virtual-address":
	case m.Target == "x86_64-uefi" && m.AddressUnit == "pe32plus-rva":
	case m.Target == "x86_64-freestanding" && m.AddressUnit == "section-offset":
	default:
		return fmt.Errorf("unsupported source map target/address model %s/%s", m.Target, m.AddressUnit)
	}
	if m.ArtifactSHA == "" {
		return fmt.Errorf("source map missing artifactSHA256")
	}
	return nil
}

func (m *Map) Path() string {
	return m.path
}

func (m *Map) index(projectRoot string) {
	m.sourceByRel = map[string]Source{}
	m.relByAbs = map[string]string{}
	moduleToRel := map[string][]string{}
	for _, src := range m.Sources {
		rel := filepath.ToSlash(filepath.Clean(src.Path))
		m.sourceByRel[rel] = src
		moduleToRel[filepath.Base(rel)] = append(moduleToRel[filepath.Base(rel)], rel)
		if projectRoot != "" {
			abs := filepath.Clean(filepath.Join(projectRoot, filepath.FromSlash(rel)))
			m.relByAbs[abs] = rel
		}
	}
	m.relByModule = map[string]string{}
	for module, rels := range moduleToRel {
		if len(rels) == 1 {
			m.relByModule[module] = rels[0]
		}
	}
	m.rangesByAddr = append([]Range(nil), m.Ranges...)
	m.maxRangeSize = 0
	for _, r := range m.rangesByAddr {
		if r.Size > m.maxRangeSize {
			m.maxRangeSize = r.Size
		}
	}
	sort.SliceStable(m.rangesByAddr, func(i, j int) bool {
		if m.rangesByAddr[i].Address != m.rangesByAddr[j].Address {
			return m.rangesByAddr[i].Address < m.rangesByAddr[j].Address
		}
		return m.rangesByAddr[i].Size < m.rangesByAddr[j].Size
	})
	m.rangesByLine = map[string]map[int][]Range{}
	for _, r := range m.Ranges {
		if r.Generated || r.Size == 0 {
			continue
		}
		rel := m.relForModule(r.ModulePath)
		if rel == "" {
			continue
		}
		if m.rangesByLine[rel] == nil {
			m.rangesByLine[rel] = map[int][]Range{}
		}
		m.rangesByLine[rel][r.Line] = append(m.rangesByLine[rel][r.Line], r)
	}
	for rel := range m.rangesByLine {
		for line := range m.rangesByLine[rel] {
			sort.SliceStable(m.rangesByLine[rel][line], func(i, j int) bool {
				return m.rangesByLine[rel][line][i].Address < m.rangesByLine[rel][line][j].Address
			})
		}
	}
}

func (m *Map) ResolveSource(path string) (string, bool) {
	clean := filepath.Clean(path)
	if rel, ok := m.relByAbs[clean]; ok {
		return rel, true
	}
	if m.project != "" {
		if rel, err := filepath.Rel(m.project, clean); err == nil && !strings.HasPrefix(rel, "..") {
			rel = filepath.ToSlash(filepath.Clean(rel))
			if _, ok := m.sourceByRel[rel]; ok {
				return rel, true
			}
		}
	}
	slash := filepath.ToSlash(filepath.Clean(path))
	if _, ok := m.sourceByRel[slash]; ok {
		return slash, true
	}
	return "", false
}

func (m *Map) AbsoluteSource(rel string) string {
	if m.project == "" {
		return filepath.FromSlash(rel)
	}
	return filepath.Clean(filepath.Join(m.project, filepath.FromSlash(rel)))
}

func (m *Map) LineRanges(source string, line int) []Range {
	rel, ok := m.ResolveSource(source)
	if !ok {
		return nil
	}
	return append([]Range(nil), m.rangesByLine[rel][line]...)
}

func (m *Map) LookupAddress(addr uint64) (Range, bool) {
	i := sort.Search(len(m.rangesByAddr), func(i int) bool {
		return m.rangesByAddr[i].Address > addr
	})
	for j := i - 1; j >= 0; j-- {
		r := m.rangesByAddr[j]
		if m.maxRangeSize > 0 && r.Address <= ^uint64(0)-m.maxRangeSize && r.Address+m.maxRangeSize <= addr {
			break
		}
		if r.Size == 0 || r.Address > ^uint64(0)-r.Size {
			continue
		}
		if addr >= r.Address && addr < r.Address+r.Size && !r.Generated {
			return r, true
		}
	}
	return Range{}, false
}

func (m *Map) LookupSectionAddress(section string, addr uint64) (Range, bool) {
	for _, r := range m.rangesByAddr {
		if r.Section != section || r.Generated || r.Size == 0 || r.Address > ^uint64(0)-r.Size {
			continue
		}
		if addr >= r.Address && addr < r.Address+r.Size {
			return r, true
		}
	}
	return Range{}, false
}

func (m *Map) SourcePathForRange(r Range) string {
	return m.AbsoluteSource(m.relForModule(r.ModulePath))
}

func (m *Map) FirstExecutableRange() (Range, bool) {
	for _, r := range m.rangesByAddr {
		if !r.Generated && r.Size > 0 && m.relForModule(r.ModulePath) != "" {
			return r, true
		}
	}
	return Range{}, false
}

func (m *Map) relForModule(module string) string {
	if rel, ok := m.relByModule[module]; ok {
		return rel
	}
	if _, ok := m.sourceByRel[module]; ok {
		return module
	}
	return ""
}

func fileSHA256(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
