// Package systemdebugmap decodes WBL System Debug Mapping ABI V1 payloads.
//
// The decoder is intentionally independent of compiler implementation types:
// the ABI bytes are the boundary between wblc-produced artifacts and wbldbg.
package systemdebugmap

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const (
	Identity = "wbl-system-debug-map-v1"

	SectionName = ".wblrdv"
	Version     = 1

	HeaderSize        = 256
	SectionRecordSize = 64

	WordBytes = 8
	EndianLE  = 1

	StateEmpty        = 0
	StateInitializing = 1
	StateReady        = 2
	StateConsumed     = 3

	TargetUEFI         = 1
	TargetFreestanding = 2

	TrapLocatorNone          = 0
	TrapLocatorPE32PlusRVA   = 1
	TrapLocatorSectionOffset = 2
)

const (
	offMagic                       = 0
	offVersion                     = 8
	offHeaderSize                  = 10
	offWordBytes                   = 12
	offEndian                      = 14
	offState                       = 16
	offTargetKind                  = 20
	offFlags                       = 24
	offSectionRecordSize           = 28
	offSectionRecordOffset         = 32
	offSectionRecordCount          = 36
	offDebugImageID                = 40
	offTrapLocatorKind             = 72
	offTrapSectionIndex            = 76
	offTrapStaticOffset            = 80
	offRendezvousSectionIndex      = 88
	offRegistryLocatorKind         = 92
	offRegistryBaseStatic          = 96
	offRegistryCountStatic         = 104
	offRuntimeImageBase            = 112
	offRuntimeRegistryBaseLocator  = 120
	offRuntimeRegistryCountLocator = 128
	offLoadGeneration              = 136
	offRuntimeTrapAddress          = 144
	offRegistryBaseSectionIndex    = 152
	offRegistryCountSectionIndex   = 156
	offValidationFlags             = 160

	recIndex       = 0
	recFlags       = 4
	recName        = 8
	recStaticBase  = 24
	recStaticSize  = 32
	recRuntimeBase = 40
	recRuntimeSize = 48
)

var magic = [8]byte{'W', 'B', 'L', 'R', 'D', 'V', '1', 0}

type Header struct {
	Version                     uint16
	HeaderSize                  uint16
	WordBytes                   uint16
	Endian                      uint16
	State                       uint32
	TargetKind                  uint32
	Flags                       uint32
	SectionRecordSize           uint32
	SectionRecordOffset         uint32
	SectionRecordCount          uint32
	DebugImageID                [32]byte
	TrapLocatorKind             uint32
	TrapSectionIndex            uint32
	TrapStaticOffset            uint64
	RendezvousSectionIndex      uint32
	RegistryLocatorKind         uint32
	RegistryBaseStatic          uint64
	RegistryCountStatic         uint64
	RuntimeImageBase            uint64
	RuntimeRegistryBaseLocator  uint64
	RuntimeRegistryCountLocator uint64
	LoadGeneration              uint64
	RuntimeTrapAddress          uint64
	RegistryBaseSectionIndex    uint32
	RegistryCountSectionIndex   uint32
	ValidationFlags             uint64
}

type SectionRecord struct {
	Index       uint32
	Flags       uint32
	Name        string
	StaticBase  uint64
	StaticSize  uint64
	RuntimeBase uint64
	RuntimeSize uint64
}

type Payload struct {
	Header   Header
	Sections []SectionRecord
}

func Parse(raw []byte) (*Payload, error) {
	if len(raw) < HeaderSize {
		return nil, fmt.Errorf("truncated system debug mapping header")
	}
	if !bytes.Equal(raw[offMagic:offMagic+8], magic[:]) {
		return nil, fmt.Errorf("bad system debug mapping magic")
	}
	h := Header{
		Version:                     le16(raw, offVersion),
		HeaderSize:                  le16(raw, offHeaderSize),
		WordBytes:                   le16(raw, offWordBytes),
		Endian:                      le16(raw, offEndian),
		State:                       le32(raw, offState),
		TargetKind:                  le32(raw, offTargetKind),
		Flags:                       le32(raw, offFlags),
		SectionRecordSize:           le32(raw, offSectionRecordSize),
		SectionRecordOffset:         le32(raw, offSectionRecordOffset),
		SectionRecordCount:          le32(raw, offSectionRecordCount),
		TrapLocatorKind:             le32(raw, offTrapLocatorKind),
		TrapSectionIndex:            le32(raw, offTrapSectionIndex),
		TrapStaticOffset:            le64(raw, offTrapStaticOffset),
		RendezvousSectionIndex:      le32(raw, offRendezvousSectionIndex),
		RegistryLocatorKind:         le32(raw, offRegistryLocatorKind),
		RegistryBaseStatic:          le64(raw, offRegistryBaseStatic),
		RegistryCountStatic:         le64(raw, offRegistryCountStatic),
		RuntimeImageBase:            le64(raw, offRuntimeImageBase),
		RuntimeRegistryBaseLocator:  le64(raw, offRuntimeRegistryBaseLocator),
		RuntimeRegistryCountLocator: le64(raw, offRuntimeRegistryCountLocator),
		LoadGeneration:              le64(raw, offLoadGeneration),
		RuntimeTrapAddress:          le64(raw, offRuntimeTrapAddress),
		RegistryBaseSectionIndex:    le32(raw, offRegistryBaseSectionIndex),
		RegistryCountSectionIndex:   le32(raw, offRegistryCountSectionIndex),
		ValidationFlags:             le64(raw, offValidationFlags),
	}
	copy(h.DebugImageID[:], raw[offDebugImageID:offDebugImageID+32])
	if h.Version != Version || h.HeaderSize != HeaderSize || h.WordBytes != WordBytes || h.Endian != EndianLE {
		return nil, fmt.Errorf("unsupported system debug mapping ABI")
	}
	if h.TargetKind != TargetUEFI && h.TargetKind != TargetFreestanding {
		return nil, fmt.Errorf("unsupported system debug target kind %d", h.TargetKind)
	}
	if h.State != StateEmpty && h.State != StateInitializing && h.State != StateReady && h.State != StateConsumed {
		return nil, fmt.Errorf("invalid system debug state %d", h.State)
	}
	if h.SectionRecordSize != SectionRecordSize {
		return nil, fmt.Errorf("unsupported section record size %d", h.SectionRecordSize)
	}
	if h.SectionRecordCount == 0 || h.SectionRecordCount > 4096 {
		return nil, fmt.Errorf("invalid section record count %d", h.SectionRecordCount)
	}
	recordBytes, err := checkedMul(uint64(h.SectionRecordCount), uint64(h.SectionRecordSize))
	if err != nil {
		return nil, fmt.Errorf("section record table overflow: %w", err)
	}
	recordsBytes, err := table(raw, uint64(h.SectionRecordOffset), recordBytes)
	if err != nil {
		return nil, fmt.Errorf("section records: %w", err)
	}
	payload := &Payload{Header: h}
	seen := map[uint32]bool{}
	for i := uint32(0); i < h.SectionRecordCount; i++ {
		recRaw := recordsBytes[i*SectionRecordSize : (i+1)*SectionRecordSize]
		name := string(bytes.TrimRight(recRaw[recName:recName+16], "\x00"))
		rec := SectionRecord{
			Index:       le32(recRaw, recIndex),
			Flags:       le32(recRaw, recFlags),
			Name:        name,
			StaticBase:  le64(recRaw, recStaticBase),
			StaticSize:  le64(recRaw, recStaticSize),
			RuntimeBase: le64(recRaw, recRuntimeBase),
			RuntimeSize: le64(recRaw, recRuntimeSize),
		}
		if rec.Index == 0 || seen[rec.Index] {
			return nil, fmt.Errorf("duplicate or zero section index %d", rec.Index)
		}
		seen[rec.Index] = true
		if rec.Name == "" {
			return nil, fmt.Errorf("section record %d has empty name", i)
		}
		payload.Sections = append(payload.Sections, rec)
	}
	return payload, nil
}

func ValidateReady(raw []byte, imageID [32]byte) (*Payload, error) {
	payload, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	if payload.Header.State != StateReady {
		return nil, fmt.Errorf("system debug rendezvous is not READY")
	}
	if payload.Header.DebugImageID != imageID {
		return nil, fmt.Errorf("system debug image ID mismatch")
	}
	return payload, nil
}

func (p *Payload) StaticPayloadSize() int {
	return HeaderSize + int(p.Header.SectionRecordCount)*SectionRecordSize
}

func (p *Payload) SectionByName(name string) (SectionRecord, bool) {
	for _, rec := range p.Sections {
		if rec.Name == name {
			return rec, true
		}
	}
	return SectionRecord{}, false
}

func (p *Payload) SectionByIndex(index uint32) (SectionRecord, bool) {
	for _, rec := range p.Sections {
		if rec.Index == index {
			return rec, true
		}
	}
	return SectionRecord{}, false
}

func table(raw []byte, off uint64, size uint64) ([]byte, error) {
	if off > uint64(len(raw)) || size > uint64(len(raw))-off {
		return nil, fmt.Errorf("offset/size outside payload")
	}
	return raw[off : off+size], nil
}

func checkedMul(a, b uint64) (uint64, error) {
	if a != 0 && b > ^uint64(0)/a {
		return 0, fmt.Errorf("uint64 overflow")
	}
	return a * b, nil
}

func le16(raw []byte, off int) uint16 { return binary.LittleEndian.Uint16(raw[off:]) }
func le32(raw []byte, off int) uint32 { return binary.LittleEndian.Uint32(raw[off:]) }
func le64(raw []byte, off int) uint64 { return binary.LittleEndian.Uint64(raw[off:]) }
