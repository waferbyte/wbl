// Package x86_64 records the reference V3 x86-64 profile separately from the
// target-neutral frontend.
package x86_64

import "waferbyte/wbl/compiler-v3/target"

// ReferenceProfile records descriptor-width and endianness facts only. It is
// not a register catalog and contains no instruction-encoding semantics.
var ReferenceProfile = target.Profile{
	Name:               "x86-64",
	DescriptorUnitBits: 64,
	Endianness:         target.LittleEndian,
}

const (
	DescriptorUnitBytes  = 8
	DescriptorFieldCount = 5
	DescriptorSizeBytes  = DescriptorUnitBytes * DescriptorFieldCount

	OffsetStartAddress = 0
	OffsetSize         = 8
	OffsetLeftLink     = 16
	OffsetRightLink    = 24
	OffsetDisplayLink  = 32

	InlinePayloadBytes = 8
)

const (
	DisplayOffsetDescriptor = 0
	DisplayOffsetVariableID = 8
	DisplayOffsetModuleID   = 16
	DisplayOffsetName       = 24
	DisplayOffsetFlags      = 32
	DisplayOffsetGeneration = 40
	DisplayOffsetFixedSize  = 48

	DisplayRecordQWords = 7
	DisplayRecordBytes  = DisplayRecordQWords * DescriptorUnitBytes
)
