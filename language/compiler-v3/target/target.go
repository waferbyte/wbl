// Package target defines target/profile boundaries used after target-neutral
// frontend work has completed.
package target

// Endianness is a target ABI property.
type Endianness string

const (
	LittleEndian Endianness = "little"
	BigEndian    Endianness = "big"
)

// Profile describes target properties that are not universal lexer semantics.
type Profile struct {
	Name               string
	DescriptorUnitBits int
	Endianness         Endianness
}
