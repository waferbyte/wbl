package linuxhosted

type CapabilityStatus string

const (
	CapabilityLowered               CapabilityStatus = "LOWERED"
	CapabilityMetadataOnly          CapabilityStatus = "METADATA_ONLY"
	CapabilityOwnerDecisionBlocked  CapabilityStatus = "OWNER_DECISION_BLOCKED"
	CapabilityProfileLibrary        CapabilityStatus = "DELIBERATELY_PROFILE_LIBRARY"
	CapabilityVerifierRejectedShape CapabilityStatus = "VERIFIER_REJECTED_SHAPE"
)

type OperationCapability struct {
	Operation string
	Status    CapabilityStatus
	Notes     string
}

func CoreOperationCapabilities() []OperationCapability {
	return []OperationCapability{
		{"LoadVariable", CapabilityLowered, "descriptor-backed WBL variable load"},
		{"LoadBinding", CapabilityLowered, "function-contract binding load"},
		{"StoreVariable", CapabilityLowered, "descriptor assignment with PAER touch emitted by Core IR"},
		{"StoreBinding", CapabilityLowered, "binding assignment with PAER touch emitted by Core IR"},
		{"StoreRegion", CapabilityLowered, "layout-resolved byte-region write with PAER touch emitted by Core IR"},
		{"LoadHardware", CapabilityLowered, "validated x86 GPR hardware-form read"},
		{"StoreHardware", CapabilityLowered, "validated x86 GPR hardware-form write except ABI-reserved SP/BP forms"},
		{"Unary", CapabilityLowered, "unary negation and truth-not"},
		{"Binary", CapabilityLowered, "arithmetic, comparison, bit/logical operators for target word values"},
		{"AT", CapabilityLowered, "target-word read from runtime address"},
		{"AddressAT", CapabilityLowered, "descriptor-aware address query"},
		{"IN", CapabilityLowered, "byte-unit linked binary view/copy; non-b units remain profile/library policy"},
		{"SizeOF", CapabilityLowered, "linked representation traversal"},
		{"DirectAddress", CapabilityLowered, "direct address value loaded through WBL data"},
		{"StoreDirectAddress", CapabilityLowered, "target-word direct memory store"},
		{"GetCall", CapabilityLowered, "resolved same-module and qualified imported calls plus exact-identity target-library bindings"},
		{"SetCall", CapabilityLowered, "resolved same-module and qualified imported calls plus exact-identity target-library bindings"},
		{"PAEREnter", CapabilityLowered, "runtime frame entry"},
		{"PAERTouch", CapabilityLowered, "copy-on-write/preservation touch"},
		{"PAERExit", CapabilityLowered, "return-set preserving runtime exit"},
		{"Completion", CapabilityLowered, "hosted success/fail/return observation plus PAER epilogue path"},
		{"UnknownExpr", CapabilityVerifierRejectedShape, "malformed Core IR fallback must not reach assembly"},
		{"Breakup", CapabilityMetadataOnly, "view metadata only; no executable operation yet"},
		{"ExternalModuleCall", CapabilityProfileLibrary, "unqualified unresolved external calls require a library/profile binding or explicit import qualification"},
		{"TRAP", CapabilityProfileLibrary, "target-library binding through exact imported module identity and normal WBL calls"},
		{"INNonByteUnit", CapabilityProfileLibrary, "non-byte units are library/profile policy"},
	}
}
