package x86_64

const LibrarySHA256 = "6c7cebb6695ecf4d7bfcf1035c431030a9e17160947e204134ff8433d083bae9"
const UEFILibrarySHA256 = "6b94537db7e7196084d9dde6cd9150e8455e4d161df3da559a851c74e3e9eaa7"
const PublicUEFI2LibrarySHA256 = "b2a68121fbdefe50df2bee2589f614c46f33a5a58d96af57c4b10bf02a2f89e7"
const PublicUEFILibrarySHA256 = "2a2847c66f472b5b22f0f6f36cf816dbe7333e08b773bf46096872214923f29e"

const StdBinarySHA256 = "98275ef8e664daacc9fe779cec043f531200eff2b631f0530ce44264cd8668ef"
const StdNumericSignedSHA256 = "e1cb5e014e47e44a9550a8fba74f94b2e31f7bf641ffbb86af19e5eb2a8d6668"
const StdNumericUnsignedSHA256 = "f6e2a1d268486058b5f835a91cd7f4f8b2869d8ce052a0a8e7fb80e2c24a952f"
const StdNumericCheckedSHA256 = "4969a581dc026440ac003a141aacdfd37be40c85e13e1bcaf9256bb25b3f36d4"
const StdNumericSaturatingSHA256 = "42f60f99d731a57a56e034e8ceaa00a5b1f3b01262eaee7e1f62d83776930806"
const StdNumericWideSHA256 = "78f7ce679e2e0dd29570b354a225b705906ccece6e28670750708ff9a5a38e77"
const StdTextSHA256 = "145ce1434c00960c80b37149439ac4516c0fa9cb332a8ff1e0984790835d7cde"
const StdVectorSHA256 = "c8b8613d48822ab3d0e7fa2a7d1541e6b5ba75c79d38058df499958ce7e0334b"
const StdMapSHA256 = "f56653eca37bd120e7cd2d24b6f507bc2b416f6a82560b634bbd335f7c9d04fd"
const StdFormatSHA256 = "39d5fbe144828078d598438ffdcc7aeab51d7bb2c216a4c5e248ef060b3e9cb4"
const StdMemory2SHA256 = "9b626bb22cf7283931518c5d8a8050aded9f60a42a932ebdcb94a29f5d86ec00"
const StdMemorySHA256 = "01216e47b683847aed693e9d213ddd84657c4fb263c3cdb25a36f16c245b3dac"
const StdSyncSHA256 = "0130da68d2dca67214e1254b2adb7f5ebac59e61884efc11bec54917160a08f1"
const PlatformLinuxSHA256 = "3e1a483b207a9d6433a428eb81462cdbbfad31442cb058c2df5d84bc66a7ea20"

const PlatformLinuxHostSHA256 = "ddafe87bcc3af37e02f8482af84b24bd7a159f4a6b319e3688f376d442105dc8"

// Preserve the 27 already published SDK1.0.17 bindings for consumers explicitly
// selecting those exact source bytes. The new operation belongs only to the new
// identity; no hash wildcard or same-name module substitution is permitted.
const ReleasedSDK1017LinuxHostSHA256 = "326c8413983080e5477c28e2039897b6c182e6c44e669e626ce7bbc22895ab67"
const StdDeadlineSHA256 = "cf52cb9fb0c2a897abbbbfa09f0176764dafbe6479dbb5c9c9d0a52d868b31d4"

type TrapBinding struct {
	ModuleSHA256 string
	CallKind     string
	Name         string
	InputCount   int
	ReturnCount  int
	OperationID  string
	Privileged   bool
	HostedSafe   bool
}

var trapBindings = buildTrapBindings()

func LookupTrapBinding(moduleSHA256 string, callKind string, name string, inputCount int, returnCount int) (TrapBinding, bool) {
	key := trapKey(moduleSHA256, callKind, name, inputCount, returnCount)
	binding, ok := trapBindings[key]
	return binding, ok
}

func AllTrapBindings() []TrapBinding {
	out := make([]TrapBinding, 0, len(trapBindings))
	for _, binding := range trapBindings {
		out = append(out, binding)
	}
	return out
}

func buildTrapBindings() map[string]TrapBinding {
	add := func(out map[string]TrapBinding, kind string, name string, inputs int, returns int, op string, privileged bool, hostedSafe bool) {
		b := TrapBinding{
			ModuleSHA256: LibrarySHA256,
			CallKind:     kind,
			Name:         name,
			InputCount:   inputs,
			ReturnCount:  returns,
			OperationID:  op,
			Privileged:   privileged,
			HostedSafe:   hostedSafe,
		}
		out[trapKey(b.ModuleSHA256, kind, name, inputs, returns)] = b
	}
	out := map[string]TrapBinding{}
	add(out, "get", "CPUID", 2, 4, "cpuid", false, true)
	add(out, "get", "ReadCR0", 0, 1, "read_cr0", true, false)
	add(out, "set", "WriteCR0", 1, 0, "write_cr0", true, false)
	add(out, "get", "ReadCR2", 0, 1, "read_cr2", true, false)
	add(out, "get", "ReadCR3", 0, 1, "read_cr3", true, false)
	add(out, "set", "WriteCR3", 1, 0, "write_cr3", true, false)
	add(out, "get", "ReadCR4", 0, 1, "read_cr4", true, false)
	add(out, "get", "ReadFlags", 0, 1, "read_flags", true, false)
	add(out, "get", "FreestandingEnvironment", 0, 1, "freestanding_environment", false, false)
	add(out, "get", "ExecutionContextSize", 0, 1, "execution_context_size", false, true)
	add(out, "get", "ExecutionContextAlignment", 0, 1, "execution_context_alignment", false, true)
	add(out, "get", "CurrentExecutionContextIdentity", 0, 1, "current_execution_context_identity", false, true)
	add(out, "get", "IsCurrentExecutionContext", 1, 1, "is_current_execution_context", false, true)
	add(out, "set", "TransferNoReturn", 2, 0, "transfer_no_return", false, false)
	add(out, "set", "TransferNoReturnWithContext", 3, 0, "transfer_no_return_with_context", false, false)
	add(out, "set", "WriteCR4", 1, 0, "write_cr4", true, false)
	add(out, "set", "DisableInterrupts", 0, 0, "cli", true, false)
	add(out, "set", "EnableInterrupts", 0, 0, "sti", true, false)
	add(out, "set", "Halt", 0, 0, "hlt", true, false)
	add(out, "set", "Pause", 0, 0, "pause", false, true)
	add(out, "set", "LoadGDT", 1, 0, "lgdt", true, false)
	add(out, "set", "LoadIDT", 1, 0, "lidt", true, false)
	add(out, "set", "LoadTR", 1, 0, "ltr", true, false)
	add(out, "set", "InvalidatePage", 1, 0, "invlpg", true, false)
	add(out, "get", "ReadMSR", 1, 2, "rdmsr", true, false)
	add(out, "set", "WriteMSR", 3, 0, "wrmsr", true, false)
	add(out, "get", "In8", 1, 1, "in8", true, false)
	add(out, "get", "In16", 1, 1, "in16", true, false)
	add(out, "get", "In32", 1, 1, "in32", true, false)
	add(out, "get", "ReadMMIO32", 1, 1, "read_mmio32", true, false)
	add(out, "set", "WriteMMIO32", 2, 0, "write_mmio32", true, false)
	add(out, "set", "Out8", 2, 0, "out8", true, false)
	add(out, "set", "Out16", 2, 0, "out16", true, false)
	add(out, "set", "Out32", 2, 0, "out32", true, false)
	add(out, "get", "ReadTSC", 0, 2, "rdtsc", false, true)
	add(out, "set", "LoadFence", 0, 0, "lfence", false, true)
	add(out, "set", "StoreFence", 0, 0, "sfence", false, true)
	add(out, "set", "MemoryFence", 0, 0, "mfence", false, true)
	add(out, "get", "CompareExchange64", 3, 1, "cmpxchg64", false, true)
	addUEFI := func(kind string, name string, inputs int, returns int, op string) {
		for _, sha := range []string{UEFILibrarySHA256, PublicUEFILibrarySHA256} {
			b := TrapBinding{
				ModuleSHA256: sha,
				CallKind:     kind,
				Name:         name,
				InputCount:   inputs,
				ReturnCount:  returns,
				OperationID:  op,
				Privileged:   false,
				HostedSafe:   false,
			}
			out[trapKey(b.ModuleSHA256, kind, name, inputs, returns)] = b
		}
	}
	addUEFI("get", "GetImageHandle", 0, 1, "uefi_get_image_handle")
	addUEFI("get", "GetSystemTable", 0, 1, "uefi_get_system_table")
	addUEFI("get", "Call", 3, 1, "uefi_call")
	addUEFI("get", "ConsoleWrite", 1, 1, "uefi_console_write")
	addUEFI("get", "AllocatePool", 2, 2, "uefi_allocate_pool")
	addUEFI("get", "FreePool", 1, 1, "uefi_free_pool")
	addUEFI("get", "AllocatePages", 3, 2, "uefi_allocate_pages")
	addUEFI("get", "FreePages", 2, 1, "uefi_free_pages")
	addUEFI("get", "GetMemoryMap", 4, 3, "uefi_get_memory_map")
	addUEFI("get", "LocateProtocol", 2, 2, "uefi_locate_protocol")
	addUEFI("get", "HandleProtocol", 2, 2, "uefi_handle_protocol")
	addUEFI("get", "GetRuntimeServices", 0, 1, "uefi_get_runtime_services")
	addUEFI("get", "GetTime", 1, 1, "uefi_get_time")
	addUEFI("get", "ExitBootServices", 4, 1, "uefi_exit_boot_services")
	// Contract 2.0 retains exact source authentication; explicit result arities
	// select the conformant adapter. No source identity changes PAER return sets.
	for _, b := range AllUEFI2Bindings() {
		out[trapKey(b.ModuleSHA256, b.CallKind, b.Name, b.InputCount, b.ReturnCount)] = b
	}

	addPublic := func(sha string, kind string, name string, inputs int, returns int, op string, hostedSafe bool) {
		b := TrapBinding{ModuleSHA256: sha, CallKind: kind, Name: name, InputCount: inputs, ReturnCount: returns, OperationID: op, HostedSafe: hostedSafe}
		out[trapKey(b.ModuleSHA256, kind, name, inputs, returns)] = b
	}
	addPublic(StdMemorySHA256, "set", "__RawCopy", 3, 0, "std_memory_copy", true)
	addPublic(StdMemorySHA256, "set", "__RawMove", 3, 0, "std_memory_move", true)
	addPublic(StdMemorySHA256, "set", "__RawZero", 2, 0, "std_memory_zero", true)
	addPublic(StdMemorySHA256, "get", "__RawCompare", 3, 1, "std_memory_compare", true)
	addPublic(StdMemorySHA256, "get", "__RawReadByte", 1, 1, "std_memory_raw_read_byte", true)
	addPublic(StdMemorySHA256, "set", "__RawWriteByte", 2, 0, "std_memory_raw_write_byte", true)
	addPublic(StdMemorySHA256, "get", "__ReadByte", 2, 1, "std_memory_read_byte", true)
	addPublic(StdMemorySHA256, "set", "__WriteByte", 3, 0, "std_memory_write_byte", true)
	addPublic(StdMemorySHA256, "set", "__ResizeZero", 2, 0, "std_memory_resize_zero", true)
	addPublic(StdMemorySHA256, "set", "__CopyRange", 5, 0, "std_memory_copy_range", true)
	addPublic(StdMemorySHA256, "get", "__ReadWordRaw", 2, 1, "std_memory_read_word_raw", true)
	addPublic(StdMemorySHA256, "set", "__WriteWordRaw", 3, 0, "std_memory_write_word_raw", true)

	// Exact2.0source selects native operations, not a PAER exemption.
	for _, binding := range AllMemoryV2Bindings() {
		out[trapKey(binding.ModuleSHA256, binding.CallKind, binding.Name, binding.InputCount, binding.ReturnCount)] = binding
	}
	addPublic(StdSyncSHA256, "get", "AtomicCompareExchange", 3, 1, "cmpxchg64", true)
	addPublic(StdSyncSHA256, "get", "AtomicLoad", 1, 1, "std_sync_load", true)
	addPublic(StdSyncSHA256, "set", "AtomicStore", 2, 0, "std_sync_store", true)
	addPublic(StdSyncSHA256, "set", "SpinLock", 1, 0, "std_sync_spin_lock", true)
	addPublic(StdSyncSHA256, "set", "SpinUnlock", 1, 0, "std_sync_spin_unlock", true)
	addPublic(PlatformLinuxSHA256, "get", "ConsoleWrite", 1, 1, "linux_console_write", true)
	addPublic(PlatformLinuxSHA256, "get", "FileOpen", 3, 2, "linux_file_open", true)
	addPublic(PlatformLinuxSHA256, "get", "FileClose", 1, 1, "linux_file_close", true)
	addPublic(PlatformLinuxSHA256, "get", "FileRead", 3, 2, "linux_file_read", true)
	addPublic(PlatformLinuxSHA256, "get", "FileWrite", 3, 2, "linux_file_write", true)
	addPublic(PlatformLinuxSHA256, "get", "FileSeek", 3, 2, "linux_file_seek", true)
	addPublic(PlatformLinuxSHA256, "get", "ClockTime", 0, 3, "linux_clock_time", true)
	addPublic(PlatformLinuxSHA256, "get", "ArgumentCount", 0, 1, "linux_argument_count", true)
	addPublic(PlatformLinuxSHA256, "set", "CompleteProcess", 1, 0, "linux_complete_process", true)
	addPublic(PlatformLinuxHostSHA256, "get", "ArgumentAt", 1, 3, "linux_host_argument_at", true)
	addPublic(PlatformLinuxHostSHA256, "get", "EnvironmentLookup", 2, 4, "linux_host_environment_lookup", true)
	addPublic(PlatformLinuxHostSHA256, "get", "MonotonicTime", 0, 2, "linux_host_monotonic_time", true)
	addPublic(PlatformLinuxHostSHA256, "get", "MonotonicResolution", 0, 2, "linux_host_monotonic_resolution", true)
	addPublic(PlatformLinuxHostSHA256, "get", "ResourceClose", 1, 1, "linux_host_resource_close", true)
	addPublic(PlatformLinuxHostSHA256, "get", "StandardStream", 1, 2, "linux_host_standard_stream", true)
	addPublic(PlatformLinuxHostSHA256, "get", "BufferCreate", 1, 2, "linux_host_buffer_create", true)
	addPublic(PlatformLinuxHostSHA256, "get", "BufferCapacity", 1, 2, "linux_host_buffer_capacity", true)
	addPublic(PlatformLinuxHostSHA256, "get", "BufferCopyIn", 4, 1, "linux_host_buffer_copy_in", true)
	addPublic(PlatformLinuxHostSHA256, "get", "BufferCopyOut", 3, 2, "linux_host_buffer_copy_out", true)
	addPublic(PlatformLinuxHostSHA256, "get", "FileOpen", 4, 2, "linux_host_file_open", true)
	addPublic(PlatformLinuxHostSHA256, "get", "FDRead", 4, 2, "linux_host_fd_read", true)
	addPublic(PlatformLinuxHostSHA256, "get", "FDWrite", 4, 2, "linux_host_fd_write", true)
	addPublic(PlatformLinuxHostSHA256, "get", "UnixSocketCreate", 0, 2, "linux_host_unix_socket_create", true)
	addPublic(PlatformLinuxHostSHA256, "get", "UnixSocketConnect", 4, 1, "linux_host_unix_socket_connect", true)
	addPublic(PlatformLinuxHostSHA256, "get", "SocketConnectStatus", 1, 1, "linux_host_socket_connect_status", true)
	addPublic(PlatformLinuxHostSHA256, "get", "SendMessage", 6, 2, "linux_host_send_message", true)
	addPublic(PlatformLinuxHostSHA256, "get", "ReceiveMessage", 5, 5, "linux_host_receive_message", true)
	addPublic(PlatformLinuxHostSHA256, "get", "SharedMemoryCreate", 1, 2, "linux_host_shared_memory_create", true)
	addPublic(PlatformLinuxHostSHA256, "get", "MapShared", 3, 2, "linux_host_map_shared", true)
	addPublic(PlatformLinuxHostSHA256, "get", "WakeCreate", 0, 2, "linux_host_wake_create", true)
	addPublic(PlatformLinuxHostSHA256, "get", "WakeSignal", 1, 1, "linux_host_wake_signal", true)
	addPublic(PlatformLinuxHostSHA256, "get", "WaitSetCreate", 1, 2, "linux_host_waitset_create", true)
	addPublic(PlatformLinuxHostSHA256, "get", "WaitSetAdd", 4, 1, "linux_host_waitset_add", true)
	addPublic(PlatformLinuxHostSHA256, "get", "WaitSetRemove", 2, 1, "linux_host_waitset_remove", true)
	addPublic(PlatformLinuxHostSHA256, "get", "WaitSetWait", 4, 2, "linux_host_waitset_wait", true)
	addPublic(PlatformLinuxHostSHA256, "get", "WaitSetEventAt", 2, 3, "linux_host_waitset_event_at", true)
	var releasedHostBindings []TrapBinding
	for _, binding := range out {
		if binding.ModuleSHA256 == PlatformLinuxHostSHA256 {
			binding.ModuleSHA256 = ReleasedSDK1017LinuxHostSHA256
			releasedHostBindings = append(releasedHostBindings, binding)
		}
	}
	for _, binding := range releasedHostBindings {
		out[trapKey(binding.ModuleSHA256, binding.CallKind, binding.Name, binding.InputCount, binding.ReturnCount)] = binding
	}
	addPublic(PlatformLinuxHostSHA256, "get", "RegularFileReadAt", 5, 2, "linux_host_regular_file_read_at", true)
	addPublic(StdDeadlineSHA256, "get", "__ScalarWord", 1, 1, "std_deadline_scalar", true)
	addPublic(StdDeadlineSHA256, "get", "__ValidateAfter", 4, 1, "std_deadline_validate_after", true)
	return out
}

func trapKey(moduleSHA256 string, kind string, name string, inputs int, returns int) string {
	return moduleSHA256 + "|" + kind + "|" + name + "|" + decimal(inputs) + "|" + decimal(returns)
}

// AllMemoryV2Bindings exposes the complete exact-source2.0native surface for audit.
func AllMemoryV2Bindings() []TrapBinding {
	var result []TrapBinding
	for _, v := range []struct {
		kind, name      string
		inputs, outputs int
		op              string
	}{
		{"set", "__RawCopy", 3, 0, "std_memory_copy"}, {"set", "__RawMove", 3, 0, "std_memory_move"}, {"set", "__RawZero", 2, 0, "std_memory_zero"},
		{"get", "__RawCompare", 3, 1, "std_memory_compare"}, {"get", "__RawReadByte", 1, 1, "std_memory_raw_read_byte"}, {"set", "__RawWriteByte", 2, 0, "std_memory_raw_write_byte"},
		{"get", "__ReadByte", 2, 1, "std_memory_read_byte"}, {"get", "__ReadWordRaw", 2, 1, "std_memory_read_word_raw"},
		{"get", "__Zeroed", 1, 1, "std_memory_zeroed"}, {"get", "__WithByte", 3, 1, "std_memory_with_byte"}, {"get", "__WithWordRaw", 3, 1, "std_memory_with_word"}, {"get", "__WithRange", 5, 1, "std_memory_with_range"},
	} {
		result = append(result, TrapBinding{ModuleSHA256: StdMemory2SHA256, CallKind: v.kind, Name: v.name, InputCount: v.inputs, ReturnCount: v.outputs, OperationID: v.op, HostedSafe: true})
	}
	return result
}

// AllUEFI2Bindings is kept separate from legacy immutable source identities.
func AllUEFI2Bindings() []TrapBinding {
	old := []struct {
		name            string
		inputs, results int
		op              string
	}{
		{"GetImageHandle", 0, 1, "uefi_get_image_handle"}, {"GetSystemTable", 0, 1, "uefi_get_system_table"},
		{"Call", 3, 1, "uefi_call"}, {"ConsoleWrite", 1, 1, "uefi_console_write"},
		{"AllocatePool", 2, 2, "uefi_allocate_pool"}, {"FreePool", 1, 1, "uefi_free_pool"},
		{"AllocatePages", 3, 2, "uefi_allocate_pages"}, {"FreePages", 2, 1, "uefi_free_pages"},
		{"GetMemoryMap", 1, 6, "uefi_get_memory_map_result"},
		{"LocateProtocol", 2, 2, "uefi_locate_protocol"}, {"HandleProtocol", 2, 2, "uefi_handle_protocol"},
		{"GetRuntimeServices", 0, 1, "uefi_get_runtime_services"}, {"GetTime", 0, 2, "uefi_get_time_result"},
		{"ExitBootServices", 4, 1, "uefi_exit_boot_services"}, {"__CopyOut", 2, 1, "uefi_copy_out"},
	}
	out := make([]TrapBinding, 0, len(old))
	for _, x := range old {
		out = append(out, TrapBinding{ModuleSHA256: PublicUEFI2LibrarySHA256, CallKind: "get", Name: x.name, InputCount: x.inputs, ReturnCount: x.results, OperationID: x.op})
	}
	return out
}

// SDK2 pure source identities; these confer no preservation exceptions.
const StdBinary2SHA256 = "0d289afa966dd4029aa9de2e6b4c91e9715f82404bb7f8a4eea12ddaaf06f83b"
const StdNumericWide2SHA256 = "31168a77994e5aaabd3157bfafe15284b3b0859c542a1c4137e76f034a1c437d"
const StdText2SHA256 = "53e108e74e0cbe103156ed8c8d61631af9312271ac157b1827b1c0877111dff0"
const StdVector2SHA256 = "11ebff378694897394624c27f7629fe2938ac1772ed140015b8ebe5d9f0a912e"
const StdMap2SHA256 = "df0b9cfc9ff62fdcad76ce1611a4a7afa1262f95e8ef8e9f332bdecf282661e6"
const StdFormat2SHA256 = "4eebeb72db75caf368965bfd138a0f5646a59047b86eea73fecba34c7045867a"
