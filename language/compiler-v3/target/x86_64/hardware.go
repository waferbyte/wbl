package x86_64

// Register describes a target-resolved x86-64 hardware-form name. The WBL
// lexer only recognizes the reserved casing class; this catalog is target
// profile validation.
type Register struct {
	SourceName string
	ASMName    string
	Width      int
	CanWrite   bool
}

var hardwareRegisters = buildHardwareRegisters()

func LookupRegister(name string) (Register, bool) {
	reg, ok := hardwareRegisters[name]
	return reg, ok
}

func AllRegisterNames() []string {
	names := make([]string, 0, len(hardwareRegisters))
	for name := range hardwareRegisters {
		names = append(names, name)
	}
	return names
}

func buildHardwareRegisters() map[string]Register {
	regs := map[string]Register{}
	add := func(sourceName, asm string, width int, canWrite bool) {
		regs[sourceName] = Register{SourceName: sourceName, ASMName: asm, Width: width, CanWrite: canWrite}
	}

	add("rAX", "rax", 64, true)
	add("rBX", "rbx", 64, true)
	add("rCX", "rcx", 64, true)
	add("rDX", "rdx", 64, true)
	add("rSI", "rsi", 64, true)
	add("rDI", "rdi", 64, true)
	add("rBP", "rbp", 64, false)
	add("rSP", "rsp", 64, false)

	add("eAX", "eax", 32, true)
	add("eBX", "ebx", 32, true)
	add("eCX", "ecx", 32, true)
	add("eDX", "edx", 32, true)
	add("eSI", "esi", 32, true)
	add("eDI", "edi", 32, true)
	add("eBP", "ebp", 32, false)
	add("eSP", "esp", 32, false)

	add("aX", "ax", 16, true)
	add("bX", "bx", 16, true)
	add("cX", "cx", 16, true)
	add("dX", "dx", 16, true)
	add("sI", "si", 16, true)
	add("dI", "di", 16, true)
	add("bP", "bp", 16, false)
	add("sP", "sp", 16, false)

	add("aL", "al", 8, true)
	add("bL", "bl", 8, true)
	add("cL", "cl", 8, true)
	add("dL", "dl", 8, true)
	add("aH", "ah", 8, true)
	add("bH", "bh", 8, true)
	add("cH", "ch", 8, true)
	add("dH", "dh", 8, true)
	add("sIL", "sil", 8, true)
	add("dIL", "dil", 8, true)
	add("bPL", "bpl", 8, false)
	add("sPL", "spl", 8, false)

	for i := 8; i <= 15; i++ {
		sourceName := "r" + decimal(i)
		asm := sourceName
		add(sourceName, asm, 64, true)
		add(sourceName+"D", asm+"d", 32, true)
		add(sourceName+"W", asm+"w", 16, true)
		add(sourceName+"B", asm+"b", 8, true)
	}
	return regs
}

func decimal(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
