package dap

import (
	"bytes"
	"context"
	"crypto/sha256"
	debugelf "debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"waferbyte/sdk/developer-tools/wbldbg/gdbmi"
)

const (
	freestandingLoaderStackBytes      = 256 * 1024
	freestandingLoaderStackGuardBytes = 4 * 1024
	freestandingBootDiskBytes         = 16 * 1024 * 1024
	freestandingPayloadDiskBytes      = 128 * 1024 * 1024
	freestandingBootBytesPerSector    = 512
	freestandingBootSectorsPerCluster = 16
	freestandingBootRootEntries       = 512
)

type qemuRuntime struct {
	cmd          *exec.Cmd
	tempDir      string
	debugLog     string
	debugMu      sync.Mutex
	debugRead    int64
	output       bytes.Buffer
	host         string
	port         int
	owned        bool
	waitDone     chan struct{}
	waitErr      error // immutable after waitDone closes; only the Wait goroutine writes it
	cleanupOnce  sync.Once
	qemuPath     string
	target       string
	bootImage    string
	payloadImage string
	varsCopy     string
	kernel       string
	symbols      map[string]uint64
	connectMu    sync.Mutex
	connected    bool
	trace        func(format string, args ...any)
}

type qemuLaunchConfig struct {
	Target       string
	Program      string
	QEMUPath     string
	FirmwareCode string
	FirmwareVars string
	Memory       string
	GDBPort      int
}

func resolveQEMU(ctx context.Context, explicit string) (string, string, error) {
	path := explicit
	if path == "" {
		got, err := exec.LookPath("qemu-system-x86_64")
		if err != nil {
			return "", "", fmt.Errorf("qemu-system-x86_64 not found in PATH")
		}
		path = got
	}
	out, err := exec.CommandContext(ctx, path, "--version").CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("run qemu-system-x86_64 --version: %w", err)
	}
	if !strings.Contains(string(out), "QEMU emulator") {
		return "", "", fmt.Errorf("executable is not qemu-system-x86_64")
	}
	return path, firstLine(string(out)), nil
}

func startQEMUUEFI(ctx context.Context, cfg qemuLaunchConfig) (*qemuRuntime, error) {
	qemuPath, _, err := resolveQEMU(ctx, cfg.QEMUPath)
	if err != nil {
		return nil, err
	}
	code, vars, err := ovmfPaths(cfg.FirmwareCode, cfg.FirmwareVars)
	if err != nil {
		return nil, err
	}
	tempDir, err := os.MkdirTemp("", "wbldbg-qemu-uefi-*")
	if err != nil {
		return nil, err
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(tempDir)
		}
	}()
	programBytes, err := os.ReadFile(cfg.Program)
	if err != nil {
		return nil, fmt.Errorf("read UEFI program: %w", err)
	}
	espImage, err := writeESPImage(tempDir, programBytes)
	if err != nil {
		return nil, err
	}
	varsBytes, err := os.ReadFile(vars)
	if err != nil {
		return nil, fmt.Errorf("read OVMF vars: %w", err)
	}
	varsCopy := filepath.Join(tempDir, "OVMF_VARS.fd")
	if err := os.WriteFile(varsCopy, varsBytes, 0o644); err != nil {
		return nil, fmt.Errorf("copy OVMF vars: %w", err)
	}
	debugLog := filepath.Join(tempDir, "debug.log")
	memory := cfg.Memory
	if memory == "" {
		memory = "256M"
	}
	var lastErr error
	for attempt := 0; attempt < 8; attempt++ {
		port, err := launchPort(cfg.GDBPort, attempt)
		if err != nil {
			return nil, err
		}
		rt := &qemuRuntime{tempDir: tempDir, debugLog: debugLog, host: "127.0.0.1", port: port, owned: true, qemuPath: qemuPath, target: cfg.Target, bootImage: espImage, varsCopy: varsCopy}
		cmd := exec.CommandContext(ctx, qemuPath,
			"-machine", "q35",
			"-accel", "tcg",
			"-m", memory,
			"-drive", "if=pflash,format=raw,readonly=on,file="+code,
			"-drive", "if=pflash,format=raw,file="+varsCopy,
			"-drive", "if=ide,format=raw,file="+espImage,
			"-net", "none",
			"-monitor", "none",
			"-display", "none",
			"-serial", "none",
			"-no-reboot",
			"-debugcon", "file:"+debugLog,
			"-global", "isa-debugcon.iobase=0xe9",
			"-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
			"-S",
			"-gdb", "tcp:127.0.0.1:"+strconv.Itoa(port),
		)
		if err := rt.startProcess(cmd); err != nil {
			lastErr = err
			continue
		}
		if exited, err := rt.immediateExit(300 * time.Millisecond); exited {
			lastErr = fmt.Errorf("QEMU exited during startup: %v\n%s", err, rt.logs())
			if qemuPortBindFailure(rt.logs()) {
				continue
			}
			return nil, lastErr
		}
		cleanupOnErr = false
		return rt, nil
	}
	return nil, fmt.Errorf("start QEMU: %w", lastErr)
}

func startQEMUFreestanding(ctx context.Context, cfg qemuLaunchConfig) (*qemuRuntime, error) {
	qemuPath, _, err := resolveQEMU(ctx, cfg.QEMUPath)
	if err != nil {
		return nil, err
	}
	tempDir, err := os.MkdirTemp("", "wbldbg-qemu-free-*")
	if err != nil {
		return nil, err
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(tempDir)
		}
	}()
	kernel, symbols, err := buildFreestandingDebugKernel(ctx, tempDir, cfg.Program)
	if err != nil {
		return nil, err
	}
	bootPackage, err := buildGRUBDiskWithReport(ctx, tempDir, kernel)
	if err != nil {
		return nil, err
	}
	debugLog := filepath.Join(tempDir, "debug.log")
	memory := cfg.Memory
	if memory == "" {
		memory = "128M"
	}
	var lastErr error
	for attempt := 0; attempt < 8; attempt++ {
		port, err := launchPort(cfg.GDBPort, attempt)
		if err != nil {
			return nil, err
		}
		rt := &qemuRuntime{tempDir: tempDir, debugLog: debugLog, host: "127.0.0.1", port: port, owned: true, qemuPath: qemuPath, target: cfg.Target, bootImage: bootPackage.DiskPath, payloadImage: bootPackage.PayloadPath, kernel: kernel, symbols: symbols}
		cmd := exec.CommandContext(ctx, qemuPath,
			"-m", memory,
			"-drive", "format=raw,if=ide,index=0,file="+bootPackage.DiskPath,
			"-drive", "format=raw,if=ide,index=1,file="+bootPackage.PayloadPath,
			"-display", "none",
			"-serial", "none",
			"-monitor", "none",
			"-no-reboot",
			"-debugcon", "file:"+debugLog,
			"-global", "isa-debugcon.iobase=0xe9",
			"-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
			"-S",
			"-gdb", "tcp:127.0.0.1:"+strconv.Itoa(port),
		)
		if err := rt.startProcess(cmd); err != nil {
			lastErr = err
			continue
		}
		if exited, err := rt.immediateExit(300 * time.Millisecond); exited {
			lastErr = fmt.Errorf("QEMU exited during startup: %v\n%s", err, rt.logs())
			if qemuPortBindFailure(rt.logs()) {
				continue
			}
			return nil, lastErr
		}
		cleanupOnErr = false
		return rt, nil
	}
	return nil, fmt.Errorf("start freestanding QEMU: %w", lastErr)
}

func (q *qemuRuntime) immediateExit(timeout time.Duration) (bool, error) {
	select {
	case <-q.waitDone:
		return true, q.waitErr
	case <-time.After(timeout):
		return false, nil
	}
}

func qemuPortBindFailure(logs string) bool {
	return strings.Contains(logs, "Address already in use") || strings.Contains(logs, "Failed to find an available port")
}

func (q *qemuRuntime) connectGDB(ctx context.Context, gdb *gdbmi.Process) error {
	q.connectMu.Lock()
	defer q.connectMu.Unlock()
	if q.connected {
		q.tracef("qemu gdb remote already connected to %s:%d", q.connectHost(), q.port)
		return nil
	}
	return q.connectGDBLocked(ctx, gdb)
}

func (q *qemuRuntime) connectGDBLocked(ctx context.Context, gdb *gdbmi.Process) error {
	host := q.host
	if host == "" {
		host = "127.0.0.1"
	}
	deadline := time.Now().Add(20 * time.Second)
	var lastErr error
	attempt := 0
	for time.Now().Before(deadline) {
		if q.waitDone != nil {
			select {
			case <-q.waitDone:
				return fmt.Errorf("QEMU exited before GDB connected: %v\n%s", q.waitErr, q.logs())
			default:
			}
		}
		attempt++
		q.tracef("qemu gdb connect attempt %d to %s:%d started", attempt, host, q.port)
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		attemptCtx, cancel := context.WithTimeout(ctx, remaining)
		result := make(chan error, 1)
		go func() {
			_, err := gdb.Command(attemptCtx, "-target-select remote "+host+":"+strconv.Itoa(q.port))
			result <- err
		}()
		err := q.waitForConnectAttempt(attemptCtx, cancel, result)
		if err == nil {
			q.connected = true
			q.tracef("qemu gdb connect attempt %d to %s:%d connected", attempt, host, q.port)
			return nil
		}
		lastErr = err
		if strings.HasPrefix(err.Error(), "QEMU exited before GDB connected") {
			return err
		}
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			q.tracef("qemu gdb connect attempt %d to %s:%d timed out/cancelled: %v", attempt, host, q.port, err)
			break
		}
		if q.waitDone != nil {
			select {
			case <-q.waitDone:
				return fmt.Errorf("QEMU exited before GDB connected: %v\n%s", q.waitErr, q.logs())
			default:
			}
		}
		q.tracef("qemu gdb connect attempt %d to %s:%d failed: %v; retrying", attempt, host, q.port, err)
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("timed out connecting to QEMU GDB stub on %s:%d: %v", host, q.port, lastErr)
}

func (q *qemuRuntime) waitForConnectAttempt(ctx context.Context, cancel context.CancelFunc, result <-chan error) error {
	defer cancel()
	if q.waitDone == nil {
		select {
		case err := <-result:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	select {
	case err := <-result:
		return err
	case <-q.waitDone:
		cancel()
		select {
		case <-result:
		case <-time.After(100 * time.Millisecond):
		}
		return fmt.Errorf("QEMU exited before GDB connected: %v\n%s", q.waitErr, q.logs())
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (q *qemuRuntime) connectHost() string {
	if q.host != "" {
		return q.host
	}
	return "127.0.0.1"
}

func (q *qemuRuntime) tracef(format string, args ...any) {
	if q != nil && q.trace != nil {
		q.trace(format, args...)
	}
}

func launchPort(preferred int, attempt int) (int, error) {
	if preferred > 0 && attempt == 0 {
		return preferred, nil
	}
	return reserveLoopbackPort()
}

// startProcess assigns one waiter to a successfully started QEMU instance.
// Closing waitDone publishes Wait's complete result and joined output writers
// to every observer, without consuming another observer's notification.
func (q *qemuRuntime) startProcess(cmd *exec.Cmd) error {
	cmd.Stdout = &q.output
	cmd.Stderr = &q.output
	if err := cmd.Start(); err != nil {
		return err
	}
	q.cmd = cmd
	q.waitDone = make(chan struct{})
	go func() {
		q.waitErr = cmd.Wait()
		close(q.waitDone)
	}()
	return nil
}

func (q *qemuRuntime) cleanup() {
	if q == nil {
		return
	}
	q.cleanupOnce.Do(func() {
		// An external attach runtime has no local Cmd and owns no process.
		if q.cmd != nil && q.cmd.Process != nil {
			select {
			case <-q.waitDone:
				// Already reaped; do not inspect Cmd.ProcessState.
			default:
				_ = q.cmd.Process.Kill()
				timer := time.NewTimer(2 * time.Second)
				defer timer.Stop()
				select {
				case <-q.waitDone:
				case <-timer.C:
				}
			}
		}
		if q.tempDir != "" {
			_ = os.RemoveAll(q.tempDir)
		}
	})
}

func (q *qemuRuntime) logs() string {
	if q == nil {
		return ""
	}
	var b strings.Builder
	if q.output.Len() > 0 {
		b.WriteString(q.output.String())
	}
	if q.debugLog != "" {
		if raw, err := os.ReadFile(q.debugLog); err == nil && len(raw) > 0 {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.Write(raw)
		}
	}
	return b.String()
}

func (q *qemuRuntime) readDebugOutput() string {
	if q == nil || q.debugLog == "" {
		return ""
	}
	q.debugMu.Lock()
	defer q.debugMu.Unlock()
	file, err := os.Open(q.debugLog)
	if err != nil {
		return ""
	}
	defer file.Close()
	if q.debugRead > 0 {
		if _, err := file.Seek(q.debugRead, io.SeekStart); err != nil {
			return ""
		}
	}
	raw, _ := io.ReadAll(file)
	if len(raw) == 0 {
		return ""
	}
	q.debugRead += int64(len(raw))
	return string(raw)
}

func reserveLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

func ovmfPaths(codeArg, varsArg string) (string, string, error) {
	if codeArg != "" || varsArg != "" {
		if codeArg == "" || varsArg == "" {
			return "", "", fmt.Errorf("UEFI launch requires both firmwareCode and firmwareVars when either is provided")
		}
		return codeArg, varsArg, nil
	}
	candidates := []struct {
		code string
		vars string
	}{
		{"/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"},
		{"/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"},
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate.code); err == nil {
			if _, err := os.Stat(candidate.vars); err == nil {
				return candidate.code, candidate.vars, nil
			}
		}
	}
	return "", "", fmt.Errorf("non-secure OVMF CODE/VARS pair not available")
}

func writeESPImage(dir string, bootEFI []byte) (string, error) {
	const (
		bytesPerSector    = 512
		totalSectors      = 32768
		sectorsPerCluster = 4
		reservedSectors   = 1
		fatCount          = 2
		fatSectors        = 32
		rootEntries       = 512
		rootDirSectors    = (rootEntries * 32) / bytesPerSector
		rootDirSector     = reservedSectors + fatCount*fatSectors
		dataStartSector   = rootDirSector + rootDirSectors
		clusterSize       = sectorsPerCluster * bytesPerSector
	)
	fileClusters := (len(bootEFI) + clusterSize - 1) / clusterSize
	if fileClusters == 0 {
		fileClusters = 1
	}
	if fileClusters+4 > (fatSectors*bytesPerSector)/2 {
		return "", fmt.Errorf("BOOTX64.EFI too large for test FAT image: %d bytes", len(bootEFI))
	}
	image := make([]byte, totalSectors*bytesPerSector)
	bs := image[:bytesPerSector]
	copy(bs[0:3], []byte{0xeb, 0x3c, 0x90})
	copy(bs[3:11], []byte("WBLUEFI "))
	binary.LittleEndian.PutUint16(bs[11:13], bytesPerSector)
	bs[13] = sectorsPerCluster
	binary.LittleEndian.PutUint16(bs[14:16], reservedSectors)
	bs[16] = fatCount
	binary.LittleEndian.PutUint16(bs[17:19], rootEntries)
	binary.LittleEndian.PutUint16(bs[19:21], totalSectors)
	bs[21] = 0xf8
	binary.LittleEndian.PutUint16(bs[22:24], fatSectors)
	binary.LittleEndian.PutUint16(bs[24:26], 32)
	binary.LittleEndian.PutUint16(bs[26:28], 64)
	bs[36] = 0x80
	bs[38] = 0x29
	binary.LittleEndian.PutUint32(bs[39:43], 0x53484c31)
	copy(bs[43:54], []byte("WBL V3 EFI "))
	copy(bs[54:62], []byte("FAT16   "))
	bs[510] = 0x55
	bs[511] = 0xaa

	fat := make([]uint16, (fatSectors*bytesPerSector)/2)
	fat[0] = 0xfff8
	fat[1] = 0xffff
	fat[2] = 0xffff
	fat[3] = 0xffff
	for i := 0; i < fileClusters; i++ {
		cluster := 4 + i
		if i+1 == fileClusters {
			fat[cluster] = 0xffff
		} else {
			fat[cluster] = uint16(cluster + 1)
		}
	}
	for copyIndex := 0; copyIndex < fatCount; copyIndex++ {
		base := (reservedSectors + copyIndex*fatSectors) * bytesPerSector
		for i, entry := range fat {
			binary.LittleEndian.PutUint16(image[base+i*2:base+i*2+2], entry)
		}
	}
	root := espSector(image, rootDirSector)
	writeDirEntry(root[0:32], "EFI", "", 0x10, 2, 0)
	efiDir := espCluster(image, dataStartSector, sectorsPerCluster, 2)
	writeDirEntry(efiDir[0:32], ".", "", 0x10, 2, 0)
	writeDirEntry(efiDir[32:64], "..", "", 0x10, 0, 0)
	writeDirEntry(efiDir[64:96], "BOOT", "", 0x10, 3, 0)
	bootDir := espCluster(image, dataStartSector, sectorsPerCluster, 3)
	writeDirEntry(bootDir[0:32], ".", "", 0x10, 3, 0)
	writeDirEntry(bootDir[32:64], "..", "", 0x10, 2, 0)
	writeDirEntry(bootDir[64:96], "BOOTX64", "EFI", 0x20, 4, uint32(len(bootEFI)))
	for i := 0; i < fileClusters; i++ {
		dst := espCluster(image, dataStartSector, sectorsPerCluster, 4+i)
		start := i * clusterSize
		end := start + clusterSize
		if end > len(bootEFI) {
			end = len(bootEFI)
		}
		copy(dst, bootEFI[start:end])
	}
	path := filepath.Join(dir, "esp-fat16.img")
	if err := os.WriteFile(path, image, 0o644); err != nil {
		return "", fmt.Errorf("write ESP image: %w", err)
	}
	return path, nil
}

func espSector(image []byte, sector int) []byte {
	const bytesPerSector = 512
	start := sector * bytesPerSector
	return image[start : start+bytesPerSector]
}

func espCluster(image []byte, dataStartSector int, sectorsPerCluster int, cluster int) []byte {
	const bytesPerSector = 512
	startSector := dataStartSector + (cluster-2)*sectorsPerCluster
	start := startSector * bytesPerSector
	return image[start : start+sectorsPerCluster*bytesPerSector]
}

func writeDirEntry(entry []byte, name string, ext string, attr byte, firstCluster int, size uint32) {
	for i := 0; i < 11; i++ {
		entry[i] = ' '
	}
	copy(entry[0:8], strings.ToUpper(name))
	copy(entry[8:11], strings.ToUpper(ext))
	entry[11] = attr
	binary.LittleEndian.PutUint16(entry[26:28], uint16(firstCluster))
	binary.LittleEndian.PutUint32(entry[28:32], size)
}

func firstLine(s string) string {
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return s[:idx]
	}
	return strings.TrimSpace(s)
}

func buildFreestandingDebugKernel(ctx context.Context, dir string, objectPath string) (string, map[string]uint64, error) {
	for _, tool := range []string{"nasm", "ld", "grub-mkimage"} {
		if _, err := exec.LookPath(tool); err != nil {
			return "", nil, fmt.Errorf("qemu-freestanding debug loader requires %s", tool)
		}
	}
	asm := filepath.Join(dir, "wbldbg_freestanding_loader.asm")
	loaderObj := filepath.Join(dir, "wbldbg_freestanding_loader.o")
	linker := filepath.Join(dir, "wbldbg_freestanding_loader.ld")
	kernel := filepath.Join(dir, "wbldbg_freestanding_kernel.elf")
	if err := os.WriteFile(asm, []byte(freestandingLoaderAssembly), 0o644); err != nil {
		return "", nil, err
	}
	if err := os.WriteFile(linker, []byte(freestandingLinkerScript), 0o644); err != nil {
		return "", nil, err
	}
	if out, err := exec.CommandContext(ctx, "nasm", "-f", "elf64", "-o", loaderObj, asm).CombinedOutput(); err != nil {
		return "", nil, fmt.Errorf("assemble freestanding debug loader: %w\n%s", err, out)
	}
	if out, err := exec.CommandContext(ctx, "ld", "-n", "-T", linker, "-o", kernel, loaderObj, objectPath).CombinedOutput(); err != nil {
		return "", nil, fmt.Errorf("link freestanding debug loader: %w\n%s", err, out)
	}
	symbols, err := elfSymbols(kernel)
	if err != nil {
		return "", nil, err
	}
	if symbols["wblrdv_header"] == 0 {
		return "", nil, fmt.Errorf("linked freestanding debug kernel missing wblrdv_header")
	}
	return kernel, symbols, nil
}

type freestandingBootPackageReport struct {
	DiskPath             string                          `json:"diskPath"`
	PayloadPath          string                          `json:"payloadPath"`
	CorePath             string                          `json:"corePath"`
	BootImageSize        int64                           `json:"bootImageSize"`
	CoreSize             int64                           `json:"coreSize"`
	DiskSize             int64                           `json:"diskSize"`
	PayloadSize          int64                           `json:"payloadSize"`
	BytesPerSector       int                             `json:"bytesPerSector"`
	SectorsPerCluster    int                             `json:"sectorsPerCluster"`
	GRUBPrefix           string                          `json:"grubPrefix"`
	GRUBModules          []string                        `json:"grubModules"`
	Files                map[string]freestandingBootFile `json:"files"`
	MaximumPayloadBytes  int64                           `json:"maximumPayloadBytes"`
	PrePartitionGapBytes int64                           `json:"prePartitionGapBytes"`
}

type freestandingBootFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

func buildGRUBDisk(ctx context.Context, dir string, kernel string) (string, error) {
	report, err := buildGRUBDiskWithReport(ctx, dir, kernel)
	if err != nil {
		return "", err
	}
	return report.DiskPath, nil
}

func buildGRUBDiskWithReport(ctx context.Context, dir string, kernel string) (freestandingBootPackageReport, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return freestandingBootPackageReport{}, fmt.Errorf("create freestanding GRUB work directory: %w", err)
	}
	bootImg := "/usr/lib/grub/i386-pc/boot.img"
	if _, err := os.Stat(bootImg); err != nil {
		return freestandingBootPackageReport{}, fmt.Errorf("GRUB BIOS boot image unavailable: %w", err)
	}
	cfg := "serial --unit=0 --speed=115200\nterminal_output serial\nterminal_input serial\nset timeout=0\nset default=0\nmenuentry \"WBL freestanding debug\" {\n  multiboot2 /boot/kernel.elf\n  boot\n}\n"
	kernelBytes, err := os.ReadFile(kernel)
	if err != nil {
		return freestandingBootPackageReport{}, fmt.Errorf("read freestanding debug kernel: %w", err)
	}
	core := filepath.Join(dir, "core.img")
	embeddedConfig := filepath.Join(dir, "grub-embedded.cfg")
	embeddedConfigText := "search --no-floppy --file --set=root /boot/kernel.elf\nmultiboot2 /boot/kernel.elf\nboot\n"
	if err := os.WriteFile(embeddedConfig, []byte(embeddedConfigText), 0o644); err != nil {
		return freestandingBootPackageReport{}, fmt.Errorf("write embedded GRUB config: %w", err)
	}
	modules := []string{"biosdisk", "part_msdos", "fat", "normal", "multiboot2", "configfile", "search", "search_fs_file", "serial", "terminal"}
	args := append([]string{"-d", "/usr/lib/grub/i386-pc", "-O", "i386-pc", "-o", core, "-c", embeddedConfig, "-p", "/boot/grub"}, modules...)
	if out, err := exec.CommandContext(ctx, "grub-mkimage", args...).CombinedOutput(); err != nil {
		return freestandingBootPackageReport{}, fmt.Errorf("build GRUB filesystem core image: %w\n%s", err, out)
	}
	boot, err := os.ReadFile(bootImg)
	if err != nil {
		return freestandingBootPackageReport{}, fmt.Errorf("read GRUB BIOS boot image: %w", err)
	}
	coreBytes, err := os.ReadFile(core)
	if err != nil {
		return freestandingBootPackageReport{}, fmt.Errorf("read GRUB core image: %w", err)
	}
	disk := filepath.Join(dir, "freestanding-grub-boot.raw")
	payload := filepath.Join(dir, "freestanding-grub-payload-fat16.img")
	report, err := writeFreestandingBootDisk(disk, payload, boot, coreBytes, kernelBytes, []byte(cfg))
	if err != nil {
		return freestandingBootPackageReport{}, err
	}
	report.CorePath = core
	report.GRUBPrefix = "/boot/grub"
	report.GRUBModules = append([]string(nil), modules...)
	if err := writeFreestandingBootPackageReport(filepath.Join(dir, "freestanding-boot-package.json"), report); err != nil {
		return freestandingBootPackageReport{}, err
	}
	return report, nil
}

func writeFreestandingBootPackageReport(path string, report freestandingBootPackageReport) error {
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("encode freestanding boot package report: %w", err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return fmt.Errorf("write freestanding boot package report: %w", err)
	}
	return nil
}

type fat16ImageLayout struct {
	totalSectors      int
	reservedSectors   int
	fatCount          int
	fatSectors        int
	rootEntries       int
	rootDirSectors    int
	rootDirSector     int
	dataStartSector   int
	sectorsPerCluster int
	clusterSize       int
	clusterCount      int
}

func writeFreestandingBootDisk(bootPath, payloadPath string, boot, core, kernel, grubCfg []byte) (freestandingBootPackageReport, error) {
	if len(boot) != freestandingBootBytesPerSector {
		return freestandingBootPackageReport{}, fmt.Errorf("GRUB BIOS boot image size = %d bytes, want %d", len(boot), freestandingBootBytesPerSector)
	}
	if len(kernel) == 0 {
		return freestandingBootPackageReport{}, fmt.Errorf("freestanding debug target file missing")
	}
	if len(kernel) > int(^uint32(0)) {
		return freestandingBootPackageReport{}, fmt.Errorf("freestanding debug target too large for FAT32-bit file size field: %d bytes", len(kernel))
	}
	if len(grubCfg) > int(^uint32(0)) {
		return freestandingBootPackageReport{}, fmt.Errorf("freestanding GRUB config too large for FAT32-bit file size field: %d bytes", len(grubCfg))
	}
	if len(core) > freestandingBootDiskBytes-freestandingBootBytesPerSector {
		return freestandingBootPackageReport{}, fmt.Errorf("GRUB core image too large for boot disk: %d bytes > %d bytes", len(core), freestandingBootDiskBytes-freestandingBootBytesPerSector)
	}

	payloadSectors := freestandingPayloadDiskBytes / freestandingBootBytesPerSector
	layout, err := freestandingFAT16Layout(payloadSectors)
	if err != nil {
		return freestandingBootPackageReport{}, err
	}
	maxPayload := freestandingFAT16MaximumPayloadBytes(layout, len(grubCfg))
	if int64(len(kernel)) > maxPayload {
		return freestandingBootPackageReport{}, fmt.Errorf("freestanding debug target too large for generated boot media: %d bytes > %d bytes", len(kernel), maxPayload)
	}

	bootDisk := make([]byte, freestandingBootDiskBytes)
	copy(bootDisk[:freestandingBootBytesPerSector], boot)
	copy(bootDisk[freestandingBootBytesPerSector:], core)
	if err := os.WriteFile(bootPath, bootDisk, 0o644); err != nil {
		return freestandingBootPackageReport{}, fmt.Errorf("write freestanding GRUB boot disk: %w", err)
	}

	payloadDisk := make([]byte, freestandingPayloadDiskBytes)
	if err := writeFreestandingFAT16(payloadDisk, layout, 0, kernel, grubCfg); err != nil {
		return freestandingBootPackageReport{}, err
	}
	if err := os.WriteFile(payloadPath, payloadDisk, 0o644); err != nil {
		return freestandingBootPackageReport{}, fmt.Errorf("write freestanding GRUB payload disk: %w", err)
	}
	return freestandingBootPackageReport{
		DiskPath:             bootPath,
		PayloadPath:          payloadPath,
		BootImageSize:        int64(len(boot)),
		CoreSize:             int64(len(core)),
		DiskSize:             int64(len(bootDisk)),
		PayloadSize:          int64(len(payloadDisk)),
		BytesPerSector:       freestandingBootBytesPerSector,
		SectorsPerCluster:    layout.sectorsPerCluster,
		MaximumPayloadBytes:  maxPayload,
		PrePartitionGapBytes: int64(freestandingBootDiskBytes - freestandingBootBytesPerSector),
		Files: map[string]freestandingBootFile{
			"/boot/kernel.elf": {
				Path:   "/boot/kernel.elf",
				Size:   int64(len(kernel)),
				SHA256: sha256Hex(kernel),
			},
			"/boot/grub/grub.cfg": {
				Path:   "/boot/grub/grub.cfg",
				Size:   int64(len(grubCfg)),
				SHA256: sha256Hex(grubCfg),
			},
		},
	}, nil
}

func freestandingFAT16Layout(totalSectors int) (fat16ImageLayout, error) {
	const (
		reservedSectors = 1
		fatCount        = 2
	)
	rootDirSectors := (freestandingBootRootEntries*32 + freestandingBootBytesPerSector - 1) / freestandingBootBytesPerSector
	fatSectors := 1
	for {
		dataSectors := totalSectors - reservedSectors - fatCount*fatSectors - rootDirSectors
		if dataSectors <= 0 {
			return fat16ImageLayout{}, fmt.Errorf("generated boot media too small for FAT16 layout")
		}
		clusterCount := dataSectors / freestandingBootSectorsPerCluster
		requiredFATSectors := ((clusterCount+2)*2 + freestandingBootBytesPerSector - 1) / freestandingBootBytesPerSector
		if requiredFATSectors == fatSectors {
			if clusterCount < 4085 || clusterCount >= 65525 {
				return fat16ImageLayout{}, fmt.Errorf("generated boot media FAT16 cluster count %d outside FAT16 range", clusterCount)
			}
			return fat16ImageLayout{
				totalSectors:      totalSectors,
				reservedSectors:   reservedSectors,
				fatCount:          fatCount,
				fatSectors:        fatSectors,
				rootEntries:       freestandingBootRootEntries,
				rootDirSectors:    rootDirSectors,
				rootDirSector:     reservedSectors + fatCount*fatSectors,
				dataStartSector:   reservedSectors + fatCount*fatSectors + rootDirSectors,
				sectorsPerCluster: freestandingBootSectorsPerCluster,
				clusterSize:       freestandingBootSectorsPerCluster * freestandingBootBytesPerSector,
				clusterCount:      clusterCount,
			}, nil
		}
		fatSectors = requiredFATSectors
	}
}

func freestandingFAT16MaximumPayloadBytes(layout fat16ImageLayout, grubCfgBytes int) int64 {
	cfgClusters := clusterCountForBytes(grubCfgBytes, layout.clusterSize)
	reservedClusters := 2 + cfgClusters // /boot, /boot/grub, and grub.cfg
	if reservedClusters >= layout.clusterCount {
		return 0
	}
	return int64((layout.clusterCount - reservedClusters) * layout.clusterSize)
}

func writeMBRPartitionEntry(disk []byte, startLBA, sectors int) {
	entry := disk[446:462]
	entry[0] = 0x80
	copy(entry[1:4], []byte{0xfe, 0xff, 0xff})
	entry[4] = 0x0e // FAT16 LBA
	copy(entry[5:8], []byte{0xfe, 0xff, 0xff})
	binary.LittleEndian.PutUint32(entry[8:12], uint32(startLBA))
	binary.LittleEndian.PutUint32(entry[12:16], uint32(sectors))
	disk[510] = 0x55
	disk[511] = 0xaa
}

func writeFreestandingFAT16(partition []byte, layout fat16ImageLayout, hiddenSectors int, kernel, grubCfg []byte) error {
	if len(partition) < layout.totalSectors*freestandingBootBytesPerSector {
		return fmt.Errorf("generated boot media partition buffer too small")
	}
	writeFAT16BootSector(partition[:freestandingBootBytesPerSector], layout, hiddenSectors)
	fatEntries := make([]uint16, (layout.fatSectors*freestandingBootBytesPerSector)/2)
	fatEntries[0] = 0xfff8
	fatEntries[1] = 0xffff
	nextCluster := 2
	allocChain := func(bytes int) (int, int, error) {
		count := clusterCountForBytes(bytes, layout.clusterSize)
		start := nextCluster
		if start+count > layout.clusterCount+2 {
			return 0, 0, fmt.Errorf("freestanding boot media out of FAT16 clusters")
		}
		for i := 0; i < count; i++ {
			cluster := start + i
			if i+1 == count {
				fatEntries[cluster] = 0xffff
			} else {
				fatEntries[cluster] = uint16(cluster + 1)
			}
		}
		nextCluster += count
		return start, count, nil
	}
	bootDirCluster, _, err := allocChain(layout.clusterSize)
	if err != nil {
		return err
	}
	grubDirCluster, _, err := allocChain(layout.clusterSize)
	if err != nil {
		return err
	}
	kernelCluster, kernelClusters, err := allocChain(len(kernel))
	if err != nil {
		return err
	}
	cfgCluster, cfgClusters, err := allocChain(len(grubCfg))
	if err != nil {
		return err
	}
	for copyIndex := 0; copyIndex < layout.fatCount; copyIndex++ {
		base := (layout.reservedSectors + copyIndex*layout.fatSectors) * freestandingBootBytesPerSector
		for i, entry := range fatEntries {
			binary.LittleEndian.PutUint16(partition[base+i*2:base+i*2+2], entry)
		}
	}
	root := fat16Sector(partition, layout.rootDirSector, layout.rootDirSectors)
	writeDirEntry(root[0:32], "BOOT", "", 0x10, bootDirCluster, 0)
	bootDir := fat16Cluster(partition, layout, bootDirCluster)
	writeDirEntry(bootDir[0:32], ".", "", 0x10, bootDirCluster, 0)
	writeDirEntry(bootDir[32:64], "..", "", 0x10, 0, 0)
	writeDirEntry(bootDir[64:96], "GRUB", "", 0x10, grubDirCluster, 0)
	writeDirEntry(bootDir[96:128], "KERNEL", "ELF", 0x20, kernelCluster, uint32(len(kernel)))
	grubDir := fat16Cluster(partition, layout, grubDirCluster)
	writeDirEntry(grubDir[0:32], ".", "", 0x10, grubDirCluster, 0)
	writeDirEntry(grubDir[32:64], "..", "", 0x10, bootDirCluster, 0)
	writeDirEntry(grubDir[64:96], "GRUB", "CFG", 0x20, cfgCluster, uint32(len(grubCfg)))
	writeFAT16ClusterChain(partition, layout, kernelCluster, kernelClusters, kernel)
	writeFAT16ClusterChain(partition, layout, cfgCluster, cfgClusters, grubCfg)
	return nil
}

func writeFAT16BootSector(bs []byte, layout fat16ImageLayout, hiddenSectors int) {
	copy(bs[0:3], []byte{0xeb, 0x3c, 0x90})
	copy(bs[3:11], []byte("WBLDBG  "))
	binary.LittleEndian.PutUint16(bs[11:13], freestandingBootBytesPerSector)
	bs[13] = byte(layout.sectorsPerCluster)
	binary.LittleEndian.PutUint16(bs[14:16], uint16(layout.reservedSectors))
	bs[16] = byte(layout.fatCount)
	binary.LittleEndian.PutUint16(bs[17:19], uint16(layout.rootEntries))
	binary.LittleEndian.PutUint16(bs[19:21], 0)
	bs[21] = 0xf8
	binary.LittleEndian.PutUint16(bs[22:24], uint16(layout.fatSectors))
	binary.LittleEndian.PutUint16(bs[24:26], 32)
	binary.LittleEndian.PutUint16(bs[26:28], 64)
	binary.LittleEndian.PutUint32(bs[28:32], uint32(hiddenSectors))
	binary.LittleEndian.PutUint32(bs[32:36], uint32(layout.totalSectors))
	bs[36] = 0x80
	bs[38] = 0x29
	binary.LittleEndian.PutUint32(bs[39:43], 0x57444247)
	copy(bs[43:54], []byte("WBLDBGBOOT "))
	copy(bs[54:62], []byte("FAT16   "))
	bs[510] = 0x55
	bs[511] = 0xaa
}

func writeFAT16ClusterChain(partition []byte, layout fat16ImageLayout, startCluster int, clusterCount int, data []byte) {
	for i := 0; i < clusterCount; i++ {
		dst := fat16Cluster(partition, layout, startCluster+i)
		start := i * layout.clusterSize
		end := start + layout.clusterSize
		if end > len(data) {
			end = len(data)
		}
		copy(dst, data[start:end])
	}
}

func clusterCountForBytes(bytes int, clusterSize int) int {
	count := (bytes + clusterSize - 1) / clusterSize
	if count == 0 {
		return 1
	}
	return count
}

func fat16Sector(image []byte, sector int, count int) []byte {
	start := sector * freestandingBootBytesPerSector
	return image[start : start+count*freestandingBootBytesPerSector]
}

func fat16Cluster(image []byte, layout fat16ImageLayout, cluster int) []byte {
	startSector := layout.dataStartSector + (cluster-2)*layout.sectorsPerCluster
	return fat16Sector(image, startSector, layout.sectorsPerCluster)
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func elfSymbols(path string) (map[string]uint64, error) {
	file, err := debugelf.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	out := map[string]uint64{}
	if syms, err := file.Symbols(); err == nil {
		for _, sym := range syms {
			if sym.Name != "" {
				out[sym.Name] = sym.Value
			}
		}
	}
	return out, nil
}

const freestandingLoaderAssembly = `BITS 32
section .multiboot align=8
mb2_start:
    dd 0xe85250d6
    dd 0
    dd mb2_end - mb2_start
    dd -(0xe85250d6 + 0 + (mb2_end - mb2_start))
    dw 0
    dw 0
    dd 8
mb2_end:

section .loader_text align=16
extern wbl_freestanding_entry
extern wbl_fault_site
extern wbl_display_registry_base
extern wbl_display_registry_count
extern wblrdv_state
extern wblrdv_header
extern __wbl_load_text_start
extern __wbl_load_text_end
extern __wbl_load_data_start
extern __wbl_load_data_end
extern __wbl_load_bss_start
extern __wbl_load_bss_end
extern __wbl_load_wblrdv_start
extern __wbl_load_wblrdv_end
global _start
_start:
    cli
    mov esp, boot_stack_top
    call setup_page_tables
    lgdt [gdt64.pointer]
    mov eax, cr4
    or eax, 1 << 5
    mov cr4, eax
    mov eax, p4_table
    mov cr3, eax
    mov ecx, 0xc0000080
    rdmsr
    or eax, 1 << 8
    wrmsr
    mov eax, cr0
    or eax, 0x80000001
    mov cr0, eax
    jmp 0x08:long_mode_start

setup_page_tables:
    mov eax, p3_table
    or eax, 0x3
    mov dword [p4_table], eax
    mov dword [p4_table + 4], 0
    mov eax, p2_table
    or eax, 0x3
    mov dword [p3_table], eax
    mov dword [p3_table + 4], 0
    xor ecx, ecx
.map_p2:
    mov eax, ecx
    shl eax, 21
    or eax, 0x83
    mov [p2_table + ecx*8], eax
    mov dword [p2_table + ecx*8 + 4], 0
    inc ecx
    cmp ecx, 64
    jne .map_p2
    mov edx, boot_stack_guard
    shr edx, 21
    shl edx, 3
    mov eax, stack_p1_table
    or eax, 0x3
    mov dword [p2_table + edx], eax
    mov dword [p2_table + edx + 4], 0
    mov ebx, boot_stack_guard
    and ebx, 0xffe00000
    xor ecx, ecx
.map_stack_p1:
    mov eax, ecx
    shl eax, 12
    add eax, ebx
    or eax, 0x3
    mov [stack_p1_table + ecx*8], eax
    mov dword [stack_p1_table + ecx*8 + 4], 0
    inc ecx
    cmp ecx, 512
    jne .map_stack_p1
    mov edi, boot_stack_guard
    and edi, 0x1ff000
    shr edi, 9
    mov dword [stack_p1_table + edi], 0
    mov dword [stack_p1_table + edi + 4], 0
    ret

BITS 64
long_mode_start:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax
    mov rsp, boot_stack_top
    and rsp, -16
    call populate_rendezvous
    lea rdi, [rel env]
    call wbl_freestanding_entry
    mov rdi, [rel fault]
    cmp rdi, 0
    jne .exit
    mov rdi, [rel result]
.exit:
    mov dx, 0x00f4
    mov eax, edi
    out dx, eax
.hang:
    hlt
    jmp .hang

populate_rendezvous:
    mov dword [rel wblrdv_state], 1
    lea rax, [rel __wbl_load_text_start]
    mov [rel wblrdv_header + 256 + 40], rax
    lea rax, [rel __wbl_load_text_end]
    lea rbx, [rel __wbl_load_text_start]
    sub rax, rbx
    mov [rel wblrdv_header + 256 + 48], rax
    lea rax, [rel __wbl_load_data_start]
    mov [rel wblrdv_header + 320 + 40], rax
    lea rax, [rel __wbl_load_data_end]
    lea rbx, [rel __wbl_load_data_start]
    sub rax, rbx
    mov [rel wblrdv_header + 320 + 48], rax
    lea rax, [rel __wbl_load_bss_start]
    mov [rel wblrdv_header + 384 + 40], rax
    lea rax, [rel __wbl_load_bss_end]
    lea rbx, [rel __wbl_load_bss_start]
    sub rax, rbx
    mov [rel wblrdv_header + 384 + 48], rax
    lea rax, [rel __wbl_load_wblrdv_start]
    mov [rel wblrdv_header + 448 + 40], rax
    lea rax, [rel __wbl_load_wblrdv_end]
    lea rbx, [rel __wbl_load_wblrdv_start]
    sub rax, rbx
    mov [rel wblrdv_header + 448 + 48], rax
    lea rax, [rel wbl_display_registry_base]
    mov [rel wblrdv_header + 120], rax
    lea rax, [rel wbl_display_registry_count]
    mov [rel wblrdv_header + 128], rax
    lea rax, [rel __wbl_load_text_start]
    add rax, [rel wblrdv_header + 80]
    mov [rel wblrdv_header + 144], rax
    mov qword [rel wblrdv_header + 136], 1
    mov dword [rel wblrdv_state], 2
    ret

on_complete:
    cmp rdi, 1
    jne .success
    mov qword [rel result], 1
    ret
.success:
    mov [rel result], rsi
    ret
on_fault:
    mov [rel fault], rdi
    mov dx, 0x00e9
    mov al, 'F'
    out dx, al
    mov al, '@'
    out dx, al
    mov r8, [rel wbl_fault_site]
    mov rcx, 60
.fault_site_hex:
    mov rax, r8
    shr rax, cl
    and rax, 15
    cmp rax, 9
    jbe .fault_site_digit
    add rax, 55
    jmp .fault_site_emit
.fault_site_digit:
    add rax, 48
.fault_site_emit:
    out dx, al
    sub rcx, 4
    jns .fault_site_hex
    ret

section .loader_data align=8
env: dq on_complete, on_fault
result: dq 0
fault: dq 0
gdt64:
    dq 0
    dq 0x00209a0000000000
    dq 0x0000920000000000
.pointer:
    dw $ - gdt64 - 1
    dq gdt64

section .loader_bss nobits align=4096
align 4096
p4_table: resb 4096
p3_table: resb 4096
p2_table: resb 4096
stack_p1_table: resb 4096
boot_stack_guard: resb 4096
boot_stack: resb 262144
boot_stack_top:
`

const freestandingLinkerScript = `ENTRY(_start)
OUTPUT_FORMAT(elf64-x86-64)
SECTIONS
{
  . = 1M;
  .multiboot ALIGN(8) : { KEEP(*(.multiboot)) }
  .loader_text ALIGN(16) : { *(.loader_text) }
  .text ALIGN(16) : { __wbl_load_text_start = .; *(.text) __wbl_load_text_end = .; }
  .rodata ALIGN(8) : { *(.rodata*) }
  .loader_data ALIGN(8) : { *(.loader_data) }
  .data ALIGN(8) : { __wbl_load_data_start = .; *(.data) __wbl_load_data_end = .; }
  .wbldbg ALIGN(8) : { *(.wbldbg) }
  .wblrdv ALIGN(8) : { __wbl_load_wblrdv_start = .; *(.wblrdv) __wbl_load_wblrdv_end = .; }
  .loader_bss ALIGN(4096) : { *(.loader_bss) }
  .bss ALIGN(8) : { __wbl_load_bss_start = .; *(.bss) *(COMMON) __wbl_load_bss_end = .; }
}`
