package dap

import (
	"context"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"

	"waferbyte/sdk/developer-tools/wbldbg/gdbmi"
	"waferbyte/sdk/developer-tools/wbldbg/systemdebugmap"
)

const hltReportedIPAdvance = uint64(1)

const alreadyHaltedFreestandingRendezvousAttachDiagnostic = `target is already halted after the debugger rendezvous HLT; already-halted QEMU/KVM freestanding attach is unsupported under the affected QEMU/KVM behavior; relaunch the target paused before the rendezvous executes and attach with target: "qemu-freestanding", attachMode: "pre-rendezvous", or use debugger-controlled launch`

const (
	x86OpcodeHLT   = byte(0xf4)
	x86OpcodePOPFQ = byte(0x9d)

	rflagsCF = uint64(1 << 0)
	rflagsPF = uint64(1 << 2)
	rflagsAF = uint64(1 << 4)
	rflagsZF = uint64(1 << 6)
	rflagsSF = uint64(1 << 7)
	rflagsTF = uint64(1 << 8)
	rflagsIF = uint64(1 << 9)
	rflagsDF = uint64(1 << 10)
	rflagsOF = uint64(1 << 11)

	rendezvousRestoredFlagsMask = rflagsCF | rflagsPF | rflagsAF | rflagsZF | rflagsSF | rflagsTF | rflagsIF | rflagsDF | rflagsOF
)

func (s *Session) acquireRendezvous(ctx context.Context) error {
	// Remote attach's initial stop can still be queued after its connected reply.
	// Retire that prefix before starting rendezvous execution, not after resume.
	if s.target == "qemu-uefi" || s.target == "qemu-freestanding" {
		if err := s.fenceInternalStops(ctx, false); err != nil {
			return err
		}
	}
	switch s.target {
	case "qemu-uefi":
		return s.acquireUEFIRendezvous(ctx)
	case "qemu-freestanding":
		return s.acquireFreestandingRendezvous(ctx)
	default:
		return nil
	}
}

func (s *Session) acquireUEFIRendezvous(ctx context.Context) error {
	if s.systemDebug == nil || len(s.systemRaw) == 0 {
		return fmt.Errorf("system debug rendezvous metadata unavailable")
	}
	if s.systemDebug.Header.TargetKind != systemdebugmap.TargetUEFI {
		return fmt.Errorf("system debug rendezvous target is not UEFI")
	}
	rdvSection, ok := s.systemDebug.SectionByName(systemdebugmap.SectionName)
	if !ok || rdvSection.StaticBase == 0 {
		return fmt.Errorf("UEFI rendezvous section RVA unavailable")
	}
	imageID := s.systemDebug.Header.DebugImageID
	trapRVA := s.systemDebug.Header.TrapStaticOffset
	if trapRVA == 0 {
		return fmt.Errorf("UEFI rendezvous trap RVA unavailable")
	}
	deadline := time.Now().Add(90 * time.Second)
	s.drainInternalStops()
	if _, err := s.gdb.Command(ctx, "-exec-continue"); err != nil {
		return err
	}
	var lastErr error
	for time.Now().Before(deadline) {
		select {
		case <-s.qemu.waitDone:
			err := s.qemu.waitErr
			return fmt.Errorf("QEMU exited before WBL rendezvous: %v\n%s", err, s.qemu.logs())
		case <-time.After(2 * time.Second):
		}
		interruptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, interruptErr := s.gdb.Command(interruptCtx, "-exec-interrupt --all")
		cancel()
		if interruptErr != nil {
			_ = s.gdb.Interrupt()
		}
		select {
		case <-s.internalStop:
		case <-time.After(5 * time.Second):
			lastErr = fmt.Errorf("GDB did not stop after rendezvous probe interrupt")
			continue
		}
		rip, err := s.evaluateAddress(ctx, "$rip")
		if err != nil {
			lastErr = err
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		if rip <= hltReportedIPAdvance || rip-hltReportedIPAdvance < trapRVA {
			lastErr = fmt.Errorf("candidate RIP %s cannot contain WBL rendezvous trap RVA %s", gdbmi.HexAddress(rip), gdbmi.HexAddress(trapRVA))
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		candidateBase := rip - hltReportedIPAdvance - trapRVA
		rdvAddr, err := checkedAdd(candidateBase, rdvSection.StaticBase)
		if err != nil {
			lastErr = err
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		raw, err := s.readRawMemory(ctx, rdvAddr, len(s.systemRaw))
		if err != nil {
			lastErr = err
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		payload, err := systemdebugmap.ValidateReady(raw, imageID)
		if err != nil {
			if strings.Contains(err.Error(), "image ID mismatch") {
				return fmt.Errorf("system debug rendezvous rejected: %w", err)
			}
			lastErr = err
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		if payload.Header.TargetKind != systemdebugmap.TargetUEFI {
			lastErr = fmt.Errorf("runtime rendezvous target is not UEFI")
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		if payload.Header.RuntimeImageBase != candidateBase {
			lastErr = fmt.Errorf("runtime image base %s did not match candidate %s", gdbmi.HexAddress(payload.Header.RuntimeImageBase), gdbmi.HexAddress(candidateBase))
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		if payload.Header.RuntimeTrapAddress+hltReportedIPAdvance != rip {
			lastErr = fmt.Errorf("runtime trap %s did not match RIP %s", gdbmi.HexAddress(payload.Header.RuntimeTrapAddress), gdbmi.HexAddress(rip))
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		if payload.Header.RuntimeRegistryBaseLocator == 0 || payload.Header.RuntimeRegistryCountLocator == 0 {
			lastErr = fmt.Errorf("runtime Display Registry locators unavailable")
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		s.mapper = uefiMapper{
			sourceMap:            s.sourceMap,
			imageBase:            payload.Header.RuntimeImageBase,
			registryBaseLocator:  payload.Header.RuntimeRegistryBaseLocator,
			registryCountLocator: payload.Header.RuntimeRegistryCountLocator,
			loadGeneration:       payload.Header.LoadGeneration,
		}
		_, _ = s.gdb.Command(ctx, "-gdb-set $eflags = $eflags | 0x200")
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("WBL system-debug rendezvous not reached")
	}
	return fmt.Errorf("WBL system-debug rendezvous not reached: %w", lastErr)
}

func (s *Session) acquireFreestandingRendezvous(ctx context.Context) error {
	if s.systemDebug == nil || len(s.systemRaw) == 0 {
		return fmt.Errorf("system debug rendezvous metadata unavailable")
	}
	if s.systemDebug.Header.TargetKind != systemdebugmap.TargetFreestanding {
		return fmt.Errorf("system debug rendezvous target is not freestanding")
	}
	if s.qemu == nil || s.qemu.symbols["wblrdv_header"] == 0 {
		return fmt.Errorf("freestanding debug loader did not expose wblrdv_header")
	}
	if s.mode == "launch" || s.externalPreRendezvousAttach {
		if trap := s.qemu.symbols["wblrdv_trap"]; trap != 0 {
			return s.acquireFreestandingRendezvousPreHLT(ctx, trap)
		}
		return fmt.Errorf("freestanding debug loader did not expose wblrdv_trap")
	}
	return s.acquireFreestandingRendezvousAfterHLT(ctx)
}

func (s *Session) acquireFreestandingRendezvousAfterHLT(ctx context.Context) error {
	imageID := s.systemDebug.Header.DebugImageID
	deadline := time.Now().Add(60 * time.Second)
	s.drainInternalStops()
	if _, err := s.gdb.Command(ctx, "-exec-continue"); err != nil {
		return err
	}
	var lastErr error
	for time.Now().Before(deadline) {
		select {
		case <-s.qemu.waitDone:
			err := s.qemu.waitErr
			return fmt.Errorf("QEMU exited before WBL freestanding rendezvous: %v\n%s", err, s.qemu.logs())
		case <-time.After(1 * time.Second):
		}
		interruptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, interruptErr := s.gdb.Command(interruptCtx, "-exec-interrupt --all")
		cancel()
		if interruptErr != nil {
			_ = s.gdb.Interrupt()
		}
		select {
		case <-s.internalStop:
		case <-time.After(5 * time.Second):
			lastErr = fmt.Errorf("GDB did not stop after freestanding rendezvous probe interrupt")
			continue
		}
		rip, err := s.evaluateAddress(ctx, "$rip")
		if err != nil {
			lastErr = err
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		raw, err := s.readRawMemory(ctx, s.qemu.symbols["wblrdv_header"], len(s.systemRaw))
		if err != nil {
			lastErr = err
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		payload, err := systemdebugmap.ValidateReady(raw, imageID)
		if err != nil {
			if strings.Contains(err.Error(), "image ID mismatch") {
				return fmt.Errorf("system debug rendezvous rejected: %w", err)
			}
			lastErr = err
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		if payload.Header.TargetKind != systemdebugmap.TargetFreestanding {
			lastErr = fmt.Errorf("runtime rendezvous target is not freestanding")
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		if payload.Header.RuntimeTrapAddress+hltReportedIPAdvance != rip {
			lastErr = fmt.Errorf("runtime trap %s did not match RIP %s", gdbmi.HexAddress(payload.Header.RuntimeTrapAddress), gdbmi.HexAddress(rip))
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		sections := map[string]systemdebugmap.SectionRecord{}
		for _, section := range payload.Sections {
			if section.RuntimeBase != 0 {
				sections[section.Name] = section
			}
		}
		if len(sections) == 0 || sections[".text"].RuntimeBase == 0 {
			lastErr = fmt.Errorf("freestanding runtime section map unavailable")
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		if payload.Header.RuntimeRegistryBaseLocator == 0 || payload.Header.RuntimeRegistryCountLocator == 0 {
			lastErr = fmt.Errorf("runtime Display Registry locators unavailable")
			_, _ = s.gdb.Command(ctx, "-exec-continue")
			continue
		}
		s.mapper = freestandingMapper{
			sourceMap:            s.sourceMap,
			sections:             sections,
			registryBaseLocator:  payload.Header.RuntimeRegistryBaseLocator,
			registryCountLocator: payload.Header.RuntimeRegistryCountLocator,
			loadGeneration:       payload.Header.LoadGeneration,
		}
		_, _ = s.gdb.Command(ctx, "-gdb-set $eflags = $eflags | 0x200")
		if err := s.internalStepInstruction(ctx); err != nil {
			return fmt.Errorf("%w; %s", err, alreadyHaltedFreestandingRendezvousAttachDiagnostic)
		}
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("WBL freestanding system-debug rendezvous not reached")
	}
	return fmt.Errorf("WBL freestanding system-debug rendezvous not reached: %w", lastErr)
}

func (s *Session) acquireFreestandingRendezvousPreHLT(ctx context.Context, trapAddr uint64) error {
	imageID := s.systemDebug.Header.DebugImageID
	if s.externalPreRendezvousAttach {
		s.state = "external-target-stopped"
		rip, err := s.evaluateAddress(ctx, "$rip")
		if err != nil {
			return fmt.Errorf("external pre-rendezvous attach requires a stopped target before arming rendezvous breakpoint: %w", err)
		}
		if rip == trapAddr+hltReportedIPAdvance {
			return fmt.Errorf("%s", alreadyHaltedFreestandingRendezvousAttachDiagnostic)
		}
		if rip == trapAddr {
			if err := s.validateRendezvousHLTSequence(ctx, trapAddr); err != nil {
				return err
			}
			raw, err := s.readRawMemory(ctx, s.qemu.symbols["wblrdv_header"], len(s.systemRaw))
			if err != nil {
				return err
			}
			payload, err := systemdebugmap.ValidateReady(raw, imageID)
			if err != nil {
				if strings.Contains(err.Error(), "image ID mismatch") {
					return fmt.Errorf("system debug rendezvous rejected: %w", err)
				}
				return err
			}
			if payload.Header.TargetKind != systemdebugmap.TargetFreestanding {
				return fmt.Errorf("runtime rendezvous target is not freestanding")
			}
			if payload.Header.RuntimeTrapAddress != trapAddr {
				return fmt.Errorf("runtime trap %s did not match pre-HLT trap %s", gdbmi.HexAddress(payload.Header.RuntimeTrapAddress), gdbmi.HexAddress(trapAddr))
			}
			if err := s.activateFreestandingMapper(payload); err != nil {
				return err
			}
			s.state = "rendezvous-stopped"
			if err := s.skipFreestandingRendezvousHLTAndRestore(ctx, trapAddr); err != nil {
				return err
			}
			s.state = "rendezvous-acquired"
			return nil
		}
	}
	breakpointID, err := s.insertInternalHardwareTemporaryBreakpoint(ctx, trapAddr)
	if err != nil {
		return fmt.Errorf("install freestanding rendezvous pre-HLT breakpoint: %w", err)
	}
	s.state = "rendezvous-breakpoint-armed"
	breakpointArmed := breakpointID != ""
	defer func() {
		if breakpointArmed {
			_, _ = s.gdb.Command(context.Background(), "-break-delete "+breakpointID)
		}
	}()

	s.drainInternalStops()
	if _, err := s.gdb.Command(ctx, "-exec-continue"); err != nil {
		return err
	}
	s.state = "target-running"
	stop, err := s.waitInternalStopOrQEMU(ctx, 60*time.Second, "QEMU exited before WBL freestanding rendezvous")
	if err != nil {
		return err
	}
	s.selectThreadFromStop(ctx, stop)
	if reason, ok := stop.Result("reason"); ok {
		if rs, _ := reason.AsString(); rs != "" && rs != "breakpoint-hit" {
			return fmt.Errorf("freestanding rendezvous pre-HLT stop was %q, not breakpoint-hit", rs)
		}
	}

	rip, err := s.evaluateAddress(ctx, "$rip")
	if err != nil {
		return err
	}
	if rip != trapAddr {
		return fmt.Errorf("freestanding rendezvous breakpoint stopped at %s, expected trap %s", gdbmi.HexAddress(rip), gdbmi.HexAddress(trapAddr))
	}
	if breakpointArmed {
		_, _ = s.gdb.Command(ctx, "-break-delete "+breakpointID)
		breakpointArmed = false
	}
	s.state = "rendezvous-stopped"
	if err := s.validateRendezvousHLTSequence(ctx, trapAddr); err != nil {
		return err
	}

	raw, err := s.readRawMemory(ctx, s.qemu.symbols["wblrdv_header"], len(s.systemRaw))
	if err != nil {
		return err
	}
	payload, err := systemdebugmap.ValidateReady(raw, imageID)
	if err != nil {
		if strings.Contains(err.Error(), "image ID mismatch") {
			return fmt.Errorf("system debug rendezvous rejected: %w", err)
		}
		return err
	}
	if payload.Header.TargetKind != systemdebugmap.TargetFreestanding {
		return fmt.Errorf("runtime rendezvous target is not freestanding")
	}
	if payload.Header.RuntimeTrapAddress != trapAddr {
		return fmt.Errorf("runtime trap %s did not match pre-HLT trap %s", gdbmi.HexAddress(payload.Header.RuntimeTrapAddress), gdbmi.HexAddress(trapAddr))
	}
	if err := s.activateFreestandingMapper(payload); err != nil {
		return err
	}
	if err := s.skipFreestandingRendezvousHLTAndRestore(ctx, trapAddr); err != nil {
		return err
	}
	s.state = "rendezvous-acquired"
	return nil
}

func (s *Session) activateFreestandingMapper(payload *systemdebugmap.Payload) error {
	sections := map[string]systemdebugmap.SectionRecord{}
	for _, section := range payload.Sections {
		if section.RuntimeBase != 0 {
			sections[section.Name] = section
		}
	}
	if len(sections) == 0 || sections[".text"].RuntimeBase == 0 {
		return fmt.Errorf("freestanding runtime section map unavailable")
	}
	if payload.Header.RuntimeRegistryBaseLocator == 0 || payload.Header.RuntimeRegistryCountLocator == 0 {
		return fmt.Errorf("runtime Display Registry locators unavailable")
	}
	s.mapper = freestandingMapper{
		sourceMap:            s.sourceMap,
		sections:             sections,
		registryBaseLocator:  payload.Header.RuntimeRegistryBaseLocator,
		registryCountLocator: payload.Header.RuntimeRegistryCountLocator,
		loadGeneration:       payload.Header.LoadGeneration,
	}
	return nil
}

func (s *Session) validateRendezvousHLTSequence(ctx context.Context, trapAddr uint64) error {
	raw, err := s.readRawMemory(ctx, trapAddr, 2)
	if err != nil {
		return err
	}
	_, _, err = freestandingRendezvousInstructionPlan(raw, trapAddr)
	return err
}

func freestandingRendezvousInstructionPlan(raw []byte, trapAddr uint64) (resumeAddr uint64, postRestoreAddr uint64, err error) {
	if len(raw) < 2 {
		return 0, 0, fmt.Errorf("freestanding rendezvous trap bytes unreadable at %s", gdbmi.HexAddress(trapAddr))
	}
	if raw[0] != x86OpcodeHLT {
		return 0, 0, fmt.Errorf("freestanding rendezvous trap at %s was opcode 0x%02x, expected HLT 0x%02x", gdbmi.HexAddress(trapAddr), raw[0], x86OpcodeHLT)
	}
	if raw[1] != x86OpcodePOPFQ {
		return 0, 0, fmt.Errorf("freestanding rendezvous restoration at %s was opcode 0x%02x, expected POPFQ 0x%02x", gdbmi.HexAddress(trapAddr+1), raw[1], x86OpcodePOPFQ)
	}
	return trapAddr + 1, trapAddr + 2, nil
}

func (s *Session) skipFreestandingRendezvousHLTAndRestore(ctx context.Context, trapAddr uint64) error {
	rsp, err := s.evaluateAddress(ctx, "$rsp")
	if err != nil {
		return err
	}
	stack, err := s.readRawMemory(ctx, rsp, 8)
	if err != nil {
		return err
	}
	if len(stack) != 8 {
		return fmt.Errorf("freestanding rendezvous saved RFLAGS unreadable at %s", gdbmi.HexAddress(rsp))
	}
	savedRFLAGS := binary.LittleEndian.Uint64(stack)
	resumeAddr, postPOPFQ, err := freestandingRendezvousInstructionPlan([]byte{x86OpcodeHLT, x86OpcodePOPFQ}, trapAddr)
	if err != nil {
		return err
	}
	breakpointID, err := s.insertInternalHardwareTemporaryBreakpoint(ctx, postPOPFQ)
	if err != nil {
		return fmt.Errorf("install freestanding rendezvous post-POPFQ breakpoint: %w", err)
	}
	breakpointArmed := breakpointID != ""
	defer func() {
		if breakpointArmed {
			_, _ = s.gdb.Command(context.Background(), "-break-delete "+breakpointID)
		}
	}()
	if _, err := s.gdb.Command(ctx, "-gdb-set $rip = "+gdbmi.HexAddress(resumeAddr)); err != nil {
		return err
	}
	s.drainInternalStops()
	if _, err := s.gdb.Command(ctx, "-exec-continue"); err != nil {
		return err
	}
	if _, err := s.waitInternalStopOrQEMU(ctx, 5*time.Second, "QEMU exited during WBL freestanding rendezvous restoration"); err != nil {
		return err
	}
	if breakpointArmed {
		_, _ = s.gdb.Command(ctx, "-break-delete "+breakpointID)
		breakpointArmed = false
	}
	rip, err := s.evaluateAddress(ctx, "$rip")
	if err != nil {
		return err
	}
	if rip != postPOPFQ {
		return fmt.Errorf("freestanding rendezvous restoration stopped at %s, expected %s", gdbmi.HexAddress(rip), gdbmi.HexAddress(postPOPFQ))
	}
	restoredRSP, err := s.evaluateAddress(ctx, "$rsp")
	if err != nil {
		return err
	}
	if restoredRSP != rsp+8 {
		return fmt.Errorf("freestanding rendezvous RSP restoration failed: got %s, expected %s", gdbmi.HexAddress(restoredRSP), gdbmi.HexAddress(rsp+8))
	}
	restoredRFLAGS, err := s.evaluateAddress(ctx, "$eflags&0xffffffff")
	if err != nil {
		return err
	}
	return validateFreestandingRendezvousRFLAGS(savedRFLAGS, restoredRFLAGS)
}

func validateFreestandingRendezvousRFLAGS(savedRFLAGS uint64, restoredRFLAGS uint64) error {
	if restoredRFLAGS&rendezvousRestoredFlagsMask != savedRFLAGS&rendezvousRestoredFlagsMask {
		return fmt.Errorf("freestanding rendezvous RFLAGS restoration failed: got %#x, expected saved mask %#x", restoredRFLAGS&rendezvousRestoredFlagsMask, savedRFLAGS&rendezvousRestoredFlagsMask)
	}
	if restoredRFLAGS&rflagsTF != 0 {
		return fmt.Errorf("freestanding rendezvous left Trap Flag set")
	}
	return nil
}

func (s *Session) insertInternalHardwareTemporaryBreakpoint(ctx context.Context, addr uint64) (string, error) {
	rec, err := s.gdb.Command(ctx, "-break-insert -t -h *"+gdbmi.HexAddress(addr))
	if err != nil {
		return "", err
	}
	if val, ok := rec.Result("bkpt"); ok {
		if no, ok := val.FieldString("number"); ok {
			return no, nil
		}
	}
	return "", nil
}

func (s *Session) waitInternalStopOrQEMU(ctx context.Context, timeout time.Duration, qemuExitPrefix string) (gdbmi.Record, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var waitDone <-chan struct{}
	if s.qemu != nil {
		waitDone = s.qemu.waitDone
	}
	select {
	case rec := <-s.internalStop:
		return rec, nil
	case <-waitDone:
		err := s.qemu.waitErr
		return gdbmi.Record{}, fmt.Errorf("%s: %v\n%s", qemuExitPrefix, err, s.qemu.logs())
	case <-ctx.Done():
		return gdbmi.Record{}, ctx.Err()
	case <-timer.C:
		return gdbmi.Record{}, fmt.Errorf("timeout waiting for freestanding rendezvous stop")
	}
}

func (s *Session) selectThreadFromStop(ctx context.Context, rec gdbmi.Record) {
	if thread, ok := rec.Result("thread-id"); ok {
		if text, ok := thread.AsString(); ok && text != "" && text != "all" {
			if id, err := strconv.Atoi(text); err == nil {
				s.lastThread = id
				_, _ = s.gdb.Command(ctx, "-thread-select "+text)
			}
		}
	}
}

func (s *Session) internalStepInstruction(ctx context.Context) error {
	s.drainInternalStops()
	if _, err := s.gdb.Command(ctx, "-exec-step-instruction"); err != nil {
		return err
	}
	select {
	case <-s.internalStop:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(5 * time.Second):
		return fmt.Errorf("GDB did not stop after internal instruction step")
	}
}

func (s *Session) evaluateAddress(ctx context.Context, expr string) (uint64, error) {
	rec, err := s.gdb.Command(ctx, "-data-evaluate-expression "+expr)
	if err != nil {
		return 0, err
	}
	value, ok := rec.Result("value")
	if !ok {
		return 0, fmt.Errorf("GDB did not return value for %s", expr)
	}
	text, _ := value.AsString()
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return 0, fmt.Errorf("GDB returned an empty value for %s", expr)
	}
	text = fields[0]
	return strconv.ParseUint(text, 0, 64)
}
