package dap

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"waferbyte/sdk/developer-tools/wbldbg/artifact"
	"waferbyte/sdk/developer-tools/wbldbg/gdbmi"
	"waferbyte/sdk/developer-tools/wbldbg/introspection"
	"waferbyte/sdk/developer-tools/wbldbg/sourcemap"
	"waferbyte/sdk/developer-tools/wbldbg/systemdebugmap"
)

const Version = "0.4.0"

type Server struct {
	in     io.Reader
	out    io.Writer
	errOut io.Writer
	opts   Options

	mu      sync.Mutex
	outMu   sync.Mutex
	nextSeq int
	sess    *Session
}

type Options struct {
	GDBPath string
	Trace   bool
	LogFile string
}

type Session struct {
	server  *Server
	gdb     *gdbmi.Process
	gdbPath string
	mode    string
	state   string

	program                     string
	cwd                         string
	project                     string
	target                      string
	sourceMap                   *sourcemap.Map
	debugInfo                   *introspection.Payload
	elfSymbols                  map[string]uint64
	systemDebug                 *systemdebugmap.Payload
	systemRaw                   []byte
	mapper                      runtimeMapper
	qemu                        *qemuRuntime
	qemuWatch                   bool
	stopOnEntry                 bool
	attachPID                   int
	externalPreRendezvousAttach bool

	breakpoints      map[string][]debugBreakpoint
	frameIDs         map[int]frameRef
	scopeIDs         map[int]scopeRef
	nextVarRef       int
	generation       int
	lastThread       int
	terminated       bool
	pauseMu          sync.Mutex
	pausePending     bool
	internalMu       sync.Mutex
	internalMode     bool
	internalStop     chan gdbmi.Record
	internalHandoff  chan internalStopFence
	eventLoopDone    chan struct{}
	stopEventsClosed bool
}

type debugBreakpoint struct {
	ID       int
	GDBID    string
	Source   string
	Line     int
	Address  uint64
	Range    sourcemap.Range
	Verified bool
	Message  string
}

type frameRef struct {
	Generation     int
	ThreadID       int
	Level          int
	RuntimePC      uint64
	FrameRBP       uint64
	SyntheticRange sourcemap.Range
}

type scopeRef struct {
	Generation     int
	Kind           string
	ThreadID       int
	FrameLevel     int
	FrameRBP       uint64
	ModuleID       uint64
	FunctionID     uint64
	DescriptorAddr uint64
	DisplayAddr    uint64
	Name           string
	VariableID     uint64
}

func NewServer(in io.Reader, out io.Writer, errOut io.Writer, opts Options) *Server {
	return &Server{in: in, out: out, errOut: errOut, opts: opts, nextSeq: 1}
}

func (s *Server) Serve(ctx context.Context) error {
	reader := bufio.NewReader(s.in)
	for {
		raw, err := ReadMessage(reader)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			s.logf("dap read error: %v", err)
			return err
		}
		var req Request
		if err := json.Unmarshal(raw, &req); err != nil {
			s.logf("dap json error: %v", err)
			continue
		}
		if req.Type != "request" {
			continue
		}
		s.handle(ctx, req)
	}
}

func (s *Server) handle(ctx context.Context, req Request) {
	defer func() {
		if r := recover(); r != nil {
			_ = s.respond(req, false, fmt.Sprintf("internal adapter panic: %v", r), nil)
		}
	}()
	if s.opts.Trace {
		s.logf("dap request %s", req.Command)
	}
	var (
		body any
		err  error
	)
	switch req.Command {
	case "initialize":
		body = map[string]any{
			"supportsConfigurationDoneRequest":  true,
			"supportsReadMemoryRequest":         true,
			"supportsTerminateDebuggee":         true,
			"supportsSetVariable":               false,
			"supportsWriteMemoryRequest":        false,
			"supportsConditionalBreakpoints":    false,
			"supportsHitConditionalBreakpoints": false,
			"supportsLogPoints":                 false,
		}
	case "launch":
		err = s.launch(ctx, req.Arguments)
	case "attach":
		err = s.attach(ctx, req.Arguments)
	case "setBreakpoints":
		body, err = s.session().setBreakpoints(ctx, req.Arguments)
	case "configurationDone":
		err = s.session().configurationDone(ctx)
	case "threads":
		body, err = s.session().threads(ctx)
	case "stackTrace":
		body, err = s.session().stackTrace(ctx, req.Arguments)
	case "scopes":
		body, err = s.session().scopes(ctx, req.Arguments)
	case "variables":
		body, err = s.session().variables(ctx, req.Arguments)
	case "continue":
		body, err = s.session().continueExec(ctx, req.Arguments)
	case "pause":
		err = s.session().pause(ctx, req.Arguments)
	case "next":
		err = s.session().execSimple(ctx, "-exec-next")
	case "stepIn":
		err = s.session().execSimple(ctx, "-exec-step")
	case "stepOut":
		err = s.session().execSimple(ctx, "-exec-finish")
	case "readMemory":
		body, err = s.session().readMemory(ctx, req.Arguments)
	case "evaluate":
		body, err = s.session().evaluate(ctx, req.Arguments)
	case "disconnect":
		err = s.disconnect(ctx, req.Arguments)
	default:
		_ = s.respond(req, false, "unsupported request: "+req.Command, nil)
		return
	}
	if err != nil {
		_ = s.respond(req, false, err.Error(), nil)
		return
	}
	_ = s.respond(req, true, "", body)
	if req.Command == "initialize" {
		_ = s.event("initialized", nil)
	}
}

func (s *Server) session() *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sess == nil {
		s.sess = &Session{server: s, state: "created", breakpoints: map[string][]debugBreakpoint{}, frameIDs: map[int]frameRef{}, scopeIDs: map[int]scopeRef{}}
	}
	return s.sess
}

func (s *Server) launch(ctx context.Context, raw json.RawMessage) error {
	var args struct {
		Program      string   `json:"program"`
		CWD          string   `json:"cwd"`
		ProjectRoot  string   `json:"projectRoot"`
		Args         []string `json:"args"`
		StopOnEntry  bool     `json:"stopOnEntry"`
		SourceMap    string   `json:"sourceMap"`
		GDBPath      string   `json:"gdbPath"`
		Target       string   `json:"target"`
		QEMUPath     string   `json:"qemuPath"`
		FirmwareCode string   `json:"firmwareCode"`
		FirmwareVars string   `json:"firmwareVars"`
		Memory       string   `json:"memory"`
		GDBPort      int      `json:"gdbPort"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return err
	}
	if args.Program == "" {
		return fmt.Errorf("launch requires program")
	}
	program, err := filepath.Abs(args.Program)
	if err != nil {
		return err
	}
	target := args.Target
	if target == "" {
		target = "hosted"
	}
	cwd := args.CWD
	if cwd == "" {
		cwd = filepath.Dir(program)
	}
	cwd, _ = filepath.Abs(cwd)
	project := args.ProjectRoot
	if project == "" {
		project = cwd
	}
	project, _ = filepath.Abs(project)
	smPath := sourcemap.Discover(program, args.SourceMap)
	sm, err := sourcemap.Load(smPath, program, project)
	if err != nil {
		return err
	}
	gdbPath := args.GDBPath
	if gdbPath == "" {
		gdbPath = s.opts.GDBPath
	}
	if err := validateGDB(ctx, gdbPath); err != nil {
		return err
	}
	sess := s.session()
	sess.target = target
	sess.program = program
	sess.cwd = cwd
	sess.project = project
	sess.sourceMap = sm
	sess.stopOnEntry = args.StopOnEntry
	sess.internalStop = make(chan gdbmi.Record, 8)
	sess.externalPreRendezvousAttach = false
	switch target {
	case "hosted", "linux-hosted":
		info, err := artifact.InspectHostedELF(program)
		if err != nil {
			return err
		}
		sess.debugInfo = info.Introspection
		sess.elfSymbols = info.Symbols
		sess.mapper = hostedMapper{sourceMap: sm, symbols: info.Symbols}
	case "qemu-uefi":
		info, err := artifact.InspectUEFIPE(program)
		if err != nil {
			return err
		}
		if sm.Target != "x86_64-uefi" {
			return fmt.Errorf("qemu-uefi launch requires x86_64-uefi .wblmap, got %s", sm.Target)
		}
		if info.Introspection == nil {
			return fmt.Errorf("qemu-uefi launch requires %s", introspection.SectionName)
		}
		if info.Rendezvous == nil {
			return fmt.Errorf("qemu-uefi launch requires %s; rebuild with --debug-rendezvous=qemu", systemdebugmap.SectionName)
		}
		sess.debugInfo = info.Introspection
		sess.systemDebug = info.Rendezvous
		sess.systemRaw = info.RendezvousRaw
	case "qemu-freestanding":
		info, err := artifact.InspectFreestandingELF(program)
		if err != nil {
			return err
		}
		if sm.Target != "x86_64-freestanding" {
			return fmt.Errorf("qemu-freestanding launch requires x86_64-freestanding .wblmap, got %s", sm.Target)
		}
		if info.Introspection == nil {
			return fmt.Errorf("qemu-freestanding launch requires %s", introspection.SectionName)
		}
		if info.Rendezvous == nil {
			return fmt.Errorf("qemu-freestanding launch requires %s; rebuild with --debug-rendezvous=qemu", systemdebugmap.SectionName)
		}
		sess.debugInfo = info.Introspection
		sess.systemDebug = info.Rendezvous
		sess.systemRaw = info.RendezvousRaw
	default:
		return fmt.Errorf("unsupported launch target %q", target)
	}
	if err := sess.startGDB(ctx, gdbPath); err != nil {
		return err
	}
	sess.mode = "launch"
	if _, err := sess.gdb.Command(ctx, "-gdb-set mi-async on"); err != nil {
		return err
	}
	if _, err := sess.gdb.Command(ctx, "-environment-cd "+gdbmi.Quote(cwd)); err != nil {
		return err
	}
	switch target {
	case "hosted", "linux-hosted":
		if _, err := sess.gdb.Command(ctx, "-file-exec-and-symbols "+gdbmi.Quote(program)); err != nil {
			return err
		}
		if len(args.Args) > 0 {
			quoted := make([]string, 0, len(args.Args))
			for _, arg := range args.Args {
				quoted = append(quoted, gdbmi.Quote(arg))
			}
			if _, err := sess.gdb.Command(ctx, "-exec-arguments "+strings.Join(quoted, " ")); err != nil {
				return err
			}
		}
	case "qemu-uefi":
		if _, err := sess.gdb.Command(ctx, "-gdb-set architecture i386:x86-64"); err != nil {
			return err
		}
		if _, err := sess.gdb.Command(ctx, "-file-exec-and-symbols "+gdbmi.Quote(program)); err != nil {
			return err
		}
		sess.setInternalMode(true)
		qemu, err := startQEMUUEFI(ctx, qemuLaunchConfig{Target: target, Program: program, QEMUPath: args.QEMUPath, FirmwareCode: args.FirmwareCode, FirmwareVars: args.FirmwareVars, Memory: args.Memory, GDBPort: args.GDBPort})
		if err != nil {
			sess.setInternalMode(false)
			return err
		}
		sess.qemu = qemu
		sess.configureQEMUTrace(qemu)
		if err := qemu.connectGDB(ctx, sess.gdb); err != nil {
			sess.setInternalMode(false)
			qemu.cleanup()
			return err
		}
	case "qemu-freestanding":
		if _, err := sess.gdb.Command(ctx, "-gdb-set architecture i386:x86-64"); err != nil {
			return err
		}
		sess.setInternalMode(true)
		qemu, err := startQEMUFreestanding(ctx, qemuLaunchConfig{Target: target, Program: program, QEMUPath: args.QEMUPath, Memory: args.Memory, GDBPort: args.GDBPort})
		if err != nil {
			sess.setInternalMode(false)
			return err
		}
		sess.qemu = qemu
		sess.configureQEMUTrace(qemu)
		if _, err := sess.gdb.Command(ctx, "-file-exec-and-symbols "+gdbmi.Quote(qemu.kernel)); err != nil {
			sess.setInternalMode(false)
			qemu.cleanup()
			return err
		}
		if err := qemu.connectGDB(ctx, sess.gdb); err != nil {
			sess.setInternalMode(false)
			qemu.cleanup()
			return err
		}
	}
	sess.state = "configuring"
	return nil
}

func (s *Server) attach(ctx context.Context, raw json.RawMessage) error {
	var args struct {
		ProcessID   int    `json:"processId"`
		Program     string `json:"program"`
		CWD         string `json:"cwd"`
		ProjectRoot string `json:"projectRoot"`
		SourceMap   string `json:"sourceMap"`
		GDBPath     string `json:"gdbPath"`
		Target      string `json:"target"`
		Host        string `json:"host"`
		Port        int    `json:"port"`
		DebugKernel string `json:"debugKernel"`
		AttachMode  string `json:"attachMode"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return err
	}
	if strings.HasPrefix(args.Target, "qemu-") {
		return s.attachQEMU(ctx, args.Target, args.Host, args.Port, args.Program, args.CWD, args.ProjectRoot, args.SourceMap, args.GDBPath, args.DebugKernel, args.AttachMode)
	}
	if args.ProcessID <= 0 {
		return fmt.Errorf("attach requires processId")
	}
	gdbPath := args.GDBPath
	if gdbPath == "" {
		gdbPath = s.opts.GDBPath
	}
	if err := validateGDB(ctx, gdbPath); err != nil {
		return err
	}
	sess := s.session()
	if err := sess.startGDB(ctx, gdbPath); err != nil {
		return err
	}
	sess.mode = "attach"
	sess.attachPID = args.ProcessID
	sess.externalPreRendezvousAttach = false
	if args.Program != "" {
		program, _ := filepath.Abs(args.Program)
		sess.program = program
		if info, err := artifact.InspectHostedELF(program); err == nil {
			sess.debugInfo = info.Introspection
			sess.elfSymbols = info.Symbols
		}
		if args.ProjectRoot != "" {
			project, _ := filepath.Abs(args.ProjectRoot)
			sess.project = project
			if sm, err := sourcemap.Load(sourcemap.Discover(program, args.SourceMap), program, project); err == nil {
				sess.sourceMap = sm
			}
		}
		_, _ = sess.gdb.Command(ctx, "-file-exec-and-symbols "+gdbmi.Quote(program))
	}
	if _, err := sess.gdb.Command(ctx, "-gdb-set mi-async on"); err != nil {
		return err
	}
	if _, err := sess.gdb.Command(ctx, "-target-attach "+strconv.Itoa(args.ProcessID)); err != nil {
		return err
	}
	sess.state = "stopped"
	return nil
}

func (s *Server) attachQEMU(ctx context.Context, target string, host string, port int, program string, cwd string, projectRoot string, sourceMapPath string, gdbPath string, debugKernel string, attachMode string) error {
	if program == "" {
		return fmt.Errorf("qemu attach requires program")
	}
	if port <= 0 {
		return fmt.Errorf("qemu attach requires port")
	}
	if host == "" {
		host = "127.0.0.1"
	}
	program, err := filepath.Abs(program)
	if err != nil {
		return err
	}
	if cwd == "" {
		cwd = filepath.Dir(program)
	}
	cwd, _ = filepath.Abs(cwd)
	project := projectRoot
	if project == "" {
		project = cwd
	}
	project, _ = filepath.Abs(project)
	sm, err := sourcemap.Load(sourcemap.Discover(program, sourceMapPath), program, project)
	if err != nil {
		return err
	}
	gdbPathFinal := gdbPath
	if gdbPathFinal == "" {
		gdbPathFinal = s.opts.GDBPath
	}
	if err := validateGDB(ctx, gdbPathFinal); err != nil {
		return err
	}
	externalPreRendezvous := false
	switch attachMode {
	case "", "already-halted":
	case "pre-rendezvous":
		if target != "qemu-freestanding" {
			return fmt.Errorf("attachMode pre-rendezvous is supported only for qemu-freestanding")
		}
		externalPreRendezvous = true
	default:
		return fmt.Errorf("unsupported qemu attachMode %q", attachMode)
	}
	sess := s.session()
	sess.target = target
	sess.program = program
	sess.cwd = cwd
	sess.project = project
	sess.sourceMap = sm
	sess.internalStop = make(chan gdbmi.Record, 8)
	sess.externalPreRendezvousAttach = externalPreRendezvous
	switch target {
	case "qemu-uefi":
		info, err := artifact.InspectUEFIPE(program)
		if err != nil {
			return err
		}
		if sm.Target != "x86_64-uefi" {
			return fmt.Errorf("qemu-uefi attach requires x86_64-uefi .wblmap, got %s", sm.Target)
		}
		if info.Introspection == nil || info.Rendezvous == nil {
			return fmt.Errorf("qemu-uefi attach requires .wbldbg and .wblrdv metadata")
		}
		sess.debugInfo = info.Introspection
		sess.systemDebug = info.Rendezvous
		sess.systemRaw = info.RendezvousRaw
	case "qemu-freestanding":
		if debugKernel == "" {
			return fmt.Errorf("qemu-freestanding attach requires debugKernel from the freestanding debug loader")
		}
		info, err := artifact.InspectFreestandingELF(program)
		if err != nil {
			return err
		}
		if sm.Target != "x86_64-freestanding" {
			return fmt.Errorf("qemu-freestanding attach requires x86_64-freestanding .wblmap, got %s", sm.Target)
		}
		if info.Introspection == nil || info.Rendezvous == nil {
			return fmt.Errorf("qemu-freestanding attach requires .wbldbg and .wblrdv metadata")
		}
		sess.debugInfo = info.Introspection
		sess.systemDebug = info.Rendezvous
		sess.systemRaw = info.RendezvousRaw
	default:
		return fmt.Errorf("unsupported qemu attach target %q", target)
	}
	if err := sess.startGDB(ctx, gdbPathFinal); err != nil {
		return err
	}
	sess.mode = "attach"
	sess.setInternalMode(true)
	if _, err := sess.gdb.Command(ctx, "-gdb-set mi-async on"); err != nil {
		return err
	}
	if _, err := sess.gdb.Command(ctx, "-environment-cd "+gdbmi.Quote(cwd)); err != nil {
		return err
	}
	if _, err := sess.gdb.Command(ctx, "-gdb-set architecture i386:x86-64"); err != nil {
		return err
	}
	if target == "qemu-uefi" {
		if _, err := sess.gdb.Command(ctx, "-file-exec-and-symbols "+gdbmi.Quote(program)); err != nil {
			return err
		}
	}
	if target == "qemu-freestanding" {
		if _, err := sess.gdb.Command(ctx, "-file-exec-and-symbols "+gdbmi.Quote(debugKernel)); err != nil {
			return err
		}
	}
	sess.qemu = &qemuRuntime{host: host, port: port, owned: false, target: target}
	sess.configureQEMUTrace(sess.qemu)
	if target == "qemu-freestanding" {
		sess.qemu.kernel = debugKernel
		if symbols, err := elfSymbols(debugKernel); err == nil {
			sess.qemu.symbols = symbols
		}
	}
	if err := sess.qemu.connectGDB(ctx, sess.gdb); err != nil {
		sess.setInternalMode(false)
		return err
	}
	sess.state = "configuring"
	return nil
}

func (s *Session) configureQEMUTrace(qemu *qemuRuntime) {
	if qemu == nil || s.server == nil || !s.server.opts.Trace {
		return
	}
	qemu.trace = func(format string, args ...any) {
		s.server.logf(format, args...)
	}
}

func (s *Session) startGDB(ctx context.Context, path string) error {
	if s.gdb != nil {
		return fmt.Errorf("debug session already has a GDB process")
	}
	gdb, err := gdbmi.Start(ctx, path, func(msg string) {
		if s.server.opts.Trace {
			s.server.logf("gdbmi %s", msg)
		}
	})
	if err != nil {
		return err
	}
	s.gdb = gdb
	s.gdbPath = path
	s.internalHandoff = make(chan internalStopFence)
	s.eventLoopDone = make(chan struct{})
	go s.eventLoop()
	return nil
}

func (s *Server) disconnect(ctx context.Context, raw json.RawMessage) error {
	var args struct {
		TerminateDebuggee *bool `json:"terminateDebuggee"`
	}
	_ = json.Unmarshal(raw, &args)
	sess := s.session()
	sess.retireStopEvents()
	if sess.gdb == nil {
		return nil
	}
	if sess.qemu != nil {
		defer func() {
			sess.qemu.cleanup()
			sess.qemu = nil
		}()
	}
	if sess.mode == "attach" && (args.TerminateDebuggee == nil || !*args.TerminateDebuggee) {
		_, _ = sess.gdb.Command(ctx, "-target-detach")
	} else if args.TerminateDebuggee != nil && !*args.TerminateDebuggee {
		_, _ = sess.gdb.Command(ctx, "-target-detach")
	} else {
		_, _ = sess.gdb.Command(ctx, "-exec-abort")
	}
	_ = sess.gdb.Close()
	sess.state = "disconnected"
	return nil
}

func (s *Session) eventLoop() {
	defer func() {
		s.retireStopEvents()
		close(s.eventLoopDone)
	}()
	events := s.gdb.Events()
	for {
		select {
		case fence := <-s.internalHandoff:
			reply := fence.reply
			// The MI fence has completed before this request. All preceding
			// records are processed or in this bounded FIFO prefix. The
			// validated target is still stopped; application resume is later.
			for pending := len(events); pending > 0; pending-- {
				rec, ok := <-events
				if !ok {
					reply <- io.EOF
					return
				}
				s.handleMIEvent(rec)
			}
			s.internalMu.Lock()
			err := s.retireStartupStops()
			if s.stopEventsClosed {
				err = fmt.Errorf("debug session closed during configuration")
			}
			if s.terminated {
				err = fmt.Errorf("target exited during debugger initialization")
			}
			if err == nil && fence.release {
				s.internalMode = false
			}
			s.internalMu.Unlock()
			if err == nil {
				action := "internal-resume-fence"
				if fence.release {
					action = "application-handoff"
				}
				s.traceStopOwnership(action, gdbmi.Record{})
			}
			reply <- err
		case rec, ok := <-events:
			if !ok {
				return
			}
			s.handleMIEvent(rec)
		}
	}
}

func (s *Session) handleMIEvent(rec gdbmi.Record) {
	switch rec.Kind {
	case gdbmi.ExecRecord:
		s.internalMu.Lock()
		defer s.internalMu.Unlock()
		if s.stopEventsClosed || s.terminated {
			return
		}
		switch rec.Class {
		case "running":
			s.state = "running"
			if !s.internalMode {
				_ = s.server.event("continued", map[string]any{"threadId": s.lastThreadOrOne(), "allThreadsContinued": true})
			}
		case "stopped":
			if s.internalMode {
				s.traceStopOwnership("internal-enqueue", rec)
				select {
				case s.internalStop <- rec:
				default:
					// Terminal state must survive even a saturated startup queue.
					if stepStopIsTerminal(rec) {
						s.handleStopped(rec)
					}
				}
			} else {
				s.traceStopOwnership("application-deliver", rec)
				s.handleStopped(rec)
			}
		}
	case gdbmi.Console, gdbmi.Target, gdbmi.Log:
		if rec.Text != "" {
			_ = s.server.event("output", map[string]any{"category": "stdout", "output": rec.Text})
		}
	}
}

// retireStartupStops runs on the event-loop goroutine at the stopped-target
// initialization boundary. These records precede application resume; they must
// never be replayed as fresh application breakpoints. A terminal record fails
// configuration and retains its actual exit semantics.
func (s *Session) retireStartupStops() error {
	var terminal error
	for {
		select {
		case rec := <-s.internalStop:
			s.traceStopOwnership("startup-retire", rec)
			if stepStopIsTerminal(rec) {
				s.handleStopped(rec)
				terminal = fmt.Errorf("target exited during debugger initialization")
			}
		default:
			return terminal
		}
	}
}

func (s *Session) retireStopEvents() {
	s.internalMu.Lock()
	defer s.internalMu.Unlock()
	s.stopEventsClosed = true
	s.drainInternalStops()
	s.traceStopOwnership("session-retire", gdbmi.Record{})
}

type internalStopFence struct {
	reply   chan error
	release bool
}

func (s *Session) finishInternalInitialization(ctx context.Context) error {
	return s.fenceInternalStops(ctx, true)
}

// fenceInternalStops orders both MI channels before a new resume. Merely draining
// internalStop cannot retire an earlier record still waiting in gdb.Events or
// in the event-loop goroutine. Keep acquisition ownership unless release is set.
func (s *Session) fenceInternalStops(ctx context.Context, release bool) error {
	// Command replies and async records use separate channels. A read-only
	// round trip first fences the MI reader; the event loop then reconciles
	// its already-queued startup prefix before changing stop ownership.
	if _, err := s.gdb.Command(ctx, "-thread-info"); err != nil {
		return err
	}
	reply := make(chan error, 1)
	select {
	case s.internalHandoff <- internalStopFence{reply: reply, release: release}:
	case <-s.eventLoopDone:
		return io.EOF
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-reply:
		return err
	case <-s.eventLoopDone:
		return io.EOF
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Session) traceStopOwnership(action string, rec gdbmi.Record) {
	if s.server != nil && s.server.opts.Trace {
		s.server.logf("stop-ownership action=%s queue=%d record=%s", action, len(s.internalStop), rec.Raw)
	}
}

func (s *Session) setInternalMode(v bool) {
	s.internalMu.Lock()
	defer s.internalMu.Unlock()
	s.internalMode = v
}

func (s *Session) isInternalMode() bool {
	s.internalMu.Lock()
	defer s.internalMu.Unlock()
	return s.internalMode
}

func (s *Session) drainInternalStops() {
	for {
		select {
		case <-s.internalStop:
		default:
			return
		}
	}
}

func (s *Session) handleStopped(rec gdbmi.Record) {
	if s.terminated || s.state == "disconnected" {
		return
	}
	reason, _ := rec.Result("reason")
	rs, _ := reason.AsString()
	if strings.HasPrefix(rs, "exited") {
		code := 0
		if v, ok := rec.Result("exit-code"); ok {
			if str, ok := v.AsString(); ok {
				if parsed, err := strconv.ParseInt(str, 0, 32); err == nil {
					code = int(parsed)
				}
			}
		}
		if s.qemu != nil {
			if out := s.qemu.readDebugOutput(); out != "" {
				_ = s.server.event("output", map[string]any{"category": "stdout", "output": out})
			}
		}
		s.terminated = true
		s.state = "terminated"
		_ = s.server.event("exited", map[string]any{"exitCode": code})
		_ = s.server.event("terminated", nil)
		return
	}
	threadID := s.lastThreadOrOne()
	if v, ok := rec.Result("thread-id"); ok {
		if str, ok := v.AsString(); ok && str != "all" {
			if id, err := strconv.Atoi(str); err == nil {
				threadID = id
			}
		}
	}
	s.lastThread = threadID
	s.generation++
	s.frameIDs = map[int]frameRef{}
	s.scopeIDs = map[int]scopeRef{}
	s.nextVarRef = 1000
	s.state = "stopped"
	dapReason := "breakpoint"
	desc := rs
	switch rs {
	case "breakpoint-hit":
		dapReason = "breakpoint"
	case "end-stepping-range", "function-finished":
		dapReason = "step"
	case "signal-received":
		dapReason = "exception"
		if sig, ok := rec.Result("signal-name"); ok {
			if str, ok := sig.AsString(); ok {
				desc = str
				if str == "SIGINT" && s.consumePausePending() {
					dapReason = "pause"
				}
			}
		}
	default:
		if strings.Contains(rs, "signal") {
			dapReason = "exception"
		}
	}
	_ = s.server.event("stopped", map[string]any{"reason": dapReason, "threadId": threadID, "allThreadsStopped": true, "description": desc})
}

func (s *Session) lastThreadOrOne() int {
	if s.lastThread != 0 {
		return s.lastThread
	}
	return 1
}

func (s *Session) configurationDone(ctx context.Context) error {
	if s.gdb == nil {
		return fmt.Errorf("no active GDB session")
	}
	if s.mode == "attach" && !strings.HasPrefix(s.target, "qemu-") {
		return nil
	}
	if strings.HasPrefix(s.target, "qemu-") {
		s.setInternalMode(true)
		if err := s.acquireRendezvous(ctx); err != nil {
			s.setInternalMode(false)
			return err
		}
		if err := s.materializeBreakpoints(ctx, true); err != nil {
			s.setInternalMode(false)
			return err
		}
		if s.stopOnEntry && s.sourceMap != nil {
			if r, ok := s.sourceMap.FirstExecutableRange(); ok {
				addr, err := s.runtimeAddress(r)
				if err != nil {
					s.setInternalMode(false)
					return err
				}
				_, _ = s.gdb.Command(ctx, "-break-insert -t *"+gdbmi.HexAddress(addr))
			}
		}
		if err := s.finishInternalInitialization(ctx); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := s.gdb.Command(ctx, "-exec-continue")
		if s.mode != "attach" {
			s.startQEMUWatcher()
		}
		return err
	}
	if s.stopOnEntry && s.sourceMap != nil {
		if r, ok := s.sourceMap.FirstExecutableRange(); ok {
			addr, err := s.runtimeAddress(r)
			if err != nil {
				return err
			}
			_, _ = s.gdb.Command(ctx, "-break-insert -t *"+gdbmi.HexAddress(addr))
		}
	}
	_, err := s.gdb.Command(ctx, "-exec-run")
	return err
}

func (s *Session) startQEMUWatcher() {
	if s.qemu == nil || s.qemuWatch {
		return
	}
	s.qemuWatch = true
	q := s.qemu
	go func() {
		<-q.waitDone
		err := q.waitErr
		defer func() {
			if q.owned {
				q.cleanup()
			}
		}()
		if s.state != "disconnected" {
			if out := q.readDebugOutput(); out != "" {
				_ = s.server.event("output", map[string]any{"category": "stdout", "output": out})
			}
		}
		if s.terminated || s.state == "disconnected" {
			return
		}
		code := 0
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		}
		s.terminated = true
		s.state = "terminated"
		_ = s.server.event("exited", map[string]any{"exitCode": code})
		_ = s.server.event("terminated", nil)
	}()
}

func (s *Session) setBreakpoints(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Source struct {
			Path string `json:"path"`
		} `json:"source"`
		Breakpoints []struct {
			Line         int    `json:"line"`
			Column       int    `json:"column,omitempty"`
			Condition    string `json:"condition,omitempty"`
			HitCondition string `json:"hitCondition,omitempty"`
			LogMessage   string `json:"logMessage,omitempty"`
		} `json:"breakpoints"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, err
	}
	if s.sourceMap == nil {
		return nil, fmt.Errorf("source breakpoints require a valid .wblmap")
	}
	key := filepath.Clean(args.Source.Path)
	for _, old := range s.breakpoints[key] {
		if old.GDBID != "" {
			_, _ = s.gdb.Command(ctx, "-break-delete "+old.GDBID)
		}
	}
	out := make([]map[string]any, 0, len(args.Breakpoints))
	var stored []debugBreakpoint
	for i, bp := range args.Breakpoints {
		dbp := debugBreakpoint{ID: i + 1, Source: key, Line: bp.Line}
		if bp.Condition != "" || bp.HitCondition != "" || bp.LogMessage != "" {
			dbp.Message = "conditional breakpoints, hit conditions, and logpoints are not supported by wbldbg"
			out = append(out, breakpointBody(dbp))
			stored = append(stored, dbp)
			continue
		}
		ranges := s.sourceMap.LineRanges(key, bp.Line)
		if len(ranges) == 0 {
			dbp.Message = "no executable WBL source range for requested line"
			out = append(out, breakpointBody(dbp))
			stored = append(stored, dbp)
			continue
		}
		r := ranges[0]
		dbp.Range = r
		dbp.Line = r.Line
		if s.mapper == nil || !s.mapper.Active() {
			dbp.Message = "pending until WBL runtime load mapping is available"
			out = append(out, breakpointBody(dbp))
			stored = append(stored, dbp)
			continue
		}
		if err := s.installBreakpoint(ctx, &dbp); err != nil {
			dbp.Message = err.Error()
		}
		out = append(out, breakpointBody(dbp))
		stored = append(stored, dbp)
	}
	s.breakpoints[key] = stored
	return map[string]any{"breakpoints": out}, nil
}

func (s *Session) installBreakpoint(ctx context.Context, bp *debugBreakpoint) error {
	addr, err := s.runtimeAddress(bp.Range)
	if err != nil {
		return err
	}
	command := "-break-insert *" + gdbmi.HexAddress(addr)
	if strings.HasPrefix(s.target, "qemu-") {
		command = "-break-insert -h *" + gdbmi.HexAddress(addr)
	}
	rec, err := s.gdb.Command(ctx, command)
	if err != nil {
		return err
	}
	if val, ok := rec.Result("bkpt"); ok {
		if no, ok := val.FieldString("number"); ok {
			bp.GDBID = no
		}
	}
	bp.Address = addr
	bp.Verified = true
	bp.Message = ""
	return nil
}

func (s *Session) materializeBreakpoints(ctx context.Context, emit bool) error {
	for key, items := range s.breakpoints {
		for i := range items {
			if items[i].Verified || items[i].Range.Size == 0 {
				continue
			}
			if err := s.installBreakpoint(ctx, &items[i]); err != nil {
				items[i].Message = err.Error()
			}
			if emit {
				_ = s.server.event("breakpoint", map[string]any{"reason": "changed", "breakpoint": breakpointBody(items[i])})
			}
		}
		s.breakpoints[key] = items
	}
	return nil
}

func (s *Session) runtimeAddress(r sourcemap.Range) (uint64, error) {
	if s.mapper == nil || !s.mapper.Active() {
		return 0, fmt.Errorf("runtime address mapping is not available")
	}
	return s.mapper.StaticToRuntime(r)
}

func breakpointBody(bp debugBreakpoint) map[string]any {
	out := map[string]any{"id": bp.ID, "verified": bp.Verified, "line": bp.Line}
	if bp.Message != "" {
		out["message"] = bp.Message
	}
	return out
}

func (s *Session) continueExec(ctx context.Context, raw json.RawMessage) (any, error) {
	if _, err := s.gdb.Command(ctx, "-exec-continue"); err != nil {
		return nil, err
	}
	return map[string]any{"allThreadsContinued": true}, nil
}

func (s *Session) pause(ctx context.Context, raw json.RawMessage) error {
	s.pauseMu.Lock()
	s.pausePending = true
	s.pauseMu.Unlock()
	_, err := s.gdb.Command(ctx, "-exec-interrupt --all")
	if err != nil {
		_ = s.consumePausePending()
	}
	return err
}

func (s *Session) consumePausePending() bool {
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	pending := s.pausePending
	s.pausePending = false
	return pending
}

func (s *Session) execSimple(ctx context.Context, command string) error {
	switch command {
	case "-exec-step":
		if !strings.HasPrefix(s.target, "qemu-") {
			break
		}
		return s.sourceStep(ctx, sourceStepIn)
	case "-exec-next":
		if !strings.HasPrefix(s.target, "qemu-") {
			break
		}
		return s.sourceStep(ctx, sourceStepOver)
	case "-exec-finish":
		if !strings.HasPrefix(s.target, "qemu-") {
			break
		}
		return s.sourceStep(ctx, sourceStepOut)
	}
	_, err := s.gdb.Command(ctx, command)
	return err
}

func (s *Session) threads(ctx context.Context) (any, error) {
	rec, err := s.gdb.Command(ctx, "-thread-info")
	if err != nil {
		return nil, err
	}
	var threads []map[string]any
	if val, ok := rec.Result("threads"); ok {
		for _, item := range val.Elements() {
			id := 1
			name := "Thread 1"
			if str, ok := item.FieldString("id"); ok {
				if n, err := strconv.Atoi(str); err == nil {
					id = n
				}
			}
			if str, ok := item.FieldString("target-id"); ok && str != "" {
				name = str
			}
			threads = append(threads, map[string]any{"id": id, "name": name})
		}
	}
	if len(threads) == 0 {
		threads = append(threads, map[string]any{"id": s.lastThreadOrOne(), "name": "Thread 1"})
	}
	return map[string]any{"threads": threads}, nil
}

func (s *Session) stackTrace(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		ThreadID   int `json:"threadId"`
		StartFrame int `json:"startFrame"`
		Levels     int `json:"levels"`
	}
	_ = json.Unmarshal(raw, &args)
	if args.ThreadID != 0 {
		_, _ = s.gdb.Command(ctx, "-thread-select "+strconv.Itoa(args.ThreadID))
	}
	rec, err := s.gdbCommandStopped(ctx, "-stack-list-frames")
	if err != nil {
		return nil, err
	}
	frames := make([]map[string]any, 0)
	if stack, ok := rec.Result("stack"); ok {
		for _, item := range stack.Elements() {
			fv := item
			if one, ok := item.Field("frame"); ok {
				fv = one
			}
			level := 0
			if str, ok := fv.FieldString("level"); ok {
				level, _ = strconv.Atoi(str)
			}
			if level < args.StartFrame {
				continue
			}
			if args.Levels > 0 && len(frames) >= args.Levels {
				continue
			}
			id := s.frameID(args.ThreadID, level)
			name, _ := fv.FieldString("func")
			if name == "" {
				name = "<unknown>"
			}
			frame := map[string]any{"id": id, "name": name, "line": 0, "column": 0}
			if addrText, ok := fv.FieldString("addr"); ok {
				if addr, err := strconv.ParseUint(addrText, 0, 64); err == nil {
					frame["instructionPointerReference"] = gdbmi.HexAddress(addr)
					if s.mapper != nil && s.mapper.Active() {
						if r, ok := s.mapper.RuntimeToSource(addr); ok {
							frame["name"] = r.CallKind + "." + r.Function
							frame["line"] = r.Line
							frame["column"] = max(1, r.Column)
							frame["source"] = map[string]any{"path": s.sourceMap.SourcePathForRange(r), "name": filepath.Base(s.sourceMap.SourcePathForRange(r))}
						}
					}
				}
			}
			if _, ok := frame["source"]; !ok {
				if fullname, ok := fv.FieldString("fullname"); ok {
					frame["source"] = map[string]any{"path": fullname, "name": filepath.Base(fullname)}
				} else if file, ok := fv.FieldString("file"); ok {
					frame["source"] = map[string]any{"path": file, "name": filepath.Base(file)}
				}
				if line, ok := fv.FieldString("line"); ok {
					if n, err := strconv.Atoi(line); err == nil {
						frame["line"] = n
					}
				}
			}
			frames = append(frames, frame)
		}
	}
	if args.StartFrame == 0 {
		remaining := 0
		if args.Levels > 0 {
			remaining = args.Levels - len(frames)
			if remaining < 0 {
				remaining = 0
			}
		}
		if args.Levels == 0 || remaining > 0 {
			frames = append(frames, s.syntheticWBLCallerFrames(ctx, args.ThreadID, len(frames), remaining)...)
		}
	}
	return map[string]any{"stackFrames": frames, "totalFrames": len(frames)}, nil
}

func (s *Session) gdbCommandStopped(ctx context.Context, command string) (gdbmi.Record, error) {
	var last error
	for i := 0; i < 10; i++ {
		rec, err := s.gdb.Command(ctx, command)
		if err == nil {
			return rec, nil
		}
		last = err
		if !strings.Contains(err.Error(), "Selected thread is running") {
			return rec, err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return gdbmi.Record{}, last
}

func (s *Session) frameID(thread, level int) int {
	if thread == 0 {
		thread = s.lastThreadOrOne()
	}
	return s.frameIDFor(frameRef{Generation: s.generation, ThreadID: thread, Level: level})
}

func (s *Session) frameIDFor(ref frameRef) int {
	if ref.ThreadID == 0 {
		ref.ThreadID = s.lastThreadOrOne()
	}
	if ref.Generation == 0 {
		ref.Generation = s.generation
	}
	id := s.generation*100000 + ref.ThreadID*1000 + ref.Level + 1
	for {
		if _, exists := s.frameIDs[id]; !exists {
			break
		}
		id++
	}
	s.frameIDs[id] = ref
	return id
}

func (s *Session) scopes(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		FrameID int `json:"frameId"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, err
	}
	frame, ok := s.frameIDs[args.FrameID]
	if !ok || frame.Generation != s.generation {
		return nil, fmt.Errorf("stale or unknown frameId")
	}
	scopes, err := s.wblScopes(ctx, frame)
	if err != nil {
		return nil, err
	}
	id := s.newScope(scopeRef{Generation: s.generation, Kind: "registers", ThreadID: frame.ThreadID, FrameLevel: frame.Level})
	scopes = append(scopes, map[string]any{"name": "CPU Registers", "variablesReference": id, "expensive": false})
	return map[string]any{"scopes": scopes}, nil
}

func (s *Session) newScope(ref scopeRef) int {
	s.nextVarRef++
	id := s.nextVarRef
	s.scopeIDs[id] = ref
	return id
}

func (s *Session) variables(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		VariablesReference int `json:"variablesReference"`
		Start              int `json:"start,omitempty"`
		Count              int `json:"count,omitempty"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, err
	}
	ref, ok := s.scopeIDs[args.VariablesReference]
	if !ok || ref.Generation != s.generation {
		return nil, fmt.Errorf("stale or unknown variablesReference")
	}
	if ref.Kind != "registers" {
		vars, err := s.wblVariables(ctx, ref)
		if err != nil {
			return nil, err
		}
		return map[string]any{"variables": paginateVariables(vars, args.Start, args.Count)}, nil
	}
	vars, err := s.registerVariables(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{"variables": paginateVariables(vars, args.Start, args.Count)}, nil
}

func paginateVariables(vars []map[string]any, start int, count int) []map[string]any {
	if vars == nil {
		vars = []map[string]any{}
	}
	if start < 0 {
		start = 0
	}
	if start >= len(vars) {
		return []map[string]any{}
	}
	end := len(vars)
	if count > 0 && start+count < end {
		end = start + count
	}
	return vars[start:end]
}

func (s *Session) registerVariables(ctx context.Context) ([]map[string]any, error) {
	namesRec, err := s.gdb.Command(ctx, "-data-list-register-names")
	if err != nil {
		return nil, err
	}
	valuesRec, err := s.gdb.Command(ctx, "-data-list-register-values x")
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	if val, ok := namesRec.Result("register-names"); ok {
		for i, item := range val.Elements() {
			if name, ok := item.AsString(); ok && name != "" {
				names[strconv.Itoa(i)] = name
			}
		}
	}
	values := map[string]string{}
	if val, ok := valuesRec.Result("register-values"); ok {
		for _, item := range val.Elements() {
			no, _ := item.FieldString("number")
			value, _ := item.FieldString("value")
			if no != "" {
				values[no] = value
			}
		}
	}
	order := make([]int, 0, len(names))
	for no := range names {
		n, _ := strconv.Atoi(no)
		order = append(order, n)
	}
	sort.Ints(order)
	out := make([]map[string]any, 0, len(order))
	for _, n := range order {
		no := strconv.Itoa(n)
		name := names[no]
		value := values[no]
		item := map[string]any{"name": name, "value": value, "variablesReference": 0}
		if parseHexAddress(value) != 0 {
			item["memoryReference"] = value
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *Session) readMemory(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		MemoryReference string `json:"memoryReference"`
		Offset          int64  `json:"offset"`
		Count           int    `json:"count"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, err
	}
	if args.Count < 0 || args.Count > 1024*1024 {
		return nil, fmt.Errorf("memory read count exceeds 1 MiB limit")
	}
	if strings.HasPrefix(args.MemoryReference, "wblvar:") {
		return s.readWBLMemory(ctx, args.MemoryReference, args.Offset, args.Count)
	}
	addr, err := parseAddress(args.MemoryReference)
	if err != nil {
		return nil, err
	}
	if args.Offset < 0 {
		addr -= uint64(-args.Offset)
	} else {
		addr += uint64(args.Offset)
	}
	rawBytes, err := s.readRawMemory(ctx, addr, args.Count)
	if err != nil {
		return nil, err
	}
	return map[string]any{"address": gdbmi.HexAddress(addr), "data": base64.StdEncoding.EncodeToString(rawBytes), "unreadableBytes": max(0, args.Count-len(rawBytes))}, nil
}

func (s *Session) evaluate(ctx context.Context, raw json.RawMessage) (any, error) {
	var args struct {
		Expression string `json:"expression"`
		FrameID    int    `json:"frameId,omitempty"`
		Context    string `json:"context,omitempty"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, err
	}
	expr := strings.TrimSpace(args.Expression)
	if expr == "" {
		return nil, fmt.Errorf("empty evaluate expression")
	}
	if addr, err := parseAddress(expr); err == nil {
		return map[string]any{"result": gdbmi.HexAddress(addr), "variablesReference": 0, "memoryReference": gdbmi.HexAddress(addr)}, nil
	}
	if strings.HasPrefix(expr, "$") {
		reg := strings.TrimPrefix(expr, "$")
		if !registerNameRE.MatchString(reg) {
			return nil, fmt.Errorf("unsafe evaluate expression rejected")
		}
		return s.evaluateRegister(ctx, reg)
	}
	if !symbolEvaluateRE.MatchString(expr) {
		return nil, fmt.Errorf("unsafe evaluate expression rejected")
	}
	if out, ok, err := s.evaluateWBL(ctx, expr, args.FrameID); ok || err != nil {
		return out, err
	}
	reg := strings.TrimPrefix(expr, "$")
	if !registerNameRE.MatchString(reg) {
		return nil, fmt.Errorf("unsafe evaluate expression rejected")
	}
	return s.evaluateRegister(ctx, reg)
}

func (s *Session) evaluateRegister(ctx context.Context, reg string) (any, error) {
	rec, err := s.gdb.Command(ctx, "-data-evaluate-expression $"+reg)
	if err != nil {
		return nil, err
	}
	result := ""
	if val, ok := rec.Result("value"); ok {
		result, _ = val.AsString()
	}
	out := map[string]any{"result": result, "variablesReference": 0}
	if parseHexAddress(result) != 0 {
		out["memoryReference"] = result
	}
	return out, nil
}

var registerNameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*$`)
var symbolEvaluateRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)

func parseAddress(s string) (uint64, error) {
	if !strings.HasPrefix(strings.TrimSpace(s), "0x") {
		return 0, fmt.Errorf("expected hexadecimal memory reference")
	}
	return strconv.ParseUint(strings.TrimSpace(s), 0, 64)
}

func parseHexAddress(s string) uint64 {
	if !strings.HasPrefix(strings.TrimSpace(s), "0x") {
		return 0
	}
	v, _ := strconv.ParseUint(strings.TrimSpace(s), 0, 64)
	return v
}

func validateGDB(ctx context.Context, path string) error {
	if path == "" {
		path = "gdb"
	}
	cmd := exec.CommandContext(ctx, path, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("run gdb --version: %w", err)
	}
	if !strings.Contains(string(out), "GNU gdb") {
		return fmt.Errorf("executable is not GNU gdb")
	}
	return nil
}

func (s *Server) respond(req Request, success bool, message string, body any) error {
	resp := Response{Seq: s.next(), Type: "response", RequestSeq: req.Seq, Success: success, Command: req.Command, Message: message, Body: body}
	raw, err := Encode(resp)
	if err != nil {
		return err
	}
	s.outMu.Lock()
	defer s.outMu.Unlock()
	return WriteMessage(s.out, raw)
}

func (s *Server) event(name string, body any) error {
	ev := Event{Seq: s.next(), Type: "event", Event: name, Body: body}
	raw, err := Encode(ev)
	if err != nil {
		return err
	}
	s.outMu.Lock()
	defer s.outMu.Unlock()
	return WriteMessage(s.out, raw)
}

func (s *Server) next() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	seq := s.nextSeq
	s.nextSeq++
	return seq
}

func (s *Server) logf(format string, args ...any) {
	if s.errOut != nil {
		fmt.Fprintf(s.errOut, format+"\n", args...)
	}
	if s.opts.LogFile != "" {
		f, err := os.OpenFile(s.opts.LogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err == nil {
			defer f.Close()
			fmt.Fprintf(f, format+"\n", args...)
		}
	}
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func WithTimeout(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, 30*time.Second)
}
