package gdbmi

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Process struct {
	cmd    *exec.Cmd
	stdin  *os.File
	stdout *os.File
	stderr *os.File

	nextToken int64
	writeMu   sync.Mutex
	pendingMu sync.Mutex
	pending   map[int]chan Record
	events    chan Record
	trace     func(string)

	readers   sync.WaitGroup
	stop      chan struct{}
	stopOnce  sync.Once
	exited    chan struct{}
	done      chan struct{}
	errMu     sync.Mutex
	waitErr   error
	readErr   error
	closeOnce sync.Once
	closeErr  error
}

func Start(ctx context.Context, path string, trace func(string)) (*Process, error) {
	if path == "" {
		path = "gdb"
	}
	cmd := exec.CommandContext(ctx, path, "--interpreter=mi2", "--quiet")
	// Own the parent pipe ends: Cmd.Wait must not close them while a reader
	// is still delivering records. Only the readers/shutdown retire these ends.
	var pipes []*os.File
	pipe := func() (*os.File, *os.File, error) {
		r, w, err := os.Pipe()
		if err == nil {
			pipes = append(pipes, r, w)
		}
		return r, w, err
	}
	closePipes := func() {
		for _, f := range pipes {
			_ = f.Close()
		}
	}
	input, stdin, err := pipe()
	if err != nil {
		return nil, err
	}
	stdout, output, err := pipe()
	if err != nil {
		closePipes()
		return nil, err
	}
	stderr, errorOutput, err := pipe()
	if err != nil {
		closePipes()
		return nil, err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, output, errorOutput
	p := &Process{
		cmd: cmd, stdin: stdin, stdout: stdout, stderr: stderr,
		pending: map[int]chan Record{}, events: make(chan Record, 256),
		stop: make(chan struct{}), exited: make(chan struct{}), done: make(chan struct{}), trace: trace,
	}
	if err := cmd.Start(); err != nil {
		closePipes()
		return nil, err
	}
	_ = input.Close()
	_ = output.Close()
	_ = errorOutput.Close()
	p.readers.Add(2) // No producers may be added after launch.
	go p.readLoop()
	go p.stderrLoop()
	go func() {
		err := cmd.Wait() // The only process-reaping owner.
		p.errMu.Lock()
		p.waitErr = err
		p.errMu.Unlock()
		_ = p.stdin.Close() // Also releases a command blocked writing to a dead child.
		close(p.exited)
		if p.stopping() {
			p.closeReadPipes()
		}
		// Natural EOF drains records; explicit cancellation releases backpressure.
		p.readers.Wait()
		p.retireProducers()
		p.pendingMu.Lock()
		p.pending = nil
		p.pendingMu.Unlock()
		close(p.events) // Every possible sender has now finished.
		close(p.done)
	}()
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				p.Kill()
			case <-p.done:
			}
		}()
	}
	return p, nil
}

func (p *Process) Command(ctx context.Context, command string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	token := int(atomic.AddInt64(&p.nextToken, 1))
	reply := make(chan Record, 1)
	p.pendingMu.Lock()
	if p.stopping() {
		p.pendingMu.Unlock()
		return Record{}, p.terminalError()
	}
	p.pending[token] = reply
	p.pendingMu.Unlock()
	defer p.removePending(token)

	line := strconv.Itoa(token) + command + "\n"
	if p.trace != nil {
		p.trace("-> " + strings.TrimSpace(line))
	}
	p.writeMu.Lock()
	var err error
	if p.stopping() {
		err = p.terminalError()
	} else {
		_, err = io.WriteString(p.stdin, line)
	}
	p.writeMu.Unlock()
	if err != nil {
		return Record{}, err
	}

	var rec Record
	select {
	case rec = <-reply:
	case <-ctx.Done():
		return Record{}, ctx.Err()
	case <-p.stop:
		// A result followed immediately by process exit still belongs to its
		// request. Prefer a reply already delivered before stream retirement.
		select {
		case rec = <-reply:
		default:
			return Record{}, p.terminalError()
		}
	}
	if rec.Class == "error" {
		if msg, ok := rec.Result("msg"); ok {
			if s, ok := msg.AsString(); ok {
				return rec, fmt.Errorf("gdb: %s", s)
			}
		}
		return rec, fmt.Errorf("gdb command failed: %s", rec.Raw)
	}
	return rec, nil
}

func (p *Process) Events() <-chan Record { return p.events }

func (p *Process) stopping() bool {
	select {
	case <-p.stop:
		return true
	default:
		return false
	}
}

// Explicit cancellation may retire in-flight output. Buffered events remain
// readable. Stop releases blocked sends; readers drain/discard during graceful
// exit so the child can still write its final response. Kill/reap releases reads.
func (p *Process) retireProducers() {
	p.stopOnce.Do(func() {
		close(p.stop)
	})
}

func (p *Process) closeReadPipes() {
	_ = p.stdout.Close()
	_ = p.stderr.Close()
}

func (p *Process) terminalError() error {
	p.errMu.Lock()
	defer p.errMu.Unlock()
	if p.readErr != nil {
		return p.readErr
	}
	select {
	case <-p.exited:
		if p.waitErr != nil {
			return p.waitErr
		}
		return io.EOF
	default:
		return io.ErrClosedPipe
	}
}

func (p *Process) Close() error {
	p.closeOnce.Do(func() {
		p.retireProducers()
		deadline := time.Now().Add(2 * time.Second)
		var shutdownErr error
		select {
		case <-p.exited:
		default:
			// Set the deadline before taking writeMu: another command may be
			// blocked in Write. No writer clears this shutdown-only deadline.
			if err := p.stdin.SetWriteDeadline(deadline); err != nil {
				if !errors.Is(err, os.ErrClosed) {
					shutdownErr = err
				}
				p.Kill()
			} else {
				p.writeMu.Lock()
				token := atomic.AddInt64(&p.nextToken, 1)
				_, err := fmt.Fprintf(p.stdin, "%d-gdb-exit\n", token)
				p.writeMu.Unlock()
				if err != nil {
					p.Kill()
				}
			}
		}
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-p.exited:
		case <-timer.C:
			shutdownErr = context.DeadlineExceeded
			p.Kill()
		}
		timer.Stop()
		p.closeReadPipes()
		<-p.done // Readers were canceled above; the sole waiter also reaps.
		p.errMu.Lock()
		defer p.errMu.Unlock()
		switch {
		case p.readErr != nil:
			p.closeErr = p.readErr
		case p.waitErr != nil:
			p.closeErr = p.waitErr
		default:
			p.closeErr = shutdownErr
		}
	})
	return p.closeErr
}

func (p *Process) Kill() {
	p.retireProducers()
	p.closeReadPipes()
	_ = p.stdin.Close()
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
}

func (p *Process) Interrupt() error {
	if p.cmd.Process == nil {
		return nil
	}
	return p.cmd.Process.Signal(os.Interrupt)
}

func (p *Process) removePending(token int) {
	p.pendingMu.Lock()
	delete(p.pending, token)
	p.pendingMu.Unlock()
}

func (p *Process) emit(rec Record) {
	if p.stopping() {
		return
	}
	select {
	case p.events <- rec:
	case <-p.stop:
	}
}

func (p *Process) readerError(stream string, err error) {
	if err == nil || p.stopping() {
		return
	}
	p.errMu.Lock()
	if p.readErr == nil {
		p.readErr = fmt.Errorf("gdb %s: %w", stream, err)
	}
	p.errMu.Unlock()
	p.Kill() // Does not wait for this reader itself.
}

func (p *Process) readLoop() {
	defer p.readers.Done()
	defer p.stdout.Close()
	scanner := bufio.NewScanner(p.stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || line == "(gdb) " || line == "(gdb)" {
			continue
		}
		rec, err := ParseRecord(line)
		if err != nil {
			rec = Record{Kind: Log, Text: err.Error(), Raw: line}
		}
		if p.trace != nil {
			p.trace("<- " + line)
		}
		if rec.Kind == ResultRecord && rec.Token != 0 {
			p.pendingMu.Lock()
			ch := p.pending[rec.Token]
			delete(p.pending, rec.Token)
			p.pendingMu.Unlock()
			if ch != nil {
				ch <- rec
				continue
			}
		}
		p.emit(rec)
	}
	p.readerError("stdout", scanner.Err())
}

func (p *Process) stderrLoop() {
	defer p.readers.Done()
	defer p.stderr.Close()
	scanner := bufio.NewScanner(p.stderr)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		text := scanner.Text()
		p.emit(Record{Kind: Log, Text: text, Raw: text})
	}
	p.readerError("stderr", scanner.Err())
}
