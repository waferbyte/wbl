package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	wbltooling "waferbyte/wbl/compiler-v3/tooling"

	"waferbyte/sdk/developer-tools/wblls/position"
	"waferbyte/sdk/developer-tools/wblls/protocol"
	"waferbyte/sdk/developer-tools/wblls/toolchain"
)

const (
	Version         = "0.6.0"
	diagnosticDelay = 150 * time.Millisecond
)

type Options struct {
	CompilerPath string
	Trace        bool
	Log          io.Writer
}

type Server struct {
	options Options
	log     io.Writer

	reader  *bufio.Reader
	writer  io.Writer
	writeMu sync.Mutex

	stateMu     sync.Mutex
	initialized bool
	shutdown    bool
	exiting     bool
	workspace   []string
	toolchain   toolchain.Info

	docs       map[string]*Document
	revisions  map[string]int64
	cache      map[string]*analysisSnapshot
	timers     map[string]*time.Timer
	diagCancel map[string]context.CancelFunc

	analysisMu sync.Mutex

	cancelMu sync.Mutex
	cancels  map[string]context.CancelFunc
}

type Document struct {
	URI     string
	Path    string
	Version int
	Text    []byte
	Index   *position.Index
}

type analysisSnapshot struct {
	Key         string
	Fingerprint string
	Analysis    *wbltooling.Analysis
	Sources     map[string][]byte
	Indexes     map[string]*position.Index
}

func New(options Options) *Server {
	if options.Log == nil {
		options.Log = io.Discard
	}
	return &Server{
		options:    options,
		log:        options.Log,
		docs:       map[string]*Document{},
		revisions:  map[string]int64{},
		cache:      map[string]*analysisSnapshot{},
		timers:     map[string]*time.Timer{},
		diagCancel: map[string]context.CancelFunc{},
		cancels:    map[string]context.CancelFunc{},
	}
}

func (s *Server) Run(in io.Reader, out io.Writer) error {
	s.reader = bufio.NewReader(in)
	s.writer = out
	for {
		body, err := protocol.ReadMessage(s.reader, protocol.DefaultMaxMessageSize)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		msg, err := protocol.DecodeIncoming(body)
		if err != nil {
			raw, _ := protocol.MarshalError(nil, protocol.CodeParseError, err.Error(), nil)
			_ = s.write(raw)
			continue
		}
		if msg.ID != nil {
			ctx, cancel := context.WithCancel(context.Background())
			s.cancelMu.Lock()
			s.cancels[msg.ID.Key()] = cancel
			s.cancelMu.Unlock()
			go s.handleRequest(ctx, msg)
		} else {
			s.handleNotification(msg)
		}
		s.stateMu.Lock()
		exiting := s.exiting
		s.stateMu.Unlock()
		if exiting {
			return nil
		}
	}
}

func (s *Server) handleRequest(ctx context.Context, msg protocol.IncomingMessage) {
	defer func() {
		if recovered := recover(); recovered != nil {
			s.logf("panic handling %s: %v", msg.Method, recovered)
			raw, _ := protocol.MarshalError(msg.ID, protocol.CodeInternalError, "internal server error", nil)
			_ = s.write(raw)
		}
		s.cancelMu.Lock()
		delete(s.cancels, msg.ID.Key())
		s.cancelMu.Unlock()
	}()
	if msg.Method != "initialize" && msg.Method != "shutdown" {
		s.stateMu.Lock()
		ready := s.initialized && !s.shutdown
		s.stateMu.Unlock()
		if !ready {
			s.respondError(msg.ID, protocol.CodeInvalidRequest, "server is not initialized", nil)
			return
		}
	}
	var result any
	var err error
	switch msg.Method {
	case "initialize":
		result, err = s.initialize(ctx, msg.Params)
	case "shutdown":
		result = nil
		s.stateMu.Lock()
		s.shutdown = true
		s.stateMu.Unlock()
	case "wbl/radixPlan":
		result, err = s.radixPlan(ctx, msg.Params)
	case "textDocument/hover":
		result, err = s.hover(ctx, msg.Params)
	case "textDocument/definition":
		result, err = s.definition(ctx, msg.Params)
	case "textDocument/references":
		result, err = s.references(ctx, msg.Params)
	case "textDocument/documentSymbol":
		result, err = s.documentSymbols(ctx, msg.Params)
	case "workspace/symbol":
		result, err = s.workspaceSymbols(ctx, msg.Params)
	case "textDocument/completion":
		result, err = s.completion(ctx, msg.Params)
	case "textDocument/signatureHelp":
		result, err = s.signatureHelp(ctx, msg.Params)
	case "textDocument/semanticTokens/full":
		result, err = s.semanticTokens(ctx, msg.Params)
	default:
		s.respondError(msg.ID, protocol.CodeMethodNotFound, "method not found", nil)
		return
	}
	if err != nil {
		if ctx.Err() != nil {
			s.respondError(msg.ID, protocol.CodeRequestCanceled, "request canceled", nil)
			return
		}
		s.respondError(msg.ID, protocol.CodeInternalError, err.Error(), nil)
		return
	}
	if ctx.Err() != nil {
		s.respondError(msg.ID, protocol.CodeRequestCanceled, "request canceled", nil)
		return
	}
	raw, err := protocol.MarshalResult(msg.ID, result)
	if err != nil {
		s.respondError(msg.ID, protocol.CodeInternalError, err.Error(), nil)
		return
	}
	_ = s.write(raw)
}

func (s *Server) handleNotification(msg protocol.IncomingMessage) {
	defer func() {
		if recovered := recover(); recovered != nil {
			s.logf("panic handling notification %s: %v", msg.Method, recovered)
		}
	}()
	switch msg.Method {
	case "initialized":
		return
	case "$/cancelRequest":
		var params struct {
			ID json.RawMessage `json:"id"`
		}
		if json.Unmarshal(msg.Params, &params) == nil {
			if id, err := protocol.NewID(params.ID); err == nil && id != nil {
				s.cancelMu.Lock()
				cancel := s.cancels[id.Key()]
				s.cancelMu.Unlock()
				if cancel != nil {
					cancel()
				}
			}
		}
	case "exit":
		s.stateMu.Lock()
		s.exiting = true
		s.stateMu.Unlock()
	case "textDocument/didOpen":
		s.didOpen(msg.Params)
	case "textDocument/didChange":
		s.didChange(msg.Params)
	case "textDocument/didSave":
		s.didSave(msg.Params)
	case "textDocument/didClose":
		s.didClose(msg.Params)
	case "workspace/didChangeWatchedFiles":
		s.didChangeWatchedFiles(msg.Params)
	case "workspace/didChangeWorkspaceFolders":
		s.didChangeWorkspaceFolders(msg.Params)
	default:
		if s.options.Trace {
			s.logf("ignored notification %s", msg.Method)
		}
	}
}

func (s *Server) initialize(ctx context.Context, raw json.RawMessage) (any, error) {
	var params initializeParams
	_ = json.Unmarshal(raw, &params)
	workspaces := workspacePaths(params)
	var initCompiler string
	if params.InitializationOptions.CompilerPath != "" {
		initCompiler = params.InitializationOptions.CompilerPath
	}
	info, err := toolchain.Discover(ctx, toolchain.Options{CompilerPath: s.options.CompilerPath, InitPath: initCompiler})
	if err != nil {
		return nil, err
	}
	s.stateMu.Lock()
	s.initialized = true
	s.workspace = workspaces
	s.toolchain = info
	s.stateMu.Unlock()
	return initializeResult(), nil
}

type initializeParams struct {
	RootURI          string `json:"rootUri"`
	RootPath         string `json:"rootPath"`
	WorkspaceFolders []struct {
		URI string `json:"uri"`
	} `json:"workspaceFolders"`
	InitializationOptions struct {
		Schema       string `json:"schema"`
		CompilerPath string `json:"compilerPath"`
		Trace        bool   `json:"trace"`
	} `json:"initializationOptions"`
}

func workspacePaths(params initializeParams) []string {
	var out []string
	for _, folder := range params.WorkspaceFolders {
		if path, err := pathFromURI(folder.URI); err == nil {
			out = append(out, filepath.Clean(path))
		}
	}
	if len(out) == 0 && params.RootURI != "" {
		if path, err := pathFromURI(params.RootURI); err == nil {
			out = append(out, filepath.Clean(path))
		}
	}
	if len(out) == 0 && params.RootPath != "" {
		if abs, err := filepath.Abs(params.RootPath); err == nil {
			out = append(out, filepath.Clean(abs))
		}
	}
	sort.Strings(out)
	return out
}

func initializeResult() any {
	tokenTypes := []string{"namespace", "type", "class", "enum", "interface", "struct", "typeParameter", "parameter", "variable", "property", "enumMember", "event", "function", "method", "macro", "keyword", "modifier", "comment", "string", "number", "regexp", "operator", "decorator", "wblHardware"}
	tokenModifiers := []string{"declaration", "definition", "readonly", "static", "deprecated", "abstract", "async", "modification", "documentation", "defaultLibrary", "hidden", "environment"}
	return map[string]any{
		"serverInfo": map[string]any{"name": "wblls", "version": Version},
		"capabilities": map[string]any{
			"positionEncoding":        "utf-16",
			"experimental":            map[string]any{"radixInput": map[string]any{"method": "wbl/radixPlan", "schema": 1, "maxMagnitude": "18446744073709551615"}},
			"textDocumentSync":        map[string]any{"openClose": true, "change": 2, "save": map[string]any{"includeText": true}},
			"hoverProvider":           true,
			"definitionProvider":      true,
			"referencesProvider":      true,
			"documentSymbolProvider":  true,
			"workspaceSymbolProvider": true,
			"completionProvider":      map[string]any{"triggerCharacters": []string{"."}},
			"signatureHelpProvider":   map[string]any{"triggerCharacters": []string{","}},
			"semanticTokensProvider": map[string]any{
				"legend": map[string]any{"tokenTypes": tokenTypes, "tokenModifiers": tokenModifiers},
				"full":   true,
			},
			"workspace": map[string]any{"workspaceFolders": map[string]any{"supported": true, "changeNotifications": true}},
		},
	}
}

func (s *Server) write(payload []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return protocol.WriteMessage(s.writer, payload)
}

func (s *Server) respondError(id *protocol.ID, code int, message string, data any) {
	raw, _ := protocol.MarshalError(id, code, message, data)
	_ = s.write(raw)
}

func (s *Server) logf(format string, args ...any) {
	if s.log == nil {
		return
	}
	fmt.Fprintf(s.log, format+"\n", args...)
}

func pathFromURI(uri string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", err
	}
	if u.Scheme != "file" {
		return "", fmt.Errorf("unsupported URI scheme %q", u.Scheme)
	}
	if u.Host != "" && u.Host != "localhost" {
		return "", fmt.Errorf("unsupported file URI host %q", u.Host)
	}
	path, err := url.PathUnescape(u.Path)
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", fmt.Errorf("empty file URI path")
	}
	return filepath.Clean(path), nil
}

func uriFromPath(path string) string {
	abs, err := filepath.Abs(path)
	if err == nil {
		path = abs
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	return u.String()
}

func versionString(version int) string {
	return strconv.Itoa(version)
}

func sameBytes(path string, text []byte) bool {
	raw, err := os.ReadFile(path)
	return err == nil && bytes.Equal(raw, text)
}
