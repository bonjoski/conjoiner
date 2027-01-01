package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// HTTPTransportServer exposes a hardened loopback-only HTTP/SSE MCP listener backed by a JSON-RPC line handler.
type HTTPTransportServer struct {
	cfg        LoopbackHTTPConfig
	guard      *LoopbackHTTPGuard
	handler    http.Handler
	rpcHandler func(ctx context.Context, rawLine []byte) ([]byte, error)
	mu         sync.Mutex
	started    bool
	closed     bool
	listener   net.Listener
	httpServer *http.Server
	actualAddr string
	done       chan struct{}
	doneOnce   sync.Once
	wg         sync.WaitGroup
	errCh      chan error
}

// NewHTTPTransportServer builds a fail-closed loopback HTTP/SSE MCP server.
// Routes:
//   - GET  /sse      -> Server-Sent Events stream advertising /message?sessionId=...
//   - POST /message  -> JSON-RPC 2.0 request handler
//   - POST /mcp      -> Streamable HTTP JSON-RPC 2.0 request handler
//   - *    /register -> 403 Forbidden by default (unauthenticated DCR disabled)
func NewHTTPTransportServer(cfg LoopbackHTTPConfig, rpcHandler func(ctx context.Context, rawLine []byte) ([]byte, error)) (*HTTPTransportServer, error) {
	bindAddr, err := ValidateLoopbackBindAddr(cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	cfg.ListenAddr = bindAddr

	// Pin non-zero configured ListenAddr immediately so Handler() enforces exact port even before Start().
	if cfg.BoundHost == "" && len(cfg.AllowedHosts) == 0 {
		if _, portStr, splitErr := net.SplitHostPort(bindAddr); splitErr == nil && portStr != "0" {
			cfg.BoundHost = bindAddr
		}
	}

	guard, err := NewLoopbackHTTPGuard(cfg)
	if err != nil {
		return nil, err
	}

	s := &HTTPTransportServer{
		cfg:        cfg,
		guard:      guard,
		rpcHandler: rpcHandler,
		done:       make(chan struct{}),
		errCh:      make(chan error, 1),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/sse", s.handleSSE)
	mux.HandleFunc("/message", s.handleJSONRPC)
	mux.HandleFunc("/mcp", s.handleJSONRPC)

	s.handler = guard.Middleware(mux)
	s.httpServer = &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	s.httpServer.RegisterOnShutdown(func() {
		s.doneOnce.Do(func() { close(s.done) })
	})
	return s, nil
}

// Handler returns the guarded http.Handler for in-process or httptest verification.
func (s *HTTPTransportServer) Handler() http.Handler {
	return s.handler
}

// Guard returns the underlying LoopbackHTTPGuard.
func (s *HTTPTransportServer) Guard() *LoopbackHTTPGuard {
	return s.guard
}

// Errors returns a buffered channel receiving any unexpected Serve error.
func (s *HTTPTransportServer) Errors() <-chan error {
	return s.errCh
}

// Start binds strictly to loopback and begins serving HTTP/SSE MCP requests.
func (s *HTTPTransportServer) Start() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", http.ErrServerClosed
	}
	if s.started {
		return "", errors.New("http mcp transport server already started")
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", s.cfg.ListenAddr)
	if err != nil {
		return "", err
	}
	actual := ln.Addr().String()
	if err := s.guard.SetBoundAddr(actual); err != nil {
		_ = ln.Close()
		return "", err
	}
	// If configured ListenAddr used localhost, also allow localhost:<actualPort>.
	if cfgHost, _, err := net.SplitHostPort(s.cfg.ListenAddr); err == nil && strings.EqualFold(cfgHost, "localhost") {
		if _, actualPort, pErr := net.SplitHostPort(actual); pErr == nil {
			_ = s.guard.SetBoundAddr(net.JoinHostPort("localhost", actualPort))
		}
	}

	s.started = true
	s.listener = ln
	s.actualAddr = actual
	srv := s.httpServer
	slog.Info("started loopback mcp http/sse server", slog.String("addr", actual))
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.doneOnce.Do(func() { close(s.done) })
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("loopback mcp http/sse server exited with error", slog.String("addr", actual), slog.String("error", err.Error()))
			select {
			case s.errCh <- err:
			default:
			}
		}
	}()
	return "http://" + actual, nil
}

// Close gracefully shuts down the HTTP/SSE MCP listener, unblocking active SSE streams immediately.
func (s *HTTPTransportServer) Close(ctx context.Context) error {
	s.doneOnce.Do(func() { close(s.done) })
	s.mu.Lock()
	s.closed = true
	srv := s.httpServer
	s.mu.Unlock()
	if srv == nil {
		s.wg.Wait()
		return nil
	}
	err := srv.Shutdown(ctx)
	if err != nil {
		if closeErr := srv.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}
	s.wg.Wait()
	return err
}

func (s *HTTPTransportServer) handleSSE(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMCPErrorJSON(w, http.StatusMethodNotAllowed, "CONJOINER_MCP_METHOD_NOT_ALLOWED", "GET required for SSE stream")
		return
	}
	sidBytes := make([]byte, 16)
	if _, err := rand.Read(sidBytes); err != nil {
		writeMCPErrorJSON(w, http.StatusInternalServerError, "CONJOINER_MCP_SSE_ERROR", "failed initializing SSE session")
		return
	}
	sid := hex.EncodeToString(sidBytes)

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	_, _ = fmt.Fprintf(w, "event: endpoint\ndata: /message?sessionId=%s\n\n", sid)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	select {
	case <-r.Context().Done():
	case <-s.done:
	}
}

func (s *HTTPTransportServer) handleJSONRPC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMCPErrorJSON(w, http.StatusMethodNotAllowed, "CONJOINER_MCP_METHOD_NOT_ALLOWED", "POST required for JSON-RPC")
		return
	}
	if s.rpcHandler == nil {
		writeMCPErrorJSON(w, http.StatusServiceUnavailable, "CONJOINER_MCP_UNCONFIGURED", "JSON-RPC handler not configured")
		return
	}
	maxBytes := s.cfg.MaxBodyBytes
	if maxBytes <= 0 {
		maxBytes = defaultHTTPMaxBodyBytes
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		writeMCPErrorJSON(w, http.StatusBadRequest, "CONJOINER_MCP_READ_ERROR", "failed reading request body")
		return
	}
	if int64(len(body)) > maxBytes {
		writeMCPErrorJSON(w, http.StatusRequestEntityTooLarge, "CONJOINER_MCP_PAYLOAD_TOO_LARGE", "JSON-RPC payload exceeded size cap")
		return
	}
	compactLine, err := validateSingleJSONRPCObject(body)
	if err != nil {
		writeMCPErrorJSON(w, http.StatusBadRequest, "CONJOINER_MCP_INVALID_JSON", "invalid or non-singular JSON-RPC object")
		return
	}

	respBytes, err := s.rpcHandler(r.Context(), compactLine)
	if err != nil {
		writeMCPErrorJSON(w, http.StatusForbidden, "CONJOINER_MCP_POLICY_DENIED", "MCP request denied by policy")
		return
	}
	trimmedResp := bytes.TrimSpace(respBytes)
	if len(trimmedResp) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(trimmedResp)
}

func validateSingleJSONRPCObject(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("expected JSON object")
	}
	if hasDuplicateJSONKeys(trimmed) {
		return nil, errors.New("duplicate JSON keys rejected")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, errors.New("invalid JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing tokens after JSON object rejected")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, trimmed); err != nil {
		return nil, err
	}
	return compact.Bytes(), nil
}
