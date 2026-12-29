package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// ErrNonLoopbackHTTPBind indicates a fail-closed refusal to bind an HTTP/SSE MCP listener on a non-loopback address.
	ErrNonLoopbackHTTPBind = errors.New("mcp http security policy violation: non-loopback listen address refused fail-closed")
	// ErrInvalidHTTPGuardConfig indicates an invalid Host, Origin, or DCR security configuration.
	ErrInvalidHTTPGuardConfig = errors.New("mcp http security policy violation: invalid guard configuration")
)

const defaultHTTPMaxBodyBytes = DefaultMaxMessageSize

// LoopbackHTTPConfig configures fail-closed Host, Origin, CORS, and DCR protections for HTTP/SSE MCP listeners.
type LoopbackHTTPConfig struct {
	// ListenAddr defaults to "127.0.0.1:0" when creating a server. Must be strict loopback (127.0.0.1, ::1, or localhost).
	ListenAddr string
	// BoundHost pins the exact expected Host header (e.g. "127.0.0.1:8080") when wrapping a handler directly.
	BoundHost string
	// AllowedHosts optionally lists extra strictly-loopback host:port values permitted in Host headers.
	AllowedHosts []string
	// AllowedOrigins lists explicit browser Origin values (e.g. "http://127.0.0.1:3000").
	// Empty by default: ALL non-empty Origin headers are rejected with 403 Forbidden. Wildcards ("*") are rejected.
	AllowedOrigins []string
	// EnableDCR enables Dynamic Client Registration on /register ONLY when DCRAuthenticator also succeeds.
	// False by default: POST /register fails closed with 403 Forbidden.
	EnableDCR bool
	// DCRAuthenticator authenticates /register requests when EnableDCR is true.
	// If EnableDCR is true and DCRAuthenticator is nil, /register still fails closed with 403 Forbidden.
	DCRAuthenticator func(*http.Request) bool
	// AuthToken optionally requires Authorization: Bearer <AuthToken> on MCP endpoints (/mcp, /sse, /message).
	AuthToken string
	// MaxBodyBytes caps JSON-RPC request bodies (defaults to 4 MiB).
	MaxBodyBytes int64
}

// LoopbackHTTPGuard enforces RFC-2026-12-23-104 UNIT-04 HTTP/SSE MCP transport hardening:
//   - Rejects wildcard Access-Control-Allow-Origin: * unconditionally
//   - Enforces exact loopback Host header match against bound host/port (blocking DNS rebinding)
//   - Rejects non-empty Origin headers unless explicitly allowlisted
//   - Disables unauthenticated Dynamic Client Registration (POST /register -> 403 Forbidden) by default
type LoopbackHTTPGuard struct {
	cfg            LoopbackHTTPConfig
	mu             sync.RWMutex
	boundHost      string
	allowedHosts   map[string]struct{}
	allowedOrigins map[string]struct{}
}

// NewLoopbackHTTPGuard validates cfg and constructs a fail-closed HTTP/SSE MCP security guard.
func NewLoopbackHTTPGuard(cfg LoopbackHTTPConfig) (*LoopbackHTTPGuard, error) {
	allowedHosts := make(map[string]struct{})
	var boundNorm string
	if strings.TrimSpace(cfg.BoundHost) != "" {
		norm, err := normalizeLoopbackHostPort(cfg.BoundHost)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid BoundHost %q: %v", ErrInvalidHTTPGuardConfig, cfg.BoundHost, err)
		}
		boundNorm = norm
		allowedHosts[norm] = struct{}{}
	}
	for _, h := range cfg.AllowedHosts {
		norm, err := normalizeLoopbackHostPort(h)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid AllowedHosts entry %q: %v", ErrInvalidHTTPGuardConfig, h, err)
		}
		allowedHosts[norm] = struct{}{}
	}

	allowedOrigins := make(map[string]struct{})
	for _, orig := range cfg.AllowedOrigins {
		norm, err := normalizeAllowedOrigin(orig)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid AllowedOrigins entry %q: %v", ErrInvalidHTTPGuardConfig, orig, err)
		}
		allowedOrigins[norm] = struct{}{}
	}

	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultHTTPMaxBodyBytes
	}

	return &LoopbackHTTPGuard{
		cfg:            cfg,
		boundHost:      boundNorm,
		allowedHosts:   allowedHosts,
		allowedOrigins: allowedOrigins,
	}, nil
}

// SetBoundAddr records the live bound listener address (e.g. "127.0.0.1:51234") for exact Host pinning.
func (g *LoopbackHTTPGuard) SetBoundAddr(addr string) error {
	norm, err := normalizeLoopbackHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNonLoopbackHTTPBind, err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.boundHost = norm
	g.allowedHosts[norm] = struct{}{}
	return nil
}

// Middleware wraps next with fail-closed Host, Origin, no-wildcard CORS, DCR, and optional bearer-auth checks.
func (g *LoopbackHTTPGuard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setHTTPSecurityHeaders(w.Header())

		// 1. Strict Host header pinning (anti-DNS-rebinding).
		if !g.isAllowedHostHeader(r) {
			writeMCPErrorJSON(w, http.StatusForbidden, "CONJOINER_MCP_HOST_DENIED", "invalid or non-loopback Host header (DNS rebinding blocked)")
			return
		}

		// 2. Strict Origin header allowlist (anti-CSRF / cross-origin exfiltration).
		if !g.isAllowedOriginHeader(r) {
			writeMCPErrorJSON(w, http.StatusForbidden, "CONJOINER_MCP_ORIGIN_DENIED", "cross-origin request blocked: Origin header not allowlisted")
			return
		}

		// 3. Reject CORS preflight requests fail-closed (never emit wildcard CORS).
		if r.Method == http.MethodOptions {
			deleteCORSHeaders(w.Header())
			writeMCPErrorJSON(w, http.StatusForbidden, "CONJOINER_MCP_CORS_DENIED", "CORS preflight denied on loopback MCP transport")
			return
		}

		// 4. Default-deny Dynamic Client Registration (/register, subpaths, matrix params, encoded variants -> 403 Forbidden).
		if isDCRRegisterPath(r.URL.Path) || isDCRRegisterPath(r.URL.RawPath) {
			if !g.cfg.EnableDCR || g.cfg.DCRAuthenticator == nil || !g.cfg.DCRAuthenticator(r) {
				writeMCPErrorJSON(w, http.StatusForbidden, "CONJOINER_MCP_DCR_DISABLED", "dynamic client registration is disabled by default")
				return
			}
		}

		// 5. Optional bearer token authentication for MCP endpoints.
		if g.cfg.AuthToken != "" {
			if !bearerTokenMatches(r.Header.Get("Authorization"), g.cfg.AuthToken) {
				writeMCPErrorJSON(w, http.StatusUnauthorized, "CONJOINER_MCP_UNAUTHORIZED", "valid bearer token required")
				return
			}
		}

		if next == nil {
			writeMCPErrorJSON(w, http.StatusNotFound, "CONJOINER_MCP_NOT_FOUND", "no MCP handler configured")
			return
		}

		// 6. Wrap ResponseWriter so downstream handlers can NEVER emit Access-Control-Allow-Origin: *.
		guarded := &noWildcardCORSResponseWriter{
			ResponseWriter: w,
			allowedOrigins: g.allowedOrigins,
		}
		next.ServeHTTP(guarded, r)
	})
}

func (g *LoopbackHTTPGuard) isAllowedHostHeader(r *http.Request) bool {
	if r == nil {
		return false
	}
	hostHeaders := r.Header.Values("Host")
	if len(hostHeaders) > 1 {
		return false
	}
	rawHost := r.Host
	if rawHost == "" || rawHost != strings.TrimSpace(rawHost) {
		return false
	}
	if len(hostHeaders) == 1 && !strings.EqualFold(hostHeaders[0], rawHost) {
		return false
	}
	norm, err := normalizeLoopbackHostPort(rawHost)
	if err != nil {
		return false
	}

	g.mu.RLock()
	defer g.mu.RUnlock()
	if len(g.allowedHosts) == 0 {
		// Standalone middleware without bound host: still require strict loopback host:port (127.0.0.1, ::1, or localhost).
		return true
	}
	_, ok := g.allowedHosts[norm]
	return ok
}

func (g *LoopbackHTTPGuard) isAllowedOriginHeader(r *http.Request) bool {
	if r == nil {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false
	}
	if len(origins) == 0 || origins[0] == "" {
		return true
	}
	norm, err := normalizeAllowedOrigin(origins[0])
	if err != nil {
		return false
	}
	_, ok := g.allowedOrigins[norm]
	return ok
}

// ValidateLoopbackBindAddr verifies addr is a strict loopback TCP bind address (127.0.0.1:<port>, [::1]:<port>, or localhost:<port>).
func ValidateLoopbackBindAddr(addr string) (string, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "127.0.0.1:0", nil
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid listen address %q: %v", ErrNonLoopbackHTTPBind, addr, err)
	}
	if portStr == "" {
		return "", fmt.Errorf("%w: missing port in listen address %q", ErrNonLoopbackHTTPBind, addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", fmt.Errorf("%w: invalid port in listen address %q", ErrNonLoopbackHTTPBind, addr)
	}
	if !isStrictLoopbackHostToken(host) {
		return "", fmt.Errorf("%w: host %q is not strict loopback (127.0.0.1, ::1, or localhost only)", ErrNonLoopbackHTTPBind, host)
	}
	if strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("localhost", portStr), nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || !isExactLoopbackIP(ip) {
		return "", fmt.Errorf("%w: host %q rejected", ErrNonLoopbackHTTPBind, host)
	}
	return net.JoinHostPort(ip.String(), portStr), nil
}

func normalizeLoopbackHostPort(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", errors.New("empty or whitespace-padded host")
	}
	if strings.ContainsAny(raw, "\r\n\x00@/\\?#") {
		return "", errors.New("prohibited delimiter or control character in host")
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid port %q", portStr)
	}
	if !isStrictLoopbackHostToken(host) {
		return "", fmt.Errorf("non-loopback host %q", host)
	}
	if strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("localhost", strconv.Itoa(port)), nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || !isExactLoopbackIP(ip) {
		return "", fmt.Errorf("invalid loopback IP %q", host)
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

var canonicalLoopbackV4 = netip.MustParseAddr("127.0.0.1")

func isExactLoopbackIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	if ip.Is4() {
		return ip == canonicalLoopbackV4
	}
	return ip.IsLoopback() // ::1 only
}

func isStrictLoopbackHostToken(host string) bool {
	if host == "" {
		return false
	}
	for i := 0; i < len(host); i++ {
		if host[i] > 0x7f {
			return false
		}
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return isExactLoopbackIP(ip)
}

func normalizeAllowedOrigin(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", errors.New("empty or whitespace-padded origin")
	}
	if strings.ContainsAny(raw, "\r\n\x00*") || strings.EqualFold(raw, "null") {
		return "", errors.New("wildcard, null, or control character prohibited in Origin")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported origin scheme %q", u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("origin must not contain userinfo, path, query, or fragment")
	}
	hostname := u.Hostname()
	if !isStrictLoopbackHostToken(hostname) {
		return "", fmt.Errorf("origin host %q is not strict loopback", hostname)
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid origin port %q", port)
		}
		if strings.EqualFold(hostname, "localhost") {
			return fmt.Sprintf("%s://localhost:%d", scheme, p), nil
		}
		ip, _ := netip.ParseAddr(hostname)
		return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(ip.String(), strconv.Itoa(p))), nil
	}
	if strings.EqualFold(hostname, "localhost") {
		return fmt.Sprintf("%s://localhost", scheme), nil
	}
	ip, _ := netip.ParseAddr(hostname)
	if ip.Is6() {
		return fmt.Sprintf("%s://[%s]", scheme, ip.String()), nil
	}
	return fmt.Sprintf("%s://%s", scheme, ip.String()), nil
}

func isDCRRegisterPath(rawPath string) bool {
	if rawPath == "" {
		return false
	}
	for i := 0; i < len(rawPath); i++ {
		if rawPath[i] < 0x20 || rawPath[i] == 0x7f {
			return true
		}
	}
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		return strings.Contains(strings.ToLower(rawPath), "register")
	}
	for i := 0; i < len(decoded); i++ {
		if decoded[i] < 0x20 || decoded[i] == 0x7f {
			return true
		}
	}
	clean := strings.ToLower(path.Clean("/" + strings.ReplaceAll(decoded, `\`, "/")))
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" {
			continue
		}
		seg, _, _ = strings.Cut(seg, ";")
		if seg == "register" {
			return true
		}
	}
	return false
}

func bearerTokenMatches(authHeader, expected string) bool {
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return false
	}
	got := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	if got == "" || expected == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

func setHTTPSecurityHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
}

func deleteCORSHeaders(h http.Header) {
	for k := range h {
		if strings.EqualFold(k, "Access-Control-Allow-Origin") || strings.EqualFold(k, "Access-Control-Allow-Credentials") {
			delete(h, k)
		}
	}
}

func writeMCPErrorJSON(w http.ResponseWriter, status int, code, msg string) {
	deleteCORSHeaders(w.Header())
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	setHTTPSecurityHeaders(w.Header())
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": msg,
		},
	})
}

type noWildcardCORSResponseWriter struct {
	http.ResponseWriter
	allowedOrigins map[string]struct{}
	wroteHeader    bool
}

func (rw *noWildcardCORSResponseWriter) sanitizeCORSHeaders() {
	h := rw.Header()
	var sawCORS bool
	for k, vals := range h {
		if !strings.EqualFold(k, "Access-Control-Allow-Origin") {
			continue
		}
		sawCORS = true
		for _, raw := range vals {
			for _, part := range strings.Split(raw, ",") {
				trimmed := strings.TrimSpace(part)
				if trimmed == "*" || strings.Contains(trimmed, "*") {
					deleteCORSHeaders(h)
					return
				}
				norm, err := normalizeAllowedOrigin(trimmed)
				if err != nil {
					deleteCORSHeaders(h)
					return
				}
				if _, ok := rw.allowedOrigins[norm]; !ok {
					deleteCORSHeaders(h)
					return
				}
			}
		}
	}
	_ = sawCORS
}

func (rw *noWildcardCORSResponseWriter) WriteHeader(status int) {
	if !rw.wroteHeader {
		rw.sanitizeCORSHeaders()
		rw.wroteHeader = true
	}
	rw.ResponseWriter.WriteHeader(status)
}

func (rw *noWildcardCORSResponseWriter) Write(p []byte) (int, error) {
	if !rw.wroteHeader {
		rw.sanitizeCORSHeaders()
		rw.wroteHeader = true
	}
	return rw.ResponseWriter.Write(p)
}

func (rw *noWildcardCORSResponseWriter) Flush() {
	if !rw.wroteHeader {
		rw.sanitizeCORSHeaders()
		rw.wroteHeader = true
	}
	if f, ok := rw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack explicitly fails closed so ResponseController.Hijack() cannot bypass CORS header sanitization.
func (rw *noWildcardCORSResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, fmt.Errorf("mcp http guard: %w", http.ErrNotSupported)
}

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

	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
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
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.doneOnce.Do(func() { close(s.done) })
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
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
