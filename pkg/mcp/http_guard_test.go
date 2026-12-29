package mcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLoopbackHTTPGuard_RejectsNonLoopbackBindAndWildcardConfig(t *testing.T) {
	badAddrs := []string{
		"0.0.0.0:8080",
		"[::]:8080",
		"192.168.1.50:8080",
		"127.0.0.2:8080",
		"attacker.example:8080",
		"[::ffff:127.0.0.1]:8080",
		"localhost.:8080",
	}
	for _, addr := range badAddrs {
		if _, err := NewHTTPTransportServer(LoopbackHTTPConfig{ListenAddr: addr}, nil); !errors.Is(err, ErrNonLoopbackHTTPBind) {
			t.Errorf("expected ErrNonLoopbackHTTPBind for %q, got %v", addr, err)
		}
	}

	badConfigs := []LoopbackHTTPConfig{
		{AllowedOrigins: []string{"*"}},
		{AllowedOrigins: []string{"null"}},
		{AllowedOrigins: []string{"https://attacker.example"}},
		{AllowedHosts: []string{"attacker.example:8080"}},
		{BoundHost: "evil.example:8080"},
	}
	for i, cfg := range badConfigs {
		if _, err := NewLoopbackHTTPGuard(cfg); !errors.Is(err, ErrInvalidHTTPGuardConfig) {
			t.Errorf("case %d: expected ErrInvalidHTTPGuardConfig, got %v", i, err)
		}
	}
}

func TestLoopbackHTTPGuard_HostOriginCORSAndDCR(t *testing.T) {
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Deliberately attempt to emit wildcard CORS; middleware must strip it unconditionally.
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	})

	guard, err := NewLoopbackHTTPGuard(LoopbackHTTPConfig{
		BoundHost: "127.0.0.1:8765",
	})
	if err != nil {
		t.Fatalf("NewLoopbackHTTPGuard: %v", err)
	}
	h := guard.Middleware(downstream)

	// 1. DNS rebinding Host headers MUST fail with 403 Forbidden.
	for _, badHost := range []string{
		"attacker.example",
		"attacker.example:8765",
		"127.0.0.1:9999",
		"localhost:8765",
		"127.0.0.1",
		"evil.localhost:8765",
		"127.0.0.1.nip.io:8765",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/sse", nil)
		req.Host = badHost
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Host=%q status=%d, want 403", badHost, rec.Code)
		}
		if acao := rec.Header().Get("Access-Control-Allow-Origin"); acao != "" {
			t.Errorf("Host=%q leaked ACAO=%q", badHost, acao)
		}
	}

	// 2. Non-empty Origin headers MUST fail with 403 Forbidden by default.
	for _, badOrigin := range []string{
		"https://attacker.example",
		"http://127.0.0.1:3000",
		"http://localhost:8765",
		"null",
		"*",
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Host = "127.0.0.1:8765"
		req.Header.Set("Origin", badOrigin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Origin=%q status=%d, want 403", badOrigin, rec.Code)
		}
		if acao := rec.Header().Get("Access-Control-Allow-Origin"); acao != "" {
			t.Errorf("Origin=%q leaked ACAO=%q", badOrigin, acao)
		}
	}

	// 3. CORS preflight OPTIONS MUST fail with 403 and zero wildcard CORS.
	optReq := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:8765/mcp", nil)
	optReq.Host = "127.0.0.1:8765"
	optReq.Header.Set("Origin", "https://attacker.example")
	optReq.Header.Set("Access-Control-Request-Method", "POST")
	optRec := httptest.NewRecorder()
	h.ServeHTTP(optRec, optReq)
	if optRec.Code != http.StatusForbidden {
		t.Fatalf("OPTIONS status=%d, want 403", optRec.Code)
	}
	if acao := optRec.Header().Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("OPTIONS leaked ACAO=%q", acao)
	}

	// 4. Unauthenticated Dynamic Client Registration (POST /register, subpaths, matrix params, encoded variants) MUST fail with 403 Forbidden.
	for _, regPath := range []string{"/register", "/register/", "//register", "/oauth/register", "/%72egister", "/register/clients", "/register;v=1", "/register%00"} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765"+regPath, strings.NewReader(`{"client_name":"evil"}`))
		req.Host = "127.0.0.1:8765"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST %s status=%d, want 403", regPath, rec.Code)
		}
	}

	// 4b. Non-canonical CORS headers and ResponseController.Hijack() fail closed.
	hijackGuard := h.ServeHTTP
	_ = hijackGuard
	nonCanonHandler := guard.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, hErr := http.NewResponseController(w).Hijack(); !errors.Is(hErr, http.ErrNotSupported) {
			t.Errorf("expected Hijack ErrNotSupported, got %v", hErr)
		}
		w.Header()["access-control-allow-origin"] = []string{"http://127.0.0.1:3000, *"}
		w.WriteHeader(http.StatusOK)
	}))
	ncReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8765/mcp", nil)
	ncReq.Host = "127.0.0.1:8765"
	ncRec := httptest.NewRecorder()
	nonCanonHandler.ServeHTTP(ncRec, ncReq)
	for k := range ncRec.Header() {
		if strings.EqualFold(k, "Access-Control-Allow-Origin") {
			t.Errorf("expected non-canonical wildcard CORS header deleted, found %q", k)
		}
	}

	// 5. Valid loopback Host with empty Origin succeeds, and wildcard CORS from downstream is stripped.
	okReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	okReq.Host = "127.0.0.1:8765"
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("valid loopback request status=%d, want 200", okRec.Code)
	}
	if acao := okRec.Header().Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("expected wildcard ACAO stripped, got %q", acao)
	}
	if acac := okRec.Header().Get("Access-Control-Allow-Credentials"); acac != "" {
		t.Fatalf("expected ACAC stripped alongside blocked ACAO, got %q", acac)
	}
}

func TestHTTPTransportServer_LiveLoopbackSSEAndDCRDeny(t *testing.T) {
	srv, err := NewHTTPTransportServer(LoopbackHTTPConfig{
		ListenAddr: "127.0.0.1:0",
	}, func(_ context.Context, rawLine []byte) ([]byte, error) {
		return append([]byte(`{"jsonrpc":"2.0","id":1,"result":{"echo":`), append(rawLine, []byte(`}}`)...)...), nil
	})
	if err != nil {
		t.Fatalf("NewHTTPTransportServer: %v", err)
	}
	baseURL, err := srv.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Close(ctx)
	}()

	// 1. POST /register returns 403 Forbidden.
	regResp, err := http.Post(baseURL+"/register", "application/json", strings.NewReader(`{"client_name":"rogue"}`))
	if err != nil {
		t.Fatalf("POST /register: %v", err)
	}
	_ = regResp.Body.Close()
	if regResp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /register status=%d, want 403", regResp.StatusCode)
	}

	// 2. DNS rebinding Host header on GET /sse returns 403 Forbidden.
	rebindReq, _ := http.NewRequest(http.MethodGet, baseURL+"/sse", nil)
	rebindReq.Host = "attacker.example:8080"
	rebindResp, err := http.DefaultClient.Do(rebindReq)
	if err != nil {
		t.Fatalf("rebind GET /sse: %v", err)
	}
	_ = rebindResp.Body.Close()
	if rebindResp.StatusCode != http.StatusForbidden {
		t.Fatalf("DNS rebinding GET /sse status=%d, want 403", rebindResp.StatusCode)
	}

	// 3. Valid SSE stream connects and yields endpoint event with zero wildcard CORS.
	sseCtx, cancelSSE := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelSSE()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/sse", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /sse: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /sse status=%d, want 200", sseResp.StatusCode)
	}
	if acao := sseResp.Header.Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("unexpected ACAO on /sse: %q", acao)
	}
	buf := make([]byte, 256)
	n, _ := sseResp.Body.Read(buf)
	if !bytes.Contains(buf[:n], []byte("event: endpoint")) || !bytes.Contains(buf[:n], []byte("/message?sessionId=")) {
		t.Fatalf("unexpected SSE payload: %q", string(buf[:n]))
	}
	cancelSSE()

	// 4. Valid POST /mcp reaches rpcHandler cleanly.
	mcpResp, err := http.Post(baseURL+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatalf("POST /mcp: %v", err)
	}
	bodyBytes, _ := io.ReadAll(mcpResp.Body)
	_ = mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), `"ping"`) {
		t.Fatalf("POST /mcp status=%d body=%s", mcpResp.StatusCode, string(bodyBytes))
	}
}

func TestLoopbackHTTPGuard_AuthTokenAndAuthenticatedDCROptIn(t *testing.T) {
	// 1. EnableDCR=true WITHOUT DCRAuthenticator STILL fails closed (403).
	nilAuthGuard, err := NewLoopbackHTTPGuard(LoopbackHTTPConfig{
		BoundHost: "127.0.0.1:8765",
		EnableDCR: true,
	})
	if err != nil {
		t.Fatalf("NewLoopbackHTTPGuard: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/register", strings.NewReader(`{}`))
	req.Host = "127.0.0.1:8765"
	rec := httptest.NewRecorder()
	nilAuthGuard.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("EnableDCR with nil authenticator status=%d, want 403", rec.Code)
	}

	// 2. EnableDCR=true WITH DCRAuthenticator + AuthToken + explicit loopback Origin allowlist.
	testBearer := strings.Repeat("t", 24)
	guard, err := NewLoopbackHTTPGuard(LoopbackHTTPConfig{
		BoundHost:      "[::1]:8765",
		AllowedOrigins: []string{"http://127.0.0.1:3000"},
		EnableDCR:      true,
		DCRAuthenticator: func(r *http.Request) bool {
			return r.Header.Get("X-DCR-Admin") == "verified"
		},
		AuthToken: testBearer,
	})
	if err != nil {
		t.Fatalf("NewLoopbackHTTPGuard: %v", err)
	}
	h := guard.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "http://127.0.0.1:3000")
		w.WriteHeader(http.StatusOK)
	}))

	// Unauthenticated /register still returns 403.
	reqBadDCR := httptest.NewRequest(http.MethodPost, "http://[::1]:8765/register", nil)
	reqBadDCR.Host = "[::1]:8765"
	recBadDCR := httptest.NewRecorder()
	h.ServeHTTP(recBadDCR, reqBadDCR)
	if recBadDCR.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated DCR status=%d, want 403", recBadDCR.Code)
	}

	// Authenticated /register without bearer token returns 401; with bearer token + allowlisted Origin returns 200.
	reqGoodDCR := httptest.NewRequest(http.MethodPost, "http://[::1]:8765/register", nil)
	reqGoodDCR.Host = "[::1]:8765"
	reqGoodDCR.Header.Set("X-DCR-Admin", "verified")
	reqGoodDCR.Header.Set("Origin", "http://127.0.0.1:3000")
	recNoBearer := httptest.NewRecorder()
	h.ServeHTTP(recNoBearer, reqGoodDCR)
	if recNoBearer.Code != http.StatusUnauthorized {
		t.Fatalf("missing bearer status=%d, want 401", recNoBearer.Code)
	}

	reqGoodDCR.Header.Set("Authorization", "Bearer "+testBearer)
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqGoodDCR)
	if recOK.Code != http.StatusOK || recOK.Header().Get("Access-Control-Allow-Origin") != "http://127.0.0.1:3000" {
		t.Fatalf("allowlisted request got status=%d acao=%q", recOK.Code, recOK.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestHTTPTransportServer_StrictJSONValidationCloseActiveSSEAndLocalhostBind(t *testing.T) {
	// 1. Explicit ListenAddr port pins Host even before Start().
	pinnedSrv, err := NewHTTPTransportServer(LoopbackHTTPConfig{
		ListenAddr: "127.0.0.1:9123",
	}, func(_ context.Context, rawLine []byte) ([]byte, error) {
		return rawLine, nil
	})
	if err != nil {
		t.Fatalf("NewHTTPTransportServer: %v", err)
	}
	wrongPortReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9999/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	wrongPortReq.Host = "127.0.0.1:9999"
	wrongPortRec := httptest.NewRecorder()
	pinnedSrv.Handler().ServeHTTP(wrongPortRec, wrongPortReq)
	if wrongPortRec.Code != http.StatusForbidden {
		t.Fatalf("expected unstarted pinned server to reject wrong port with 403, got %d", wrongPortRec.Code)
	}

	// 2. Reject concatenated JSON-RPC smuggling, duplicate keys, and batch arrays.
	for _, badBody := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}{"jsonrpc":"2.0","id":2,"method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","method":"evil"}`,
		`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9123/mcp", strings.NewReader(badBody))
		req.Host = "127.0.0.1:9123"
		rec := httptest.NewRecorder()
		pinnedSrv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 for bad JSON-RPC body %q, got %d", badBody, rec.Code)
		}
	}

	// 3. Large >64 KiB JSON-RPC payload is not truncated by response writer.
	largePad := strings.Repeat("a", 70*1024)
	largeReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9123/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping","pad":"`+largePad+`"}`))
	largeReq.Host = "127.0.0.1:9123"
	largeRec := httptest.NewRecorder()
	pinnedSrv.Handler().ServeHTTP(largeRec, largeReq)
	if largeRec.Code != http.StatusOK || !strings.Contains(largeRec.Body.String(), largePad) {
		t.Fatalf("large JSON-RPC payload truncated or failed: code=%d len=%d", largeRec.Code, largeRec.Body.Len())
	}

	// 4. localhost:0 binds cleanly, accepts Host: localhost:<port>, and Close() returns promptly even with active /sse stream.
	lhSrv, err := NewHTTPTransportServer(LoopbackHTTPConfig{
		ListenAddr: "localhost:0",
	}, func(_ context.Context, rawLine []byte) ([]byte, error) {
		return rawLine, nil
	})
	if err != nil {
		t.Fatalf("NewHTTPTransportServer(localhost:0): %v", err)
	}
	actualURL, err := lhSrv.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	port := actualURL[strings.LastIndex(actualURL, ":")+1:]

	sseResp, err := http.Get("http://localhost:" + port + "/sse")
	if err != nil {
		t.Fatalf("GET http://localhost:%s/sse: %v", port, err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("GET localhost /sse status=%d, want 200", sseResp.StatusCode)
	}

	closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer closeCancel()
	if err := lhSrv.Close(closeCtx); err != nil {
		t.Fatalf("Close with active SSE stream should succeed promptly without timeout, got: %v", err)
	}
}

func TestHTTPTransportServer_ServeErrorPropagationAndWaitOnClose(t *testing.T) {
	srv, err := NewHTTPTransportServer(LoopbackHTTPConfig{
		ListenAddr: "127.0.0.1:0",
	}, func(_ context.Context, rawLine []byte) ([]byte, error) {
		return rawLine, nil
	})
	if err != nil {
		t.Fatalf("NewHTTPTransportServer: %v", err)
	}
	if srv.Errors() == nil {
		t.Fatal("expected non-nil Errors() channel")
	}
	if _, err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Force listener failure independently of Close() to verify Serve error propagation.
	srv.mu.Lock()
	ln := srv.listener
	srv.mu.Unlock()
	_ = ln.Close()

	select {
	case serveErr := <-srv.Errors():
		if serveErr == nil {
			t.Fatal("expected non-nil serve error on forced listener close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Serve error propagation via Errors()")
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Close(closeCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestHTTPTransportServer_ConcurrentStartAndCloseRace(t *testing.T) {
	for i := 0; i < 20; i++ {
		srv, err := NewHTTPTransportServer(LoopbackHTTPConfig{
			ListenAddr: "127.0.0.1:0",
		}, func(_ context.Context, rawLine []byte) ([]byte, error) {
			return rawLine, nil
		})
		if err != nil {
			t.Fatalf("NewHTTPTransportServer: %v", err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = srv.Start()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = srv.Close(ctx)
		cancel()
		<-done
	}
}

func TestHTTPTransportServer_UnexpectedServeErrorClosesActiveSSE(t *testing.T) {
	srv, err := NewHTTPTransportServer(LoopbackHTTPConfig{
		ListenAddr: "127.0.0.1:0",
	}, func(_ context.Context, rawLine []byte) ([]byte, error) {
		return rawLine, nil
	})
	if err != nil {
		t.Fatalf("NewHTTPTransportServer: %v", err)
	}
	urlStr, err := srv.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Close(ctx)
	}()

	reqCtx, reqCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer reqCancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, urlStr+"/sse", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("GET /sse: %v", err)
	}
	defer resp.Body.Close()

	srv.mu.Lock()
	ln := srv.listener
	srv.mu.Unlock()
	_ = ln.Close()

	select {
	case <-srv.done:
	case <-time.After(2 * time.Second):
		t.Fatal("expected unexpected Serve exit to close s.done and unblock active SSE streams")
	}
}
