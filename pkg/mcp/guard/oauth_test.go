package guard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckOAuthDialIP_BlocksPrivateLoopbackCGNATULAAndIMDS(t *testing.T) {
	cases := []struct {
		ip            string
		allowLoopback bool
		wantBlocked   bool
		label         string
	}{
		{"127.0.0.1", false, true, "IPv4 loopback blocked by default"},
		{"127.0.0.1", true, false, "IPv4 loopback allowed only when opted in"},
		{"::1", false, true, "IPv6 loopback blocked by default"},
		{"::1", true, false, "IPv6 loopback allowed only when opted in"},
		{"::ffff:127.0.0.1", false, true, "IPv4-mapped loopback blocked by default"},
		{"10.0.0.5", true, true, "RFC 1918 10/8 always blocked"},
		{"172.16.10.1", true, true, "RFC 1918 172.16/12 always blocked"},
		{"192.168.1.50", true, true, "RFC 1918 192.168/16 always blocked"},
		{"100.64.0.1", true, true, "CGNAT 100.64/10 always blocked"},
		{"100.127.255.254", true, true, "CGNAT upper bound always blocked"},
		{"169.254.169.254", true, true, "AWS/GCP/Azure IMDS always blocked"},
		{"::ffff:169.254.169.254", true, true, "IPv4-mapped IMDS always blocked"},
		{"fe80::1", true, true, "IPv6 link-local always blocked"},
		{"fc00::1", true, true, "IPv6 ULA always blocked"},
		{"fd00:ec2::254", true, true, "AWS IPv6 IMDS always blocked"},
		{"64:ff9b::169.254.169.254", true, true, "NAT64 wrapping IMDS always blocked"},
		{"64:ff9b::169.254.169.254%eth0", true, true, "Zoned IPv6 NAT64 IMDS always blocked"},
		{"2001::1%eth0", true, true, "Zoned IPv6 Teredo always blocked"},
		{"0.0.0.0", true, true, "Unspecified IPv4 always blocked"},
		{"1.1.1.1", false, false, "Public IPv4 allowed"},
		{"2606:4700:4700::1111", false, false, "Public IPv6 allowed"},
	}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			addr, err := netip.ParseAddr(tc.ip)
			if err != nil {
				t.Fatalf("ParseAddr(%q): %v", tc.ip, err)
			}
			blocked, reason := CheckOAuthDialIP(addr, tc.allowLoopback)
			if blocked != tc.wantBlocked {
				t.Fatalf("ip=%s allowLoopback=%v: got blocked=%v (%s), want %v", tc.ip, tc.allowLoopback, blocked, reason, tc.wantBlocked)
			}
		})
	}
}

func TestOAuthSafeDialer_PreDialControlBlocksLoopbackBeforeConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer func() { _ = ln.Close() }()

	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()

	dialer := NewOAuthSafeDialer(false, 2*time.Second)
	conn, dialErr := dialer.DialContext(context.Background(), "tcp", ln.Addr().String())
	if dialErr == nil {
		_ = conn.Close()
		t.Fatal("expected pre-dial Control to block loopback dial")
	}
	var ssrfErr *ErrSSRFDetected
	if !errors.As(dialErr, &ssrfErr) {
		t.Fatalf("expected *ErrSSRFDetected, got: %v", dialErr)
	}
	if accepted.Load() != 0 {
		t.Fatalf("expected 0 accepted connections due to pre-dial Control, got %d", accepted.Load())
	}
}

func TestOAuthDiscoveryGatekeeper_RedirectsBlockedErrUseLastResponse(t *testing.T) {
	var imdsHit atomic.Int32
	imdsTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		imdsHit.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"secret":"imds-token"}`))
	}))
	defer imdsTarget.Close()

	var authSrv *httptest.Server
	authSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, imdsTarget.URL+"/latest/meta-data", http.StatusFound)
	}))
	defer authSrv.Close()

	gk, err := NewOAuthDiscoveryGatekeeper(OAuthDiscoveryConfig{
		PinnedIssuer:            authSrv.URL,
		AllowLoopbackForTesting: true,
	})
	if err != nil {
		t.Fatalf("NewOAuthDiscoveryGatekeeper failed: %v", err)
	}

	// Verify underlying client returns ErrUseLastResponse without following redirects.
	resp, err := gk.HTTPClient().Get(authSrv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatalf("raw client Get failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected raw client to stop at 302 via ErrUseLastResponse, got %d", resp.StatusCode)
	}

	// Verify DiscoverMetadata fails closed on any 3xx redirect.
	_, err = gk.DiscoverMetadata(context.Background(), authSrv.URL)
	if !errors.Is(err, ErrOAuthRedirectBlocked) {
		t.Fatalf("expected ErrOAuthRedirectBlocked, got: %v", err)
	}
	if imdsHit.Load() != 0 {
		t.Fatalf("expected redirect target never to be contacted, got %d hits", imdsHit.Load())
	}
}

func TestOAuthDiscoveryGatekeeper_PinnedIssuerMetadataAndDNSRebinding(t *testing.T) {
	var srv *httptest.Server
	var currentHandler atomic.Value
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := currentHandler.Load().(http.HandlerFunc)
		h(w, r)
	}))
	defer srv.Close()

	// 1. Happy path
	currentHandler.Store(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"issuer": "` + srv.URL + `",
			"authorization_endpoint": "` + srv.URL + `/authorize",
			"token_endpoint": "` + srv.URL + `/token",
			"jwks_uri": "` + srv.URL + `/.well-known/jwks.json"
		}`))
	}))

	gk, err := NewOAuthDiscoveryGatekeeper(OAuthDiscoveryConfig{
		PinnedIssuer:            srv.URL,
		AllowLoopbackForTesting: true,
	})
	if err != nil {
		t.Fatalf("NewOAuthDiscoveryGatekeeper failed: %v", err)
	}

	meta, err := gk.DiscoverMetadata(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("expected valid discovery metadata to succeed, got: %v", err)
	}
	if meta.Issuer != srv.URL {
		t.Fatalf("expected issuer %q, got %q", srv.URL, meta.Issuer)
	}

	// 2. Host mismatch / mix-up on discovery URL
	if _, err := gk.DiscoverMetadata(context.Background(), "https://attacker.example/.well-known/oauth-authorization-server"); !errors.Is(err, ErrOAuthIssuerMismatch) {
		t.Fatalf("expected ErrOAuthIssuerMismatch for non-pinned discovery host, got: %v", err)
	}

	// 3. Spoofed issuer inside metadata JSON
	currentHandler.Store(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"issuer": "https://spoofed.example", "token_endpoint": "` + srv.URL + `/token"}`))
	}))
	if _, err := gk.DiscoverMetadata(context.Background(), srv.URL); !errors.Is(err, ErrOAuthIssuerMismatch) {
		t.Fatalf("expected ErrOAuthIssuerMismatch on spoofed metadata issuer, got: %v", err)
	}

	// 4. Poisoned token_endpoint pointing to IMDS / attacker
	currentHandler.Store(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"issuer": "` + srv.URL + `", "token_endpoint": "http://169.254.169.254/latest/meta-data"}`))
	}))
	if _, err := gk.DiscoverMetadata(context.Background(), srv.URL); !errors.Is(err, ErrOAuthMetadataInvalid) {
		t.Fatalf("expected ErrOAuthMetadataInvalid for non-HTTPS/IMDS token_endpoint, got: %v", err)
	}

	// 5. Oversized > 256 KiB metadata payload rejected
	currentHandler.Store(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"issuer": "` + srv.URL + `", "pad": "` + strings.Repeat("x", MaxOAuthMetadataBytes+64) + `"}`))
	}))
	if _, err := gk.DiscoverMetadata(context.Background(), srv.URL); !errors.Is(err, ErrOAuthResponseTooLarge) {
		t.Fatalf("expected ErrOAuthResponseTooLarge, got: %v", err)
	}

	// 6. Non-HTTPS issuer rejected in production mode
	if _, err := NewOAuthDiscoveryGatekeeper(OAuthDiscoveryConfig{PinnedIssuer: "http://auth.example.com"}); !errors.Is(err, ErrInsecureOAuthIssuer) {
		t.Fatalf("expected ErrInsecureOAuthIssuer for http:// issuer, got: %v", err)
	}
	if _, err := NewOAuthDiscoveryGatekeeper(OAuthDiscoveryConfig{PinnedIssuer: "https://169.254.169.254"}); err == nil {
		t.Fatal("expected SSRF rejection for IMDS pinned issuer")
	}

	// 7. DNS rebinding into loopback/IMDS from external hostname blocked even when AllowLoopbackForTesting=true!
	rebindGK, err := NewOAuthDiscoveryGatekeeper(OAuthDiscoveryConfig{
		PinnedIssuer:            "https://auth.rebind.example",
		AllowLoopbackForTesting: true,
		Resolver: &mockResolver{
			mapping: map[string][]net.IP{
				"auth.rebind.example": {net.ParseIP("127.0.0.1")},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewOAuthDiscoveryGatekeeper for rebind failed: %v", err)
	}
	_, err = rebindGK.DiscoverMetadata(context.Background(), "https://auth.rebind.example")
	var ssrfErr *ErrSSRFDetected
	if !errors.As(err, &ssrfErr) {
		t.Fatalf("expected *ErrSSRFDetected when external hostname resolves to 127.0.0.1, got: %v", err)
	}
}

func TestValidateReturnURL_SSRFAndOpenRedirectDefense(t *testing.T) {
	policy := ReturnURLPolicy{
		AllowedHosts: []string{"app.bonjo.dev"},
		Resolver: &mockResolver{
			mapping: map[string][]net.IP{
				"app.bonjo.dev":  {net.ParseIP("93.184.216.34")},
				"rebind.evil.io": {net.ParseIP("10.0.0.8")},
			},
		},
	}

	if _, err := ValidateReturnURL(context.Background(), "https://app.bonjo.dev/oauth/callback?code=abc", policy); err != nil {
		t.Fatalf("expected valid allowlisted HTTPS return URL, got: %v", err)
	}

	badURLs := []string{
		"",
		"http://app.bonjo.dev/oauth/callback",
		"javascript:alert(1)",
		"https://evil.attacker/oauth/callback",
		"https://app.bonjo.dev@evil.attacker/cb",
		"https://app.bonjo.dev/cb#frag",
		"https://app.bonjo.dev/../../etc/passwd",
		"http://169.254.169.254/latest/meta-data",
		"https://100.64.0.5/cb",
		"https://[fd00:ec2::254]/cb",
		"http://127.0.0.1:8080/cb",
	}
	for _, u := range badURLs {
		if _, err := ValidateReturnURL(context.Background(), u, policy); err == nil {
			t.Fatalf("expected return URL %q to be denied", u)
		}
	}

	// Even if a rebinding host is in AllowedHosts, resolving to RFC 1918 fails closed.
	rebindPolicy := ReturnURLPolicy{
		AllowedHosts: []string{"rebind.evil.io"},
		Resolver:     policy.Resolver,
	}
	_, err := ValidateReturnURL(context.Background(), "https://rebind.evil.io/cb", rebindPolicy)
	var ssrfErr *ErrSSRFDetected
	if !errors.As(err, &ssrfErr) {
		t.Fatalf("expected *ErrSSRFDetected for rebinding return URL, got: %v", err)
	}

	// Explicit AllowLoopbackHTTP allows RFC 8252 localhost callback.
	if _, err := ValidateReturnURL(context.Background(), "http://127.0.0.1:8400/callback", ReturnURLPolicy{AllowLoopbackHTTP: true}); err != nil {
		t.Fatalf("expected opted-in loopback return URL to pass, got: %v", err)
	}

	// Regression (Round-1): Zoned IPv6 and unexpected port on AllowedHosts/AllowedEndpointHosts fail closed.
	if _, err := ValidateReturnURL(context.Background(), "https://[64:ff9b::169.254.169.254%25eth0]/cb", ReturnURLPolicy{AllowedHosts: []string{"64:ff9b::169.254.169.254"}}); err == nil {
		t.Fatal("expected zoned IPv6 return URL to be rejected")
	}
	if _, err := ValidateReturnURL(context.Background(), "https://app.bonjo.dev:8443/cb", policy); err == nil {
		t.Fatal("expected non-default port on allowlisted host without explicit port to be rejected")
	}

	gkPort, err := NewOAuthDiscoveryGatekeeper(OAuthDiscoveryConfig{
		PinnedIssuer:         "https://auth.bonjo.dev",
		AllowedEndpointHosts: []string{"token.bonjo.dev"},
		Resolver: &mockResolver{
			mapping: map[string][]net.IP{
				"token.bonjo.dev": {net.ParseIP("93.184.216.34")},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gkPort.ValidateMetadataPayload(context.Background(), []byte(`{"issuer":"https://auth.bonjo.dev","token_endpoint":"https://token.bonjo.dev:8443/token"}`)); err == nil {
		t.Fatal("expected non-default port on AllowedEndpointHosts to fail closed")
	}
	if _, err := gkPort.ValidateMetadataPayload(context.Background(), []byte(`{"issuer":"https://auth.bonjo.dev","token_endpoint":"https://token.bonjo.dev/../admin"}`)); err == nil {
		t.Fatal("expected path traversal in token_endpoint to fail closed")
	}
}

func FuzzValidateReturnURL(f *testing.F) {
	f.Add("https://app.bonjo.dev/callback")
	f.Add("http://169.254.169.254/latest/meta-data")
	f.Add("https://user:pass@app.bonjo.dev/cb")
	f.Add("https://[::ffff:127.0.0.1]/cb")
	f.Fuzz(func(t *testing.T, raw string) {
		policy := ReturnURLPolicy{
			AllowedHosts: []string{"app.bonjo.dev"},
			Resolver: &mockResolver{
				mapping: map[string][]net.IP{
					"app.bonjo.dev": {net.ParseIP("93.184.216.34")},
				},
			},
		}
		u, err := ValidateReturnURL(context.Background(), raw, policy)
		if err == nil && u != nil {
			if !strings.EqualFold(u.Scheme, "https") || !strings.EqualFold(u.Hostname(), "app.bonjo.dev") {
				t.Fatalf("ValidateReturnURL accepted unexpected URL %q (scheme=%q host=%q)", raw, u.Scheme, u.Hostname())
			}
		}
	})
}
