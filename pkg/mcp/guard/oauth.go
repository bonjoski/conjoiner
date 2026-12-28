package guard

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultOAuthTimeout bounds OAuth metadata discovery dial/TLS/header timeouts per RFC-2026-12-23-104.
	DefaultOAuthTimeout = 5 * time.Second
	// MaxOAuthMetadataBytes caps OAuth authorization server metadata payloads at 256 KiB.
	MaxOAuthMetadataBytes = 256 * 1024
)

var (
	// ErrInsecureOAuthIssuer indicates an OAuth issuer or endpoint failed HTTPS/URL policy.
	ErrInsecureOAuthIssuer = errors.New("oauth gatekeeper: insecure or malformed oauth issuer")
	// ErrOAuthIssuerMismatch indicates discovery URL or metadata issuer did not match the pinned issuer.
	ErrOAuthIssuerMismatch = errors.New("oauth gatekeeper: issuer does not match pinned issuer")
	// ErrOAuthRedirectBlocked indicates an HTTP redirect (3xx) was refused fail-closed.
	ErrOAuthRedirectBlocked = errors.New("oauth gatekeeper: HTTP redirects are disabled for OAuth discovery")
	// ErrOAuthMetadataInvalid indicates malformed or poisoned OAuth discovery metadata.
	ErrOAuthMetadataInvalid = errors.New("oauth gatekeeper: invalid or unsafe oauth discovery metadata")
	// ErrOAuthReturnURLDenied indicates a dynamic return/callback URL violated SSRF or host allowlist policy.
	ErrOAuthReturnURLDenied = errors.New("oauth gatekeeper: return URL denied")
	// ErrOAuthResponseTooLarge indicates the OAuth discovery payload exceeded MaxOAuthMetadataBytes.
	ErrOAuthResponseTooLarge = errors.New("oauth gatekeeper: discovery response exceeded 256 KiB limit")

	oauthBlockedPrefixes = []struct {
		prefix netip.Prefix
		reason string
	}{
		{netip.MustParsePrefix("0.0.0.0/8"), "Current network ('this' host)"},
		{netip.MustParsePrefix("10.0.0.0/8"), "RFC 1918 Private Subnet (Class A)"},
		{netip.MustParsePrefix("100.64.0.0/10"), "Shared Address Space / CGNAT (RFC 6598)"},
		{netip.MustParsePrefix("127.0.0.0/8"), "IPv4 Loopback address"},
		{netip.MustParsePrefix("169.254.0.0/16"), "IPv4 Link-Local / Cloud Instance Metadata (IMDS)"},
		{netip.MustParsePrefix("172.16.0.0/12"), "RFC 1918 Private Subnet (Class B)"},
		{netip.MustParsePrefix("192.0.0.0/24"), "IETF Protocol Assignments"},
		{netip.MustParsePrefix("192.0.2.0/24"), "TEST-NET-1"},
		{netip.MustParsePrefix("192.168.0.0/16"), "RFC 1918 Private Subnet (Class C)"},
		{netip.MustParsePrefix("198.18.0.0/15"), "Network benchmark test subnet"},
		{netip.MustParsePrefix("198.51.100.0/24"), "TEST-NET-2"},
		{netip.MustParsePrefix("203.0.113.0/24"), "TEST-NET-3"},
		{netip.MustParsePrefix("224.0.0.0/4"), "IPv4 Multicast"},
		{netip.MustParsePrefix("240.0.0.0/4"), "Reserved / Broadcast"},
		{netip.MustParsePrefix("::/128"), "IPv6 Unspecified"},
		{netip.MustParsePrefix("::1/128"), "IPv6 Loopback address"},
		{netip.MustParsePrefix("64:ff9b::/96"), "NAT64 (may wrap IPv4 IMDS)"},
		{netip.MustParsePrefix("64:ff9b:1::/48"), "NAT64 local-use"},
		{netip.MustParsePrefix("100::/64"), "Discard-only IPv6"},
		{netip.MustParsePrefix("2001::/32"), "Teredo"},
		{netip.MustParsePrefix("2001:db8::/32"), "Documentation IPv6"},
		{netip.MustParsePrefix("2002::/16"), "6to4"},
		{netip.MustParsePrefix("fc00::/7"), "IPv6 Unique Local Address (ULA / fd00:ec2::254 IMDS)"},
		{netip.MustParsePrefix("fe80::/10"), "IPv6 Link-Local address"},
		{netip.MustParsePrefix("ff00::/8"), "IPv6 Multicast"},
	}
)

// OAuthMetadata represents RFC 8414 / OIDC authorization server discovery metadata.
type OAuthMetadata struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint,omitempty"`
	TokenEndpoint         string   `json:"token_endpoint,omitempty"`
	JWKSURI               string   `json:"jwks_uri,omitempty"`
	RegistrationEndpoint  string   `json:"registration_endpoint,omitempty"`
	ScopesSupported       []string `json:"scopes_supported,omitempty"`
}

// OAuthDiscoveryConfig configures the fail-closed OAuth discovery gatekeeper.
type OAuthDiscoveryConfig struct {
	PinnedIssuer            string
	AllowedEndpointHosts    []string
	AllowLoopbackForTesting bool
	Timeout                 time.Duration
	Resolver                Resolver
	TLSClientConfig         *tls.Config
}

// ReturnURLPolicy configures dynamic OAuth return/callback URL validation.
type ReturnURLPolicy struct {
	AllowedHosts      []string
	AllowLoopbackHTTP bool
	Resolver          Resolver
	Timeout           time.Duration
}

// OAuthDiscoveryGatekeeper enforces pinned issuer, zero-redirect, and pre-dial IP SSRF controls.
type OAuthDiscoveryGatekeeper struct {
	cfg        OAuthDiscoveryConfig
	pinnedURL  *url.URL
	pinnedNorm string
	httpClient *http.Client
	resolver   Resolver
}

// CheckOAuthDialIP validates an IP address against RFC 1918, loopback, link-local, CGNAT, ULA, and IMDS blocks.
// Loopback addresses are rejected by default unless allowLoopback is explicitly true for local tests.
func CheckOAuthDialIP(addr netip.Addr, allowLoopback bool) (bool, string) {
	if !addr.IsValid() {
		return true, "invalid IP address"
	}
	if addr.Zone() != "" {
		return true, "zoned IPv6 address prohibited"
	}

	// Check IPv6-only transition/ULA/link-local prefixes before unmapping IPv4-mapped addresses.
	if addr.Is6() && !addr.Is4In6() {
		if allowLoopback && addr.IsLoopback() {
			return false, ""
		}
		for _, entry := range oauthBlockedPrefixes {
			if entry.prefix.Addr().Is6() && entry.prefix.Contains(addr) {
				return true, entry.reason
			}
		}
		if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
			return true, "non-public IPv6 address"
		}
		return false, ""
	}

	unmapped := addr.Unmap()
	if unmapped.IsLoopback() {
		if allowLoopback {
			return false, ""
		}
		return true, "Loopback address blocked by default"
	}
	for _, entry := range oauthBlockedPrefixes {
		if entry.prefix.Contains(unmapped) {
			return true, entry.reason
		}
	}
	if !unmapped.IsGlobalUnicast() || unmapped.IsPrivate() || unmapped.IsMulticast() || unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() || unmapped.IsUnspecified() {
		return true, "non-public IP address"
	}
	return false, ""
}

func netIPToAddr(ip net.IP) (netip.Addr, bool) {
	if ip == nil {
		return netip.Addr{}, false
	}
	if ip4 := ip.To4(); ip4 != nil {
		// Preserve IPv4-mapped IPv6 detection semantics while normalizing 16-byte v4 slices.
		addr, ok := netip.AddrFromSlice(ip4)
		return addr, ok
	}
	addr, ok := netip.AddrFromSlice(ip)
	return addr, ok
}

// NewOAuthSafeDialer builds a net.Dialer enforcing a pre-dial Control IP filter and 5s timeout.
func NewOAuthSafeDialer(allowLoopback bool, timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = DefaultOAuthTimeout
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return &ErrSSRFDetected{Target: address, Reason: fmt.Sprintf("invalid dial address: %v", err)}
			}
			if idx := strings.IndexByte(host, '%'); idx != -1 {
				host = host[:idx]
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return &ErrSSRFDetected{Target: address, IP: host, Reason: fmt.Sprintf("unparseable IP: %v", err)}
			}
			if blocked, reason := CheckOAuthDialIP(addr, allowLoopback); blocked {
				return &ErrSSRFDetected{Target: address, IP: addr.Unmap().String(), Reason: reason}
			}
			return nil
		},
	}
}

func isOAuthLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

func normalizeIssuerURL(raw string, allowLoopbackHTTP bool) (*url.URL, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", fmt.Errorf("%w: empty issuer URL", ErrInsecureOAuthIssuer)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, "", fmt.Errorf("%w: malformed issuer URL: %v", ErrInsecureOAuthIssuer, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, "", fmt.Errorf("%w: issuer URL must not contain userinfo, query, or fragment", ErrInsecureOAuthIssuer)
	}
	hostname := u.Hostname()
	if hostname == "" {
		return nil, "", fmt.Errorf("%w: missing hostname in issuer URL", ErrInsecureOAuthIssuer)
	}
	if strings.Contains(u.EscapedPath(), "..") {
		return nil, "", fmt.Errorf("%w: path traversal in issuer URL", ErrInsecureOAuthIssuer)
	}
	if scheme != "https" {
		if !(allowLoopbackHTTP && scheme == "http" && isOAuthLoopbackHost(hostname)) {
			return nil, "", fmt.Errorf("%w: https scheme required for issuer %q", ErrInsecureOAuthIssuer, raw)
		}
	}
	if strings.Contains(hostname, "%") {
		return nil, "", &ErrSSRFDetected{Target: raw, IP: hostname, Reason: "zoned IPv6 address prohibited"}
	}
	if ip, err := netip.ParseAddr(hostname); err == nil {
		if blocked, reason := CheckOAuthDialIP(ip, allowLoopbackHTTP && isOAuthLoopbackHost(hostname)); blocked {
			return nil, "", &ErrSSRFDetected{Target: raw, IP: ip.Unmap().String(), Reason: reason}
		}
	}

	hostNorm := strings.ToLower(hostname)
	if strings.Contains(hostNorm, ":") {
		hostNorm = "[" + hostNorm + "]"
	}
	port := u.Port()
	if port != "" && !((scheme == "https" && port == "443") || (scheme == "http" && port == "80")) {
		hostNorm += ":" + port
	}
	cleanPath := strings.TrimRight(u.EscapedPath(), "/")
	uCopy := *u
	uCopy.Scheme = scheme
	uCopy.Host = hostNorm
	uCopy.Path = cleanPath
	return &uCopy, scheme + "://" + hostNorm + cleanPath, nil
}

// ValidatePinnedIssuer enforces exact scheme, host, port, and path match between candidateIssuer and pinnedIssuer.
func ValidatePinnedIssuer(candidateIssuer, pinnedIssuer string, allowLoopbackHTTP bool) (*url.URL, error) {
	pinnedURL, pinnedNorm, err := normalizeIssuerURL(pinnedIssuer, allowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	candURL, candNorm, err := normalizeIssuerURL(candidateIssuer, allowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(candURL.Scheme, pinnedURL.Scheme) ||
		!strings.EqualFold(candURL.Hostname(), pinnedURL.Hostname()) ||
		effectivePort(candURL) != effectivePort(pinnedURL) ||
		candNorm != pinnedNorm {
		return nil, fmt.Errorf("%w: candidate %q != pinned %q", ErrOAuthIssuerMismatch, candNorm, pinnedNorm)
	}
	return candURL, nil
}

// NewOAuthDiscoveryGatekeeper constructs a fail-closed OAuth discovery client pinned to cfg.PinnedIssuer.
func NewOAuthDiscoveryGatekeeper(cfg OAuthDiscoveryConfig) (*OAuthDiscoveryGatekeeper, error) {
	pinnedURL, pinnedNorm, err := normalizeIssuerURL(cfg.PinnedIssuer, cfg.AllowLoopbackForTesting)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultOAuthTimeout
	}
	resolver := cfg.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	tlsCfg := cfg.TLSClientConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024},
		}
	} else {
		tlsCfg = tlsCfg.Clone()
	}

	allowLoopback := cfg.AllowLoopbackForTesting
	safeDialer := NewOAuthSafeDialer(allowLoopback, timeout)

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, &ErrSSRFDetected{Target: addr, Reason: splitErr.Error()}
			}
			hostLoopbackAllowed := allowLoopback && isOAuthLoopbackHost(host)

			var candidateIPs []netip.Addr
			if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
				candidateIPs = []netip.Addr{ip}
			} else {
				resolved, lookupErr := resolver.LookupIP(ctx, "ip", host)
				if lookupErr != nil {
					return nil, fmt.Errorf("oauth discovery DNS lookup failed for %q: %w", host, lookupErr)
				}
				if len(resolved) == 0 {
					return nil, ErrNoResolvableIP
				}
				for _, rIP := range resolved {
					if a, ok := netIPToAddr(rIP); ok {
						candidateIPs = append(candidateIPs, a)
					}
				}
			}
			if len(candidateIPs) == 0 {
				return nil, ErrNoResolvableIP
			}
			for _, ip := range candidateIPs {
				if blocked, reason := CheckOAuthDialIP(ip, hostLoopbackAllowed); blocked {
					return nil, &ErrSSRFDetected{Target: addr, IP: ip.Unmap().String(), Reason: reason}
				}
			}
			pinnedDialAddr := net.JoinHostPort(candidateIPs[0].Unmap().String(), port)
			return safeDialer.DialContext(ctx, network, pinnedDialAddr)
		},
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &OAuthDiscoveryGatekeeper{
		cfg:        cfg,
		pinnedURL:  pinnedURL,
		pinnedNorm: pinnedNorm,
		httpClient: client,
		resolver:   resolver,
	}, nil
}

// HTTPClient exposes the underlying fail-closed OAuth HTTP client (redirects disabled via ErrUseLastResponse).
func (g *OAuthDiscoveryGatekeeper) HTTPClient() *http.Client {
	return g.httpClient
}

func (g *OAuthDiscoveryGatekeeper) buildDiscoveryURL(target string) (*url.URL, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return url.Parse(g.pinnedNorm + "/.well-known/oauth-authorization-server")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed discovery URL: %v", ErrInsecureOAuthIssuer, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: discovery URL must not include userinfo, query, or fragment", ErrInsecureOAuthIssuer)
	}
	if scheme != g.pinnedURL.Scheme || !strings.EqualFold(u.Hostname(), g.pinnedURL.Hostname()) || effectivePort(u) != effectivePort(g.pinnedURL) {
		return nil, fmt.Errorf("%w: discovery host %s://%s does not match pinned issuer %s", ErrOAuthIssuerMismatch, scheme, u.Host, g.pinnedNorm)
	}
	cleanPath := strings.TrimRight(u.EscapedPath(), "/")
	if strings.Contains(cleanPath, "..") {
		return nil, fmt.Errorf("%w: path traversal in discovery URL", ErrInsecureOAuthIssuer)
	}
	issuerPath := strings.TrimRight(g.pinnedURL.EscapedPath(), "/")
	if cleanPath == issuerPath {
		return url.Parse(g.pinnedNorm + "/.well-known/oauth-authorization-server")
	}
	allowedPaths := []string{
		"/.well-known/oauth-authorization-server",
		"/.well-known/openid-configuration",
	}
	if issuerPath != "" {
		allowedPaths = append(allowedPaths,
			"/.well-known/oauth-authorization-server"+issuerPath,
			issuerPath+"/.well-known/openid-configuration",
			issuerPath+"/.well-known/oauth-authorization-server",
		)
	}
	matched := false
	for _, ap := range allowedPaths {
		if cleanPath == ap {
			matched = true
			break
		}
	}
	if !matched {
		return nil, fmt.Errorf("%w: non-standard OAuth discovery path %q", ErrOAuthMetadataInvalid, cleanPath)
	}
	return u, nil
}

// DiscoverMetadata fetches and validates OAuth authorization server metadata from the pinned issuer.
// Fails closed on issuer mismatch, HTTP redirects, blocked IPs, oversized payloads, or poisoned metadata endpoints.
func (g *OAuthDiscoveryGatekeeper) DiscoverMetadata(ctx context.Context, targetURL string) (*OAuthMetadata, error) {
	discURL, err := g.buildDiscoveryURL(targetURL)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("%w: server returned HTTP %d redirect", ErrOAuthRedirectBlocked, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: unexpected HTTP status %d from discovery endpoint", ErrOAuthMetadataInvalid, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxOAuthMetadataBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed reading OAuth discovery metadata: %w", err)
	}
	if len(body) > MaxOAuthMetadataBytes {
		return nil, ErrOAuthResponseTooLarge
	}

	return g.ValidateMetadataPayload(ctx, body)
}

// ValidateMetadataPayload verifies parsed OAuth metadata JSON against the pinned issuer and SSRF rules.
func (g *OAuthDiscoveryGatekeeper) ValidateMetadataPayload(ctx context.Context, rawJSON []byte) (*OAuthMetadata, error) {
	var meta OAuthMetadata
	if err := strictJSONUnmarshal(rawJSON, &meta); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOAuthMetadataInvalid, err)
	}
	if _, err := ValidatePinnedIssuer(meta.Issuer, g.pinnedNorm, g.cfg.AllowLoopbackForTesting); err != nil {
		return nil, err
	}

	endpoints := []struct {
		name string
		raw  string
	}{
		{"authorization_endpoint", meta.AuthorizationEndpoint},
		{"token_endpoint", meta.TokenEndpoint},
		{"jwks_uri", meta.JWKSURI},
		{"registration_endpoint", meta.RegistrationEndpoint},
	}
	for _, ep := range endpoints {
		if strings.TrimSpace(ep.raw) == "" {
			continue
		}
		if err := g.validateMetadataEndpoint(ctx, ep.name, ep.raw); err != nil {
			return nil, err
		}
	}
	return &meta, nil
}

func matchAllowedHostPort(u *url.URL, defaultPort string, allowedHosts []string) bool {
	hostname := strings.ToLower(u.Hostname())
	port := effectivePort(u)
	if port == "" {
		port = defaultPort
	}
	hostNorm := hostname
	if strings.Contains(hostNorm, ":") {
		hostNorm = "[" + hostNorm + "]"
	}
	hostPort := hostNorm + ":" + port

	for _, rawAllowed := range allowedHosts {
		a := strings.ToLower(strings.TrimSpace(rawAllowed))
		if a == "" {
			continue
		}
		if strings.Contains(a, ":") && !(strings.HasPrefix(a, "[") && strings.HasSuffix(a, "]")) {
			if a == hostPort {
				return true
			}
		} else if a == hostNorm && port == defaultPort {
			return true
		}
	}
	return false
}

func (g *OAuthDiscoveryGatekeeper) validateMetadataEndpoint(ctx context.Context, field, rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("%w: invalid %s: %v", ErrOAuthMetadataInvalid, field, err)
	}
	scheme := strings.ToLower(u.Scheme)
	hostname := u.Hostname()
	if hostname == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%w: unsafe %s URL", ErrOAuthMetadataInvalid, field)
	}
	if strings.Contains(u.EscapedPath(), "..") {
		return fmt.Errorf("%w: path traversal in %s URL", ErrOAuthMetadataInvalid, field)
	}
	if strings.Contains(hostname, "%") {
		return &ErrSSRFDetected{Target: rawURL, IP: hostname, Reason: "zoned IPv6 address prohibited"}
	}
	if scheme != "https" {
		if !(g.cfg.AllowLoopbackForTesting && scheme == "http" && isOAuthLoopbackHost(hostname)) {
			return fmt.Errorf("%w: %s must use https scheme", ErrOAuthMetadataInvalid, field)
		}
	}

	hostAllowed := strings.EqualFold(hostname, g.pinnedURL.Hostname()) && effectivePort(u) == effectivePort(g.pinnedURL)
	if !hostAllowed && len(g.cfg.AllowedEndpointHosts) > 0 {
		hostAllowed = matchAllowedHostPort(u, "443", g.cfg.AllowedEndpointHosts)
	}
	if !hostAllowed {
		return fmt.Errorf("%w: %s host %q does not match pinned issuer or allowed hosts", ErrOAuthIssuerMismatch, field, hostname)
	}

	return checkHostNotBlocked(ctx, g.resolver, hostname, rawURL, g.cfg.AllowLoopbackForTesting && isOAuthLoopbackHost(hostname))
}

// ValidateReturnURL enforces fail-closed SSRF and host-allowlist validation on dynamic OAuth return/callback URLs.
func ValidateReturnURL(ctx context.Context, rawReturnURL string, policy ReturnURLPolicy) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawReturnURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty return URL", ErrOAuthReturnURLDenied)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed return URL: %v", ErrOAuthReturnURLDenied, err)
	}
	scheme := strings.ToLower(u.Scheme)
	hostname := u.Hostname()
	if hostname == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%w: return URL must have host and must not contain userinfo or fragment", ErrOAuthReturnURLDenied)
	}
	if strings.Contains(u.EscapedPath(), "..") {
		return nil, fmt.Errorf("%w: path traversal in return URL", ErrOAuthReturnURLDenied)
	}
	if strings.Contains(hostname, "%") {
		return nil, &ErrSSRFDetected{Target: trimmed, IP: hostname, Reason: "zoned IPv6 address prohibited"}
	}
	if scheme != "https" {
		if !(policy.AllowLoopbackHTTP && scheme == "http" && isOAuthLoopbackHost(hostname)) {
			return nil, fmt.Errorf("%w: https scheme required for return URL", ErrOAuthReturnURLDenied)
		}
	}

	if ip, err := netip.ParseAddr(hostname); err == nil {
		if blocked, reason := CheckOAuthDialIP(ip, policy.AllowLoopbackHTTP && isOAuthLoopbackHost(hostname)); blocked {
			return nil, &ErrSSRFDetected{Target: trimmed, IP: ip.Unmap().String(), Reason: reason}
		}
	}

	if len(policy.AllowedHosts) == 0 && !(policy.AllowLoopbackHTTP && isOAuthLoopbackHost(hostname)) {
		return nil, fmt.Errorf("%w: no allowed return hosts configured", ErrOAuthReturnURLDenied)
	}
	if len(policy.AllowedHosts) > 0 {
		defaultPort := "443"
		if scheme == "http" {
			defaultPort = "80"
		}
		if !matchAllowedHostPort(u, defaultPort, policy.AllowedHosts) {
			return nil, fmt.Errorf("%w: host %q is not in return URL allowlist", ErrOAuthReturnURLDenied, hostname)
		}
	}

	resolver := policy.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	timeout := policy.Timeout
	if timeout <= 0 {
		timeout = DefaultOAuthTimeout
	}
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := checkHostNotBlocked(checkCtx, resolver, hostname, trimmed, policy.AllowLoopbackHTTP && isOAuthLoopbackHost(hostname)); err != nil {
		return nil, err
	}
	return u, nil
}

func checkHostNotBlocked(ctx context.Context, resolver Resolver, hostname, target string, allowLoopback bool) error {
	if ip, err := netip.ParseAddr(hostname); err == nil {
		if blocked, reason := CheckOAuthDialIP(ip, allowLoopback); blocked {
			return &ErrSSRFDetected{Target: target, IP: ip.Unmap().String(), Reason: reason}
		}
		return nil
	}
	if resolver == nil {
		return nil
	}
	ips, err := resolver.LookupIP(ctx, "ip", hostname)
	if err != nil {
		return fmt.Errorf("%w: DNS resolution failed for %q: %v", ErrOAuthReturnURLDenied, hostname, err)
	}
	if len(ips) == 0 {
		return ErrNoResolvableIP
	}
	for _, rIP := range ips {
		addr, ok := netIPToAddr(rIP)
		if !ok {
			return &ErrSSRFDetected{Target: target, Reason: "invalid resolved IP"}
		}
		if blocked, reason := CheckOAuthDialIP(addr, allowLoopback); blocked {
			return &ErrSSRFDetected{Target: target, IP: addr.Unmap().String(), Reason: reason}
		}
	}
	return nil
}

func hasDuplicateJSONKeys(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	type frame struct {
		isObj      bool
		expectKey  bool
		seenFields map[string]bool
	}
	var stack []frame

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return false
		}
		if err != nil {
			return true
		}

		if len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.isObj && top.expectKey {
				if delim, ok := tok.(json.Delim); ok && delim == '}' {
					stack = stack[:len(stack)-1]
					if len(stack) > 0 && stack[len(stack)-1].isObj {
						stack[len(stack)-1].expectKey = true
					}
					continue
				}
				keyStr, ok := tok.(string)
				if !ok || top.seenFields[keyStr] {
					return true
				}
				top.seenFields[keyStr] = true
				top.expectKey = false
				continue
			}
		}

		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{':
				stack = append(stack, frame{isObj: true, expectKey: true, seenFields: make(map[string]bool)})
			case '[':
				stack = append(stack, frame{isObj: false})
			case ']', '}':
				if len(stack) == 0 {
					return true
				}
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].isObj {
					stack[len(stack)-1].expectKey = true
				}
			}
			continue
		}

		if len(stack) > 0 && stack[len(stack)-1].isObj {
			stack[len(stack)-1].expectKey = true
		}
	}
}

func strictJSONUnmarshal(data []byte, dst any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return errors.New("empty JSON payload")
	}
	if hasDuplicateJSONKeys(trimmed) {
		return errors.New("duplicate JSON object keys rejected")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing data in JSON payload")
	}
	return nil
}
