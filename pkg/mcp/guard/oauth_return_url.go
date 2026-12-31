package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// ValidateReturnURL enforces fail-closed SSRF and host-allowlist validation on dynamic OAuth return/callback URLs.
func ValidateReturnURL(ctx context.Context, rawReturnURL string, policy ReturnURLPolicy) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawReturnURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty return URL", ErrOAuthReturnURLDenied)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed return URL: %w", ErrOAuthReturnURLDenied, err)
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
		if !policy.AllowLoopbackHTTP || scheme != "http" || !isOAuthLoopbackHost(hostname) {
			return nil, fmt.Errorf("%w: https scheme required for return URL", ErrOAuthReturnURLDenied)
		}
	}

	if ip, err := netip.ParseAddr(hostname); err == nil {
		if blocked, reason := CheckOAuthDialIP(ip, policy.AllowLoopbackHTTP && isOAuthLoopbackHost(hostname)); blocked {
			return nil, &ErrSSRFDetected{Target: trimmed, IP: ip.Unmap().String(), Reason: reason}
		}
	}

	if len(policy.AllowedHosts) == 0 && (!policy.AllowLoopbackHTTP || !isOAuthLoopbackHost(hostname)) {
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
		return fmt.Errorf("%w: DNS resolution failed for %q: %w", ErrOAuthReturnURLDenied, hostname, err)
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
