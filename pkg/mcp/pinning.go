package mcp

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const (
	// MaxToolSchemaPayloadBytes caps MCP tool schema payloads at 256 KiB (RFC-2026-12-23-104).
	MaxToolSchemaPayloadBytes = 256 * 1024

	// ToolPinSchemaVersion identifies the persisted ToolPin manifest format.
	ToolPinSchemaVersion = "conjoiner-mcp-pins-v1"

	pinLockSuffix = ".lock"
)

var (
	// ErrSchemaPinMismatch indicates a tools/list entry drifted from its pinned canonical SHA-512 hash.
	ErrSchemaPinMismatch = errors.New("mcp tool schema pin mismatch")
	// ErrSchemaUnpinned indicates an MCP tool is missing from the configured ToolPin store.
	ErrSchemaUnpinned = errors.New("mcp tool missing from schema pin store")
	// ErrSchemaSmuggling indicates disallowed control, bidi, or Plane-14 smuggling runes in a tool schema.
	ErrSchemaSmuggling = errors.New("mcp tool schema contains disallowed control or invisible smuggling characters")
	// ErrSchemaTooLarge indicates an MCP tool schema exceeded MaxToolSchemaPayloadBytes.
	ErrSchemaTooLarge = errors.New("mcp tool schema payload exceeds 256 KiB limit")
	// ErrInvalidPinConfig indicates a malformed ToolPin or pin manifest file.
	ErrInvalidPinConfig = errors.New("invalid mcp tool pin configuration")
	// ErrOAuthIssuerMismatch indicates an OAuth issuer did not match the pinned issuer.
	ErrOAuthIssuerMismatch = errors.New("pinned oauth issuer mismatch")

	pinFileMu sync.Mutex
)

// ToolPin pins a single MCP tool's canonical JCS SHA-512 schema digest and optional OAuth issuer.
type ToolPin struct {
	ServerID     string `json:"server_id"`
	ToolName     string `json:"tool_name"`
	SchemaSHA512 string `json:"schema_sha512"` // SHA-512 of canonical JCS tools/list entry
	OAuthIssuer  string `json:"oauth_issuer,omitempty"`
}

// ToolPinManifest is the on-disk JSON manifest storing pinned MCP tool hashes.
type ToolPinManifest struct {
	SchemaVersion string    `json:"schema_version"`
	Pins          []ToolPin `json:"pins"`
}

// PinStore provides an immutable read-only view of pinned MCP tools on the hot path.
type PinStore struct {
	serverID string
	pins     map[string]ToolPin // keyed by canonical tool name
}

func isValidSHA512Hex(s string) bool {
	if len(s) != sha512.Size*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isLoopbackHostname(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// NormalizePinnedOAuthIssuer validates and normalizes a pinned OAuth issuer URL.
// Enforces https:// unless allowLoopbackHTTP is explicitly true for a literal loopback host.
func NormalizePinnedOAuthIssuer(rawIssuer string, allowLoopbackHTTP bool) (string, error) {
	trimmed := strings.TrimSpace(rawIssuer)
	if trimmed == "" {
		return "", nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: malformed oauth_issuer %q: %v", ErrInvalidPinConfig, rawIssuer, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: oauth_issuer %q must not contain userinfo, query, or fragment", ErrInvalidPinConfig, rawIssuer)
	}
	hostname := u.Hostname()
	if hostname == "" {
		return "", fmt.Errorf("%w: oauth_issuer %q missing hostname", ErrInvalidPinConfig, rawIssuer)
	}
	if scheme != "https" {
		if !(allowLoopbackHTTP && scheme == "http" && isLoopbackHostname(hostname)) {
			return "", fmt.Errorf("%w: oauth_issuer %q must use https scheme", ErrInvalidPinConfig, rawIssuer)
		}
	}

	host := strings.ToLower(hostname)
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port != "" && !((scheme == "https" && port == "443") || (scheme == "http" && port == "80")) {
		host += ":" + port
	}
	cleanPath := strings.TrimRight(u.EscapedPath(), "/")
	if strings.Contains(cleanPath, "..") {
		return "", fmt.Errorf("%w: path traversal in oauth_issuer %q", ErrInvalidPinConfig, rawIssuer)
	}
	return scheme + "://" + host + cleanPath, nil
}

func validatePinEntry(pin ToolPin, allowLoopbackIssuer bool) (ToolPin, error) {
	serverID := strings.TrimSpace(pin.ServerID)
	if serverID == "" {
		return ToolPin{}, fmt.Errorf("%w: server_id is required", ErrInvalidPinConfig)
	}
	toolName := CanonicalizeToolText(strings.TrimSpace(pin.ToolName))
	if toolName == "" {
		return ToolPin{}, fmt.Errorf("%w: tool_name is required", ErrInvalidPinConfig)
	}
	hashHex := strings.ToLower(strings.TrimSpace(pin.SchemaSHA512))
	if !isValidSHA512Hex(hashHex) {
		return ToolPin{}, fmt.Errorf("%w: schema_sha512 for %q must be 128 hex characters", ErrInvalidPinConfig, toolName)
	}
	normIssuer, err := NormalizePinnedOAuthIssuer(pin.OAuthIssuer, allowLoopbackIssuer)
	if err != nil {
		return ToolPin{}, err
	}
	return ToolPin{
		ServerID:     serverID,
		ToolName:     toolName,
		SchemaSHA512: hashHex,
		OAuthIssuer:  normIssuer,
	}, nil
}

// NewImmutablePinStore creates an immutable read-only PinStore for serverID.
func NewImmutablePinStore(serverID string, pins []ToolPin) (*PinStore, error) {
	sid := strings.TrimSpace(serverID)
	if sid == "" {
		return nil, fmt.Errorf("%w: serverID is required", ErrInvalidPinConfig)
	}
	m := make(map[string]ToolPin, len(pins))
	for _, rawPin := range pins {
		p, err := validatePinEntry(rawPin, false)
		if err != nil {
			return nil, err
		}
		if p.ServerID != sid {
			continue
		}
		if _, dup := m[p.ToolName]; dup {
			return nil, fmt.Errorf("%w: duplicate pin for tool %q on server %q", ErrInvalidPinConfig, p.ToolName, sid)
		}
		m[p.ToolName] = p
	}
	if len(pins) > 0 && len(m) == 0 {
		return nil, fmt.Errorf("%w: no pins matched server_id %q", ErrInvalidPinConfig, sid)
	}
	return &PinStore{serverID: sid, pins: m}, nil
}

// LoadPinStore safely loads an immutable PinStore from filePath under os.OpenRoot + O_NOFOLLOW confinement.
// If serverID is empty and all pins in the manifest share one server_id, that server_id is used.
func LoadPinStore(filePath, serverID string) (*PinStore, error) {
	data, err := readPinManifestSafe(filePath)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxToolSchemaPayloadBytes*16 {
		return nil, fmt.Errorf("%w: pin manifest exceeds max size", ErrInvalidPinConfig)
	}
	if hasDuplicateJSONKeys(data) {
		return nil, fmt.Errorf("%w: pin manifest contains duplicate JSON keys", ErrInvalidPinConfig)
	}

	var manifest ToolPinManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("%w: malformed pin manifest: %v", ErrInvalidPinConfig, err)
	}
	if manifest.SchemaVersion != "" && manifest.SchemaVersion != ToolPinSchemaVersion {
		return nil, fmt.Errorf("%w: unsupported schema_version %q", ErrInvalidPinConfig, manifest.SchemaVersion)
	}

	sid := strings.TrimSpace(serverID)
	if sid == "" {
		seenServers := make(map[string]struct{})
		for _, p := range manifest.Pins {
			s := strings.TrimSpace(p.ServerID)
			if s != "" {
				seenServers[s] = struct{}{}
				sid = s
			}
		}
		if len(seenServers) != 1 {
			return nil, fmt.Errorf("%w: serverID must be specified when pin manifest has %d servers", ErrInvalidPinConfig, len(seenServers))
		}
	}

	return NewImmutablePinStore(sid, manifest.Pins)
}

func readPinManifestSafe(filePath string) ([]byte, error) {
	trimmed := strings.TrimSpace(filePath)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty pin file path", ErrInvalidPinConfig)
	}
	cleaned := filepath.Clean(trimmed)
	dir := filepath.Dir(cleaned)
	base := filepath.Base(cleaned)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return nil, fmt.Errorf("%w: invalid pin file path %q", ErrInvalidPinConfig, filePath)
	}

	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, fmt.Errorf("%w: refusing symlinked or non-directory pin directory %s", ErrInvalidPinConfig, dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	return readPinManifestInRoot(root, base, cleaned)
}

func readPinManifestInRoot(root *os.Root, base, displayPath string) ([]byte, error) {
	lfi, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: refusing symlinked or non-regular pin file %s", ErrInvalidPinConfig, displayPath)
	}
	f, err := root.OpenFile(base, os.O_RDONLY|openNoFollowFlag, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	fdInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fdInfo.Mode().IsRegular() || !os.SameFile(lfi, fdInfo) {
		return nil, fmt.Errorf("%w: pin file %s identity changed during open", ErrInvalidPinConfig, displayPath)
	}
	if fdInfo.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("%w: refusing group/world-writable pin file %s (mode %04o)", ErrInvalidPinConfig, displayPath, fdInfo.Mode().Perm())
	}
	return io.ReadAll(io.LimitReader(f, MaxToolSchemaPayloadBytes*16+1))
}

// UpsertToolPin atomically inserts or updates a ToolPin in filePath under os.OpenRoot,
// O_NOFOLLOW, advisory flock serialization, and 0600 temp-file + rename.
func UpsertToolPin(filePath string, pin ToolPin) error {
	return UpsertToolPins(filePath, []ToolPin{pin})
}

// UpsertToolPins atomically inserts or updates multiple ToolPins in filePath under advisory flock
// and 0600 temp-file + rename (N=8 multi-worktree concurrency safe).
func UpsertToolPins(filePath string, pins []ToolPin) error {
	if len(pins) == 0 {
		return nil
	}
	validated := make([]ToolPin, 0, len(pins))
	for _, p := range pins {
		vp, err := validatePinEntry(p, false)
		if err != nil {
			return err
		}
		validated = append(validated, vp)
	}

	trimmed := strings.TrimSpace(filePath)
	if trimmed == "" {
		return fmt.Errorf("%w: empty pin file path", ErrInvalidPinConfig)
	}
	cleaned := filepath.Clean(trimmed)
	dir := filepath.Dir(cleaned)
	base := filepath.Base(cleaned)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return fmt.Errorf("%w: invalid pin file path %q", ErrInvalidPinConfig, filePath)
	}

	pinFileMu.Lock()
	defer pinFileMu.Unlock()

	root, err := openConfinedPinDir(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	lockName := "." + base + pinLockSuffix
	lockF, err := root.OpenFile(lockName, os.O_CREATE|os.O_RDWR|openNoFollowFlag, 0600)
	if err != nil {
		return fmt.Errorf("failed opening pin lock file: %w", err)
	}
	defer func() { _ = lockF.Close() }()
	if err := lockFile(lockF); err != nil {
		return fmt.Errorf("failed acquiring pin lock: %w", err)
	}
	defer unlockFile(lockF)

	manifest, err := loadAndMergePinManifest(root, base, cleaned, validated)
	if err != nil {
		return err
	}
	return writeTempAndRenamePinManifest(root, base, manifest)
}

func openConfinedPinDir(dir string) (*os.Root, error) {
	if lfi, err := os.Lstat(dir); err == nil && (lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir()) {
		return nil, fmt.Errorf("%w: refusing symlinked or non-directory pin directory %s", ErrInvalidPinConfig, dir)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, fmt.Errorf("%w: refusing symlinked or non-directory pin directory %s", ErrInvalidPinConfig, dir)
	}
	return os.OpenRoot(dir)
}

func loadAndMergePinManifest(root *os.Root, base, cleaned string, validated []ToolPin) (ToolPinManifest, error) {
	manifest := ToolPinManifest{SchemaVersion: ToolPinSchemaVersion}
	data, readErr := readPinManifestInRoot(root, base, cleaned)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return manifest, fmt.Errorf("failed reading existing pins %s: %w", cleaned, readErr)
	}
	if readErr == nil && len(bytes.TrimSpace(data)) > 0 {
		if hasDuplicateJSONKeys(data) {
			return manifest, fmt.Errorf("%w: existing pin manifest %s has duplicate JSON keys", ErrInvalidPinConfig, cleaned)
		}
		if err := json.Unmarshal(data, &manifest); err != nil {
			return manifest, fmt.Errorf("%w: corrupt pin manifest %s: %w", ErrInvalidPinConfig, cleaned, err)
		}
		if manifest.SchemaVersion == "" {
			manifest.SchemaVersion = ToolPinSchemaVersion
		}
	}

	index := make(map[string]int, len(manifest.Pins))
	for i, existing := range manifest.Pins {
		index[existing.ServerID+"\x00"+existing.ToolName] = i
	}
	for _, vp := range validated {
		key := vp.ServerID + "\x00" + vp.ToolName
		if idx, exists := index[key]; exists {
			manifest.Pins[idx] = vp
		} else {
			index[key] = len(manifest.Pins)
			manifest.Pins = append(manifest.Pins, vp)
		}
	}

	sort.Slice(manifest.Pins, func(i, j int) bool {
		if manifest.Pins[i].ServerID != manifest.Pins[j].ServerID {
			return manifest.Pins[i].ServerID < manifest.Pins[j].ServerID
		}
		return manifest.Pins[i].ToolName < manifest.Pins[j].ToolName
	})
	return manifest, nil
}

func writeTempAndRenamePinManifest(root *os.Root, base string, manifest ToolPinManifest) error {
	out, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')

	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return fmt.Errorf("failed generating temp pin suffix: %w", err)
	}
	tmpName := fmt.Sprintf(".%s.tmp.%s", base, hex.EncodeToString(randBuf[:]))
	tmp, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|openNoFollowFlag, 0600)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = root.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmpName, base); err != nil {
		return err
	}
	renamed = true
	return nil
}

// ServerID returns the PinStore's bound MCP server ID.
func (s *PinStore) ServerID() string {
	if s == nil {
		return ""
	}
	return s.serverID
}

func canonicalPinnedLookupKey(toolName string) (string, bool) {
	trimmed := strings.TrimSpace(toolName)
	if trimmed == "" {
		return "", false
	}
	for _, r := range trimmed {
		if isDisallowedSchemaRune(r) {
			return "", false
		}
	}
	if trimmed != CanonicalizeToolText(trimmed) {
		return "", false
	}
	return trimmed, true
}

// HasPin returns true if a pin exists for toolName (requiring exact canonical form without smuggling runes).
func (s *PinStore) HasPin(toolName string) bool {
	if s == nil {
		return false
	}
	key, ok := canonicalPinnedLookupKey(toolName)
	if !ok {
		return false
	}
	_, exists := s.pins[key]
	return exists
}

// GetPin returns the immutable ToolPin for toolName if present (requiring exact canonical form).
func (s *PinStore) GetPin(toolName string) (ToolPin, bool) {
	if s == nil {
		return ToolPin{}, false
	}
	key, ok := canonicalPinnedLookupKey(toolName)
	if !ok {
		return ToolPin{}, false
	}
	p, exists := s.pins[key]
	return p, exists
}

// ValidateToolEntryPayload validates size, duplicate keys, smuggling runes, prompt injection,
// and object/name structure for a raw JSON tool definition.
func ValidateToolEntryPayload(rawToolJSON []byte) (string, []byte, error) {
	trimmed := bytes.TrimSpace(rawToolJSON)
	if len(trimmed) == 0 {
		return "", nil, fmt.Errorf("%w: empty tool entry", ErrInvalidPinConfig)
	}
	if len(trimmed) > MaxToolSchemaPayloadBytes {
		return "", nil, fmt.Errorf("%w: got %d bytes", ErrSchemaTooLarge, len(trimmed))
	}
	if hasDuplicateJSONKeys(trimmed) {
		return "", nil, fmt.Errorf("%w: tool entry has duplicate JSON keys", ErrSchemaPinMismatch)
	}

	var decoded any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		return "", nil, fmt.Errorf("%w: invalid tool JSON: %v", ErrInvalidPinConfig, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return "", nil, fmt.Errorf("%w: unexpected trailing JSON data", ErrInvalidPinConfig)
	}
	if smuggling, reason := scanSmugglingRunes(decoded); smuggling {
		return "", nil, fmt.Errorf("%w: %s", ErrSchemaSmuggling, reason)
	}
	if injected, reason := DetectJSONPromptInjection(trimmed); injected {
		return "", nil, fmt.Errorf("%w: %s", ErrSchemaSmuggling, reason)
	}

	obj, ok := decoded.(map[string]any)
	if !ok {
		return "", nil, fmt.Errorf("%w: tool entry must be a JSON object", ErrInvalidPinConfig)
	}
	rawName, _ := obj["name"].(string)
	toolName := CanonicalizeToolText(strings.TrimSpace(rawName))
	if toolName == "" {
		return "", nil, fmt.Errorf("%w: tool entry missing name", ErrInvalidPinConfig)
	}
	return toolName, trimmed, nil
}

// VerifyToolEntry verifies a single raw JSON `tools/list` entry against the PinStore.
// Fails closed on oversized payloads (>256 KiB), duplicate keys, smuggling runes,
// prompt injection, missing pins, or constant-time SHA-512 hash mismatch.
func (s *PinStore) VerifyToolEntry(rawToolJSON []byte) error {
	if s == nil {
		return fmt.Errorf("%w: nil pin store", ErrInvalidPinConfig)
	}
	toolName, trimmed, err := ValidateToolEntryPayload(rawToolJSON)
	if err != nil {
		return err
	}

	pin, exists := s.pins[toolName]
	if !exists {
		return fmt.Errorf("%w: %s (server=%s)", ErrSchemaUnpinned, toolName, s.serverID)
	}

	actualHash, err := CanonicalToolSchemaSHA512(trimmed)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(actualHash), []byte(pin.SchemaSHA512)) != 1 {
		return fmt.Errorf("%w: tool %q hash %s != pinned %s", ErrSchemaPinMismatch, toolName, actualHash, pin.SchemaSHA512)
	}
	return nil
}

// VerifyToolListResult verifies every tool entry in a `tools/list` JSON-RPC result object.
func (s *PinStore) VerifyToolListResult(resultJSON []byte) error {
	trimmed := bytes.TrimSpace(resultJSON)
	if len(trimmed) > MaxToolSchemaPayloadBytes*16 {
		return fmt.Errorf("%w: tools/list result exceeds max size", ErrSchemaTooLarge)
	}
	if hasDuplicateJSONKeys(trimmed) {
		return fmt.Errorf("%w: tools/list result has duplicate JSON keys", ErrSchemaPinMismatch)
	}
	var raw struct {
		Tools []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return fmt.Errorf("%w: invalid tools/list result: %v", ErrInvalidPinConfig, err)
	}
	for _, entry := range raw.Tools {
		if err := s.VerifyToolEntry(entry); err != nil {
			return err
		}
	}
	return nil
}

// VerifyOAuthIssuer enforces exact match against the tool's pinned OAuth issuer if present.
func (s *PinStore) VerifyOAuthIssuer(toolName, actualIssuer string, allowLoopbackHTTP bool) error {
	pin, ok := s.GetPin(toolName)
	if !ok {
		return fmt.Errorf("%w: %s", ErrSchemaUnpinned, toolName)
	}
	if pin.OAuthIssuer == "" {
		return nil
	}
	normActual, err := NormalizePinnedOAuthIssuer(actualIssuer, allowLoopbackHTTP)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrOAuthIssuerMismatch, err)
	}
	if subtle.ConstantTimeCompare([]byte(normActual), []byte(pin.OAuthIssuer)) != 1 {
		return fmt.Errorf("%w: got %q, expected pinned %q", ErrOAuthIssuerMismatch, normActual, pin.OAuthIssuer)
	}
	return nil
}
