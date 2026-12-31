package token

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	// ErrInvalidRevocationTarget indicates empty identifier when attempting revocation.
	ErrInvalidRevocationTarget = errors.New("revocation identifier cannot be empty")
)

// RevocationEntry stores an expiration timestamp and optional forensic reason.
type RevocationEntry struct {
	ExpiresAt time.Time `json:"expires_at"`
	Reason    string    `json:"reason,omitempty"`
}

// RevocationStore defines an interface for managing and querying revoked tokens and sessions.
type RevocationStore interface {
	Revoke(jti string, expiresAt time.Time) error
	RevokeWithReason(jti string, expiresAt time.Time, reason string) error
	RevokeSession(sessionID string, expiresAt time.Time) error
	RevokeSubject(subject string, expiresAt time.Time) error
	IsRevoked(jti string, sessionID string, subject string) bool
	ActiveRevocationsCount() int
}

// DefaultRevocationStore is the package-level shared in-memory revocation store.
var DefaultRevocationStore RevocationStore = NewMemoryRevocationStore()

type revocationShard struct {
	mu      sync.RWMutex
	entries map[string]RevocationEntry
}

// MemoryRevocationStore provides a 16-way sharded, thread-safe in-memory RevocationStore.
type MemoryRevocationStore struct {
	shards [numReplayShards]revocationShard
}

// NewMemoryRevocationStore initializes a sharded in-memory revocation store.
func NewMemoryRevocationStore() *MemoryRevocationStore {
	s := &MemoryRevocationStore{}
	for i := range s.shards {
		s.shards[i] = revocationShard{
			entries: make(map[string]RevocationEntry),
		}
	}
	return s
}

func (s *MemoryRevocationStore) getShard(key string) *revocationShard {
	_, idx := digestReplayKey(key)
	return &s.shards[idx]
}

// Revoke records a specific JTI as revoked until expiresAt.
func (s *MemoryRevocationStore) Revoke(jti string, expiresAt time.Time) error {
	return s.RevokeWithReason(jti, expiresAt, "")
}

// RevokeWithReason records a specific JTI as revoked until expiresAt with an explanatory reason.
func (s *MemoryRevocationStore) RevokeWithReason(jti string, expiresAt time.Time, reason string) error {
	jti = strings.TrimSpace(jti)
	if jti == "" {
		return ErrInvalidRevocationTarget
	}
	return s.setEntry("jti:"+jti, expiresAt, reason)
}

// RevokeSession records all tokens within sessionID as revoked until expiresAt.
func (s *MemoryRevocationStore) RevokeSession(sessionID string, expiresAt time.Time) error {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return ErrInvalidRevocationTarget
	}
	return s.setEntry("sid:"+sessionID, expiresAt, "")
}

// RevokeSubject records all tokens issued to a subject as revoked until expiresAt.
func (s *MemoryRevocationStore) RevokeSubject(subject string, expiresAt time.Time) error {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return ErrInvalidRevocationTarget
	}
	return s.setEntry("sub:"+subject, expiresAt, "")
}

func (s *MemoryRevocationStore) setEntry(key string, expiresAt time.Time, reason string) error {
	shard := s.getShard(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	shard.entries[key] = RevocationEntry{
		ExpiresAt: expiresAt,
		Reason:    reason,
	}

	// Incremental O(1) bounded expiry eviction
	now := time.Now().UTC()
	sampled := 0
	for k, entry := range shard.entries {
		if !now.Before(entry.ExpiresAt) {
			delete(shard.entries, k)
		}
		sampled++
		if sampled >= incrementalEvictionSample {
			break
		}
	}

	return nil
}

// IsRevoked checks if the given JTI, SessionID, or Subject has been revoked.
// Returns true if ANY of the three match an active revocation entry.
func (s *MemoryRevocationStore) IsRevoked(jti string, sessionID string, subject string) bool {
	now := time.Now().UTC()

	checkKey := func(key string) bool {
		if key == "" {
			return false
		}
		shard := s.getShard(key)
		shard.mu.RLock()
		defer shard.mu.RUnlock()

		if entry, exists := shard.entries[key]; exists {
			if now.Before(entry.ExpiresAt) {
				return true
			}
		}
		return false
	}

	if jti != "" && checkKey("jti:"+strings.TrimSpace(jti)) {
		return true
	}
	if sessionID != "" && checkKey("sid:"+strings.TrimSpace(sessionID)) {
		return true
	}
	if subject != "" && checkKey("sub:"+strings.TrimSpace(subject)) {
		return true
	}

	return false
}

// ActiveRevocationsCount returns the count of active, non-expired revocations.
func (s *MemoryRevocationStore) ActiveRevocationsCount() int {
	now := time.Now().UTC()
	total := 0
	for i := range s.shards {
		shard := &s.shards[i]
		shard.mu.RLock()
		for _, entry := range shard.entries {
			if now.Before(entry.ExpiresAt) {
				total++
			}
		}
		shard.mu.RUnlock()
	}
	return total
}

// PersistentRevocationRecord represents an on-disk revocation entry.
// SessionID scopes the revocation to a single session/worktree when non-empty;
// an empty SessionID represents a global (--all-sessions) revocation.
type PersistentRevocationRecord struct {
	Target    string    `json:"target"` // "jti:...", "sid:...", "sub:..."
	SessionID string    `json:"session_id,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
	Reason    string    `json:"reason,omitempty"`
}

const (
	maxRevocationsFileBytes = 16 << 20 // 16 MiB
	revocationsLockName     = ".revocations.lock"
)

var revocationFileMu sync.Mutex

func readRevocationsInRoot(root *os.Root, fileName, displayPath string) ([]byte, error) {
	lfi, err := root.Lstat(fileName)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlinked revocations file %s", displayPath)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("revocations path %s is not a regular file", displayPath)
	}
	f, err := root.OpenFile(fileName, os.O_RDONLY|openNoFollowFlag, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fdInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fdInfo.Mode().IsRegular() || !os.SameFile(lfi, fdInfo) {
		return nil, fmt.Errorf("revocations file %s changed identity during open", displayPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRevocationsFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRevocationsFileBytes {
		return nil, fmt.Errorf("revocations file %s exceeds %d byte limit", displayPath, maxRevocationsFileBytes)
	}
	return data, nil
}

func readRevocationsSafe(filePath string) ([]byte, error) {
	cleaned := filepath.Clean(filePath)
	dir := filepath.Dir(cleaned)
	base := filepath.Base(cleaned)
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, fmt.Errorf("refusing symlinked or non-directory revocations directory %s", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readRevocationsInRoot(root, base, cleaned)
}

// LoadRevocationsFromFile loads all active revocations from a JSON file into the store.
func LoadRevocationsFromFile(store RevocationStore, filePath string) error {
	return LoadScopedRevocationsFromFile(store, filePath, "")
}

// LoadScopedRevocationsFromFile loads active revocations matching activeSessionID
// (plus global records with empty SessionID). When activeSessionID is empty, all
// non-expired records are loaded.
func LoadScopedRevocationsFromFile(store RevocationStore, filePath, activeSessionID string) error {
	data, err := readRevocationsSafe(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	var records []PersistentRevocationRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return err
	}
	now := time.Now().UTC()
	activeSessionID = strings.TrimSpace(activeSessionID)
	for _, rec := range records {
		if !now.Before(rec.ExpiresAt) {
			continue
		}
		if rec.SessionID != "" && activeSessionID != "" && rec.SessionID != activeSessionID {
			continue
		}
		if strings.HasPrefix(rec.Target, "jti:") {
			_ = store.RevokeWithReason(strings.TrimPrefix(rec.Target, "jti:"), rec.ExpiresAt, rec.Reason)
		} else if strings.HasPrefix(rec.Target, "sid:") {
			_ = store.RevokeSession(strings.TrimPrefix(rec.Target, "sid:"), rec.ExpiresAt)
		} else if strings.HasPrefix(rec.Target, "sub:") {
			_ = store.RevokeSubject(strings.TrimPrefix(rec.Target, "sub:"), rec.ExpiresAt)
		}
	}
	return nil
}

// PersistRevocationToFile atomically persists a global revocation record (0600).
func PersistRevocationToFile(filePath string, target string, expiresAt time.Time, reason string) error {
	return PersistScopedRevocationToFile(filePath, target, "", expiresAt, reason)
}

// PersistScopedRevocationToFile atomically persists a session-scoped (or global when
// sessionID is empty) revocation record under os.OpenRoot confinement, O_NOFOLLOW, and
// cross-process flock serialization (0600). Fail-closed on read/parse corruption.
func PersistScopedRevocationToFile(filePath, target, sessionID string, expiresAt time.Time, reason string) error {
	trimmedPath := strings.TrimSpace(filePath)
	if trimmedPath == "" {
		return fmt.Errorf("revocations path cannot be empty")
	}
	cleaned := filepath.Clean(trimmedPath)
	dir := filepath.Dir(cleaned)
	base := filepath.Base(cleaned)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return fmt.Errorf("invalid revocations file path %q", filePath)
	}

	revocationFileMu.Lock()
	defer revocationFileMu.Unlock()

	root, err := openConfinedRevocationsRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()

	lockF, err := root.OpenFile(revocationsLockName, os.O_CREATE|os.O_RDWR|openNoFollowFlag, 0600)
	if err != nil {
		return fmt.Errorf("failed opening revocations lock file: %w", err)
	}
	defer lockF.Close()
	if err := lockFile(lockF); err != nil {
		return fmt.Errorf("failed acquiring revocations lock: %w", err)
	}
	defer unlockFile(lockF)

	var records []PersistentRevocationRecord
	data, readErr := readRevocationsInRoot(root, base, cleaned)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return fmt.Errorf("failed reading existing revocations %s: %w", cleaned, readErr)
	}
	if readErr == nil && len(strings.TrimSpace(string(data))) > 0 {
		if err := json.Unmarshal(data, &records); err != nil {
			return fmt.Errorf("corrupt revocations file %s: %w", cleaned, err)
		}
	}

	now := time.Now().UTC()
	sessionID = strings.TrimSpace(sessionID)
	active := make([]PersistentRevocationRecord, 0, len(records)+1)
	for _, r := range records {
		if now.Before(r.ExpiresAt) && !(r.Target == target && r.SessionID == sessionID) {
			active = append(active, r)
		}
	}
	active = append(active, PersistentRevocationRecord{
		Target:    target,
		SessionID: sessionID,
		ExpiresAt: expiresAt,
		Reason:    reason,
	})

	return writeTempAndRenameRevocations(root, base, active)
}

func openConfinedRevocationsRoot(dir string) (*os.Root, error) {
	if lfi, err := os.Lstat(dir); err == nil && (lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir()) {
		return nil, fmt.Errorf("refusing symlinked or non-directory revocations directory %s", dir)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, fmt.Errorf("refusing symlinked or non-directory revocations directory %s", dir)
	}
	return os.OpenRoot(dir)
}

func writeTempAndRenameRevocations(root *os.Root, base string, active []PersistentRevocationRecord) error {
	out, err := json.MarshalIndent(active, "", "  ")
	if err != nil {
		return err
	}
	tmpSuffix, err := GenerateRandomJTI()
	if err != nil {
		return fmt.Errorf("failed generating temp revocations suffix: %w", err)
	}
	tmpName := ".revocations-tmp-" + tmpSuffix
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
