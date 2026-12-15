package token

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestMemoryRevocationStore_JTIRevocation(t *testing.T) {
	store := NewMemoryRevocationStore()

	jti := "jti-test-12345"
	sessionID := "ses-abc-999"
	sub := "agent:worker-1"

	if store.IsRevoked(jti, sessionID, sub) {
		t.Fatal("Expected not revoked initially")
	}

	// Revoke JTI
	exp := time.Now().UTC().Add(30 * time.Second)
	if err := store.Revoke(jti, exp); err != nil {
		t.Fatalf("Failed to revoke JTI: %v", err)
	}

	if !store.IsRevoked(jti, sessionID, sub) {
		t.Fatal("Expected JTI to be revoked")
	}
	if !store.IsRevoked(jti, "", "") {
		t.Fatal("Expected JTI to be revoked when querying JTI only")
	}
	if store.IsRevoked("other-jti", sessionID, sub) {
		t.Fatal("Expected other JTI not to be revoked")
	}
}

func TestMemoryRevocationStore_SessionRevocation(t *testing.T) {
	store := NewMemoryRevocationStore()

	sessionID := "session-compromised-42"
	exp := time.Now().UTC().Add(10 * time.Second)

	if err := store.RevokeSession(sessionID, exp); err != nil {
		t.Fatalf("Failed to revoke session: %v", err)
	}

	// Any token in this session must be reported as revoked
	if !store.IsRevoked("jti-1", sessionID, "agent-1") {
		t.Fatal("Expected session token 1 to be revoked")
	}
	if !store.IsRevoked("jti-2", sessionID, "agent-2") {
		t.Fatal("Expected session token 2 to be revoked")
	}
	if store.IsRevoked("jti-1", "other-session", "agent-1") {
		t.Fatal("Expected other session not to be revoked")
	}
}

func TestMemoryRevocationStore_SubjectRevocation(t *testing.T) {
	store := NewMemoryRevocationStore()

	sub := "malicious-agent-x"
	exp := time.Now().UTC().Add(10 * time.Second)

	if err := store.RevokeSubject(sub, exp); err != nil {
		t.Fatalf("Failed to revoke subject: %v", err)
	}

	if !store.IsRevoked("any-jti", "any-session", sub) {
		t.Fatal("Expected subject to be revoked")
	}
	if store.IsRevoked("any-jti", "any-session", "benign-agent") {
		t.Fatal("Expected benign subject not to be revoked")
	}
}

func TestMemoryRevocationStore_TTLExpiration(t *testing.T) {
	store := NewMemoryRevocationStore()

	jti := "short-lived-jti"
	// Revocation expired in past
	pastExp := time.Now().UTC().Add(-1 * time.Second)
	if err := store.Revoke(jti, pastExp); err != nil {
		t.Fatalf("Failed to set past revocation: %v", err)
	}

	if store.IsRevoked(jti, "", "") {
		t.Fatal("Expected expired revocation not to match")
	}
}

func TestMemoryRevocationStore_ConcurrentN8Stress(t *testing.T) {
	store := NewMemoryRevocationStore()
	const workers = 8
	const opsPerWorker = 500

	var wg sync.WaitGroup
	wg.Add(workers)

	for w := 0; w < workers; w++ {
		workerID := w
		go func() {
			defer wg.Done()
			for i := 0; i < opsPerWorker; i++ {
				jti := fmt.Sprintf("jti-%d-%d", workerID, i)
				sid := fmt.Sprintf("sid-%d-%d", workerID, i)
				sub := fmt.Sprintf("sub-%d", workerID)

				if i%2 == 0 {
					_ = store.Revoke(jti, time.Now().UTC().Add(10*time.Second))
				} else {
					_ = store.RevokeSession(sid, time.Now().UTC().Add(10*time.Second))
				}

				_ = store.IsRevoked(jti, sid, sub)
			}
		}()
	}

	wg.Wait()

	if store.ActiveRevocationsCount() == 0 {
		t.Fatal("Expected non-zero active revocations after concurrent run")
	}
}

func TestPersistentScopedRevocation_N8Isolation(t *testing.T) {
	revFile := filepath.Join(t.TempDir(), "revocations.json")
	exp := time.Now().UTC().Add(1 * time.Hour)

	// Persist session-1 revocation, session-2 revocation, and a global (--all-sessions) revocation.
	if err := PersistScopedRevocationToFile(revFile, "jti:jti-s1", "sess-1", exp, "worktree-1"); err != nil {
		t.Fatalf("persist sess-1: %v", err)
	}
	if err := PersistScopedRevocationToFile(revFile, "jti:jti-s2", "sess-2", exp, "worktree-2"); err != nil {
		t.Fatalf("persist sess-2: %v", err)
	}
	if err := PersistScopedRevocationToFile(revFile, "jti:jti-global", "", exp, "all-sessions"); err != nil {
		t.Fatalf("persist global: %v", err)
	}

	info, err := os.Lstat(revFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 mode on revocations.json, got %04o", info.Mode().Perm())
	}

	// Session 1 sees jti-s1 and jti-global, but NOT jti-s2.
	s1 := NewMemoryRevocationStore()
	if err := LoadScopedRevocationsFromFile(s1, revFile, "sess-1"); err != nil {
		t.Fatal(err)
	}
	if !s1.IsRevoked("jti-s1", "", "") || !s1.IsRevoked("jti-global", "", "") {
		t.Fatal("session 1 should see its own revocation and global revocations")
	}
	if s1.IsRevoked("jti-s2", "", "") {
		t.Fatal("session 1 must NOT see session 2's scoped revocation")
	}

	// Session 2 sees jti-s2 and jti-global, but NOT jti-s1.
	s2 := NewMemoryRevocationStore()
	if err := LoadScopedRevocationsFromFile(s2, revFile, "sess-2"); err != nil {
		t.Fatal(err)
	}
	if !s2.IsRevoked("jti-s2", "", "") || !s2.IsRevoked("jti-global", "", "") {
		t.Fatal("session 2 should see its own revocation and global revocations")
	}
	if s2.IsRevoked("jti-s1", "", "") {
		t.Fatal("session 2 must NOT see session 1's scoped revocation")
	}

	// Corrupt revocations.json must fail closed and NOT be overwritten.
	corruptFile := filepath.Join(t.TempDir(), "revocations.json")
	if err := os.WriteFile(corruptFile, []byte("{corrupt-json"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := PersistScopedRevocationToFile(corruptFile, "jti:new", "sess-1", exp, "test"); err == nil {
		t.Fatal("expected PersistScopedRevocationToFile to fail closed on corrupt revocations.json")
	}
	after, err := os.ReadFile(corruptFile)
	if err != nil || string(after) != "{corrupt-json" {
		t.Fatalf("corrupt revocations.json was modified or overwritten: err=%v data=%q", err, string(after))
	}

	// N=8 parallel writer stress under lockFile preserves all 8 entries without loss.
	stressFile := filepath.Join(t.TempDir(), "stress-revocations.json")
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := PersistScopedRevocationToFile(stressFile, fmt.Sprintf("jti:w-%d", i), fmt.Sprintf("sess-%d", i), exp, "n8"); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("parallel PersistScopedRevocationToFile error: %v", err)
	}
	stressStore := NewMemoryRevocationStore()
	if err := LoadScopedRevocationsFromFile(stressStore, stressFile, ""); err != nil {
		t.Fatal(err)
	}
	if got := stressStore.ActiveRevocationsCount(); got != 8 {
		t.Fatalf("expected all 8 parallel revocations preserved, got %d", got)
	}
}
