package cli

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/conjoiner/pkg/agentpass"
	"github.com/bonjoski/conjoiner/pkg/token"
)

// RootKeyStorage stores or simulates the local ML-DSA-87 broker signing key.
type RootKeyStorage struct {
	PrivateKey *mldsa.PrivateKey
	PublicKey  *mldsa.PublicKey
}

const brokerKeyFileName = "broker.mldsa87.key"

func openConfinedBrokerKeyRoot(dir string) (*os.Root, error) {
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, fmt.Errorf("refusing symlinked or non-directory broker key path %s", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("failed confining broker key directory %s: %w", dir, err)
	}
	return root, nil
}

func readExistingBrokerKey(root *os.Root, dir string) (*RootKeyStorage, error) {
	lfi, err := root.Lstat(brokerKeyFileName)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing symlinked or non-regular broker key %s", filepath.Join(dir, brokerKeyFileName))
	}
	f, err := root.OpenFile(brokerKeyFileName, os.O_RDONLY|openNoFollowFlag, 0)
	if err != nil {
		return nil, fmt.Errorf("failed opening broker key %s: %w", filepath.Join(dir, brokerKeyFileName), err)
	}
	defer func() { _ = f.Close() }()

	fdInfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed stating broker key fd: %w", err)
	}
	if !fdInfo.Mode().IsRegular() || !os.SameFile(lfi, fdInfo) {
		return nil, fmt.Errorf("refusing broker key whose file identity changed during open")
	}
	if fdInfo.Mode().Perm() != 0600 {
		return nil, fmt.Errorf("refusing broker key %s with insecure permissions %04o (expected 0600)", filepath.Join(dir, brokerKeyFileName), fdInfo.Mode().Perm())
	}

	data, err := io.ReadAll(io.LimitReader(f, token.MLDSA87SeedSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed reading broker key: %w", err)
	}
	defer clear(data)
	if len(data) != token.MLDSA87SeedSize {
		return nil, fmt.Errorf("corrupt broker key %s: expected %d-byte ML-DSA-87 seed, got %d bytes", filepath.Join(dir, brokerKeyFileName), token.MLDSA87SeedSize, len(data))
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), data)
	if err != nil {
		return nil, fmt.Errorf("failed instantiating ML-DSA-87 broker key: %w", err)
	}
	return &RootKeyStorage{PrivateKey: priv, PublicKey: priv.PublicKey()}, nil
}

func loadOrCreateBrokerKeyFile(dir string) (*RootKeyStorage, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("failed creating broker key directory %s: %w", dir, err)
	}
	root, err := openConfinedBrokerKeyRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	if ks, rerr := readExistingBrokerKey(root, dir); rerr == nil {
		return ks, nil
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return nil, rerr
	}

	return createAndPublishBrokerKey(root, dir)
}

func createAndPublishBrokerKey(root *os.Root, dir string) (*RootKeyStorage, error) {
	// Atomically create a new 32-byte ML-DSA-87 seed via O_CREATE|O_EXCL|O_NOFOLLOW.
	// Write seed to a unique sibling temp file and hard-link so N=8 concurrent cold starts
	// never clobber each other or read a half-written seed.
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("failed generating ML-DSA-87 broker key: %w", err)
	}
	seed := priv.Bytes()
	defer clear(seed)

	tmpSuffix, err := token.GenerateRandomJTI()
	if err != nil {
		return nil, fmt.Errorf("failed generating temp broker key suffix: %w", err)
	}
	tmpName := ".broker.mldsa87.key." + tmpSuffix + ".tmp"
	tf, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|openNoFollowFlag, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed creating temp broker key file: %w", err)
	}
	if _, werr := tf.Write(seed); werr != nil {
		_ = tf.Close()
		_ = root.Remove(tmpName)
		return nil, fmt.Errorf("failed writing temp broker key seed: %w", werr)
	}
	if serr := tf.Sync(); serr != nil {
		_ = tf.Close()
		_ = root.Remove(tmpName)
		return nil, fmt.Errorf("failed syncing temp broker key seed: %w", serr)
	}
	if cerr := tf.Close(); cerr != nil {
		_ = root.Remove(tmpName)
		return nil, fmt.Errorf("failed closing temp broker key file: %w", cerr)
	}

	if lerr := root.Link(tmpName, brokerKeyFileName); lerr != nil {
		_ = root.Remove(tmpName)
		if errors.Is(lerr, os.ErrExist) {
			return readExistingBrokerKey(root, dir)
		}
		return nil, fmt.Errorf("failed publishing broker key %s: %w", filepath.Join(dir, brokerKeyFileName), lerr)
	}
	_ = root.Remove(tmpName)
	return &RootKeyStorage{PrivateKey: priv, PublicKey: priv.PublicKey()}, nil
}

func brokerKeyFromEnv() (*RootKeyStorage, bool, error) {
	privBase64 := strings.TrimSpace(os.Getenv("CONJOINER_ROOT_KEY"))
	if privBase64 == "" {
		return nil, false, nil
	}
	seed, err := base64.StdEncoding.DecodeString(privBase64)
	if err != nil {
		return nil, true, fmt.Errorf("failed decoding CONJOINER_ROOT_KEY: %w", err)
	}
	defer clear(seed)
	if len(seed) != token.MLDSA87SeedSize {
		return nil, true, fmt.Errorf("invalid CONJOINER_ROOT_KEY seed length %d (expected %d)", len(seed), token.MLDSA87SeedSize)
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, true, fmt.Errorf("failed instantiating ML-DSA-87 key from CONJOINER_ROOT_KEY: %w", err)
	}
	return &RootKeyStorage{PrivateKey: priv, PublicKey: priv.PublicKey()}, true, nil
}

func getOrGenerateBrokerKeys() (*RootKeyStorage, error) {
	if ks, ok, err := brokerKeyFromEnv(); ok {
		return ks, err
	}
	dir, err := resolveConjoinerRuntimeDir()
	if err != nil {
		return nil, err
	}
	return loadOrCreateBrokerKeyFile(dir)
}

func resolveBrokerPublicKey() (*mldsa.PublicKey, error) {
	if pubSpec := strings.TrimSpace(os.Getenv("CONJOINER_BROKER_PUBKEY")); pubSpec != "" {
		decoded, err := base64.StdEncoding.DecodeString(pubSpec)
		if err != nil {
			decodedURL, uerr := base64.RawURLEncoding.DecodeString(pubSpec)
			if uerr != nil {
				return nil, fmt.Errorf("invalid base64 CONJOINER_BROKER_PUBKEY: %w", err)
			}
			decoded = decodedURL
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), decoded)
		if err != nil {
			return nil, fmt.Errorf("invalid ML-DSA-87 CONJOINER_BROKER_PUBKEY: %w", err)
		}
		return pub, nil
	}
	if ks, ok, err := brokerKeyFromEnv(); ok {
		if err != nil {
			return nil, err
		}
		return ks.PublicKey, nil
	}
	dir, err := resolveConjoinerRuntimeDir()
	if err != nil {
		return nil, err
	}
	root, err := openConfinedBrokerKeyRoot(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("broker public key not initialized in %s (set CONJOINER_BROKER_PUBKEY or issue a token first)", dir)
		}
		return nil, fmt.Errorf("failed stating broker key directory %s: %w", dir, err)
	}
	defer func() { _ = root.Close() }()

	ks, err := readExistingBrokerKey(root, dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("broker public key not initialized at %s (set CONJOINER_BROKER_PUBKEY or issue a token first)", filepath.Join(dir, brokerKeyFileName))
		}
		return nil, err
	}
	return ks.PublicKey, nil
}

func enforceSessionIsolation(claimSessionID string) error {
	activeSess := resolveActiveSessionID()
	if activeSess != "" && claimSessionID != "" && claimSessionID != activeSess {
		return fmt.Errorf("session %q does not match active CONJOINER_SESSION_ID %q", claimSessionID, activeSess)
	}
	return nil
}

func enforceTokenSessionIsolation(tok *token.TaskToken) error {
	if tok == nil {
		return errors.New("token is nil")
	}
	return enforceSessionIsolation(tok.SessionID)
}

func getRevocationsFilePath() string {
	if p := os.Getenv("CONJOINER_REVOCATIONS_FILE"); p != "" {
		return p
	}
	if dir, err := resolveConjoinerRuntimeDir(); err == nil && dir != "" {
		return filepath.Join(dir, "revocations.json")
	}
	return ""
}

func initRevocations() error {
	if path := getRevocationsFilePath(); path != "" {
		return token.LoadScopedRevocationsFromFile(token.DefaultRevocationStore, path, resolveActiveSessionID())
	}
	return nil
}

func effectivePassToolTTL(pass *agentpass.AgentPass) time.Duration {
	if pass == nil || pass.TokenTTL <= 0 {
		return agentpass.DefaultToolTokenTTL
	}
	return time.Duration(pass.TokenTTL) * time.Second
}

func splitScopes(raw string) []string {
	var out []string
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
	for _, f := range fields {
		trimmed := strings.TrimSpace(f)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func extractTokenString(input, key string) string {
	trimmed := strings.TrimSpace(input)
	if strings.HasPrefix(trimmed, "{") {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			if tok, ok := parsed[key].(string); ok {
				return tok
			}
			if tok, ok := parsed["access_token"].(string); ok {
				return tok
			}
		}
	}
	return trimmed
}
