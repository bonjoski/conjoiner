package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/conjoiner/pkg/ledger"
	"github.com/bonjoski/conjoiner/pkg/ux"
)

const maxLedgerWALBytes = 32 << 20

func runLedgerCommand(args []string, stdout, stderr io.Writer) int {
	const ledgerUsage = `Usage: conjoiner ledger verify --file <wal-path> [--pubkey <b64|file>] [--json]

Subcommands:
  verify  Verify cryptographic ML-DSA-87 signature and SHA-512 hash-chain continuity of a session WAL`

	if len(args) < 1 {
		return renderUsageErr(stderr, "CONJOINER_LEDGER_SUBCOMMAND", "ledger subcommand is required (verify)", "conjoiner ledger --help", defaultJSONOutput(), false)
	}
	if isHelpArg(args[0]) {
		_, _ = fmt.Fprintln(stdout, ledgerUsage)
		return ux.ExitOK
	}

	switch args[0] {
	case "verify":
		fs := flag.NewFlagSet("ledger verify", flag.ContinueOnError)
		fileFlag := fs.String("file", "", "Path to session WAL file (.wal)")
		pubFlag := fs.String("pubkey", "", "Optional base64 raw ML-DSA-87 public key or file (default: CONJOINER_BROKER_PUBKEY or local broker key)")
		asJSON := fs.Bool("json", defaultJSONOutput(), "Emit structured JSON verification output")
		showWhy := fs.Bool("why", false, "Show deep explanation on error")

		if code, ok := parseConjoinerFlags(fs, args[1:], stdout, stderr, "Usage: conjoiner ledger verify --file <wal-path> [--pubkey <b64|file>] [--json]", "CONJOINER_LEDGER_VERIFY_FLAGS", "conjoiner ledger verify --file ~/.conjoiner/sessions/default.wal"); !ok {
			return code
		}
		if fs.NArg() > 0 {
			return renderUsageErr(stderr, "CONJOINER_LEDGER_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "conjoiner ledger verify --file <wal-path>", *asJSON, *showWhy)
		}
		target := strings.TrimSpace(*fileFlag)
		if target == "" {
			return renderUsageErr(stderr, "CONJOINER_LEDGER_MISSING_FILE", "--file <wal-path> is required", "conjoiner ledger verify --file <wal-path>", *asJSON, *showWhy)
		}

		pubKey, err := resolveLedgerPubKey(strings.TrimSpace(*pubFlag))
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "Error resolving verifying key: %v\n", err)
			return ux.ExitGeneralErr
		}

		data, err := readRegularWALBounded(target)
		if err != nil {
			if os.IsNotExist(err) {
				_, _ = fmt.Fprintf(stderr, "Error: WAL file %s does not exist\n", filepath.Clean(target))
				return ux.ExitGeneralErr
			}
			_, _ = fmt.Fprintf(stderr, "Error reading WAL file %s: %v\n", filepath.Clean(target), err)
			return ux.ExitGeneralErr
		}

		receipts, err := ledger.VerifyWAL(bytes.NewReader(data), pubKey)
		if err != nil {
			if errors.Is(err, ledger.ErrCorruptedWAL) ||
				errors.Is(err, ledger.ErrTamperedReceipt) ||
				errors.Is(err, ledger.ErrSequenceDiscontinuity) ||
				errors.Is(err, ledger.ErrBrokenHashChain) ||
				errors.Is(err, ledger.ErrInvalidSignature) {
				return renderPolicyDeny(stderr, "CONJOINER_LEDGER_TAMPERED", fmt.Sprintf("Ledger WAL verification failed: %v", err), "conjoiner ledger verify --file <wal-path>", "Intent ledger WAL failed ML-DSA-87 signature, sequence monotonicity, or SHA-512 hash-chain verification.", "dpop", *asJSON, *showWhy)
			}
			_, _ = fmt.Fprintf(stderr, "Ledger verification error: %v\n", err)
			return ux.ExitGeneralErr
		}
		if len(receipts) == 0 {
			return renderPolicyDeny(stderr, "CONJOINER_LEDGER_EMPTY", "Ledger WAL contains zero receipts", "conjoiner ledger verify --file <wal-path>", "An empty WAL cannot establish session intent provenance; expected >= 1 signed receipt.", "dpop", *asJSON, *showWhy)
		}

		sessionID := receipts[0].SessionID
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(map[string]any{
				"status":         "verified",
				"verified":       true,
				"file":           filepath.Clean(target),
				"session_id":     sessionID,
				"receipt_count":  len(receipts),
				"hash_algorithm": "SHA-512",
				"sig_algorithm":  "ML-DSA-87",
			})
			return ux.ExitOK
		}
		_, _ = fmt.Fprintf(stdout, "✓ Ledger WAL verified (%s): %d receipt(s), session=%s, intact SHA-512 + ML-DSA-87 chain\n",
			filepath.Clean(target), len(receipts), sessionID)
		return ux.ExitOK

	default:
		return renderUsageErr(stderr, "CONJOINER_LEDGER_UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown ledger subcommand %q", args[0]), "conjoiner ledger --help", resolveJSONFlag(args, defaultJSONOutput()), resolveBoolFlag(args, "why"))
	}
}

func resolveLedgerPubKey(spec string) (*mldsa.PublicKey, error) {
	if spec == "" {
		return resolveBrokerPublicKey()
	}

	raw := []byte(spec)
	cleaned := filepath.Clean(spec)
	if lfi, err := os.Lstat(cleaned); err == nil {
		if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing symlinked or non-regular pubkey file %s", spec)
		}
		f, oerr := os.OpenFile(cleaned, os.O_RDONLY|openNoFollowFlag, 0)
		if oerr != nil {
			return nil, oerr
		}
		defer f.Close()
		fdInfo, serr := f.Stat()
		if serr != nil {
			return nil, serr
		}
		if !fdInfo.Mode().IsRegular() || !os.SameFile(lfi, fdInfo) {
			return nil, fmt.Errorf("pubkey file %s changed identity during open", spec)
		}
		fileBytes, rerr := io.ReadAll(io.LimitReader(f, 64<<10))
		if rerr != nil {
			return nil, rerr
		}
		raw = bytes.TrimSpace(fileBytes)
	}

	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		if decodedURL, uerr := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(raw))); uerr == nil {
			decoded = decodedURL
		} else if len(raw) == 2592 {
			decoded = raw
		} else {
			return nil, fmt.Errorf("invalid base64 ML-DSA-87 public key: %w", err)
		}
	}
	return mldsa.NewPublicKey(mldsa.MLDSA87(), decoded)
}

func readRegularWALBounded(path string) ([]byte, error) {
	cleaned := filepath.Clean(path)
	lfi, err := os.Lstat(cleaned)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing symlinked or non-regular WAL file %s", cleaned)
	}
	if lfi.Size() > maxLedgerWALBytes {
		return nil, fmt.Errorf("WAL file %s exceeds %d-byte limit", cleaned, maxLedgerWALBytes)
	}
	f, err := os.OpenFile(cleaned, os.O_RDONLY|openNoFollowFlag, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fdInfo, serr := f.Stat()
	if serr != nil {
		return nil, serr
	}
	if !fdInfo.Mode().IsRegular() || !os.SameFile(lfi, fdInfo) {
		return nil, fmt.Errorf("WAL file %s changed identity during open", cleaned)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxLedgerWALBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxLedgerWALBytes {
		return nil, fmt.Errorf("WAL file %s exceeds %d-byte limit", cleaned, maxLedgerWALBytes)
	}
	return data, nil
}
