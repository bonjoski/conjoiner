package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/conjoiner/pkg/token"
	"github.com/bonjoski/conjoiner/pkg/ux"
)

type conjoinerDoctorCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"` // pass | warn | fail
	Summary     string `json:"summary"`
	Remediation string `json:"remediation,omitempty"`
}

func runDoctorCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", defaultJSONOutput(), "Emit structured JSON diagnostics to stdout")
	fix := fs.Bool("fix", false, "Repair runtime directory (0700) and key/revocation permissions (0600)")
	quiet := fs.Bool("quiet", false, "Suppress informational output unless checks fail")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showWhy := fs.Bool("why", false, "Show deep explanation on error")

	if code, ok := parseConjoinerFlags(fs, args, stdout, stderr, "Usage: conjoiner doctor [--json] [--fix] [-q|--quiet]", "CONJOINER_DOCTOR_FLAGS", "conjoiner doctor --json --fix"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "CONJOINER_DOCTOR_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "conjoiner doctor [--json] [--fix]", *asJSON, *showWhy)
	}

	checks, overall, remediation, runtimeDir := collectDoctorChecks(*fix)

	strict := isConjoinerStrictMode()
	checks = append(checks, doctorStrictCheck(strict))

	sessID := resolveActiveSessionID()
	checks = append(checks, doctorSessionCheck(sessID))

	renderDoctorOutput(stdout, *asJSON, *quiet, overall, runtimeDir, strict, sessID, checks, remediation)
	if overall == "FAIL" {
		return ux.ExitGeneralErr
	}
	return ux.ExitOK
}

func collectDoctorChecks(fix bool) ([]conjoinerDoctorCheck, string, string, string) {
	var checks []conjoinerDoctorCheck
	overall := "READY"
	remediation := ""

	runtimeDir, dirErr := resolveConjoinerRuntimeDir()
	if dirErr != nil {
		remediation = "Remove symlinks on CONJOINER_RUNTIME_DIR or ~/.conjoiner"
		checks = append(checks, conjoinerDoctorCheck{
			Name:        "runtime_dir",
			Status:      "fail",
			Summary:     dirErr.Error(),
			Remediation: remediation,
		})
		return checks, "FAIL", remediation, runtimeDir
	}

	applyCheck := func(c conjoinerDoctorCheck) {
		checks = append(checks, c)
		if c.Status == "fail" {
			overall = "FAIL"
			remediation = c.Remediation
		} else if c.Status == "warn" && overall == "READY" {
			overall = "DEGRADED"
			if remediation == "" {
				remediation = c.Remediation
			}
		}
	}

	applyCheck(inspectAndMaybeFixRuntimeDir(runtimeDir, fix))
	applyCheck(inspectAndMaybeFixBrokerKey(runtimeDir, fix))
	applyCheck(inspectAndMaybeFixRevocations(runtimeDir, getRevocationsFilePath(), fix))
	return checks, overall, remediation, runtimeDir
}

func doctorStrictCheck(strict bool) conjoinerDoctorCheck {
	summary := "Default fail-closed checks active (CONJOINER_STRICT_MODE not set; set =1 to forbid --allow-unbounded-ceiling)"
	if strict {
		summary = "CONJOINER_STRICT_MODE=1 enabled; unbounded --ai mandates rejected fail-closed"
	}
	return conjoinerDoctorCheck{Name: "strict_mode", Status: "pass", Summary: summary}
}

func doctorSessionCheck(sessID string) conjoinerDoctorCheck {
	summary := "Global session scope (CONJOINER_SESSION_ID/FABRIAL_SESSION_ID unset)"
	if sessID != "" {
		summary = fmt.Sprintf("Worktree-isolated session scope active (%s)", ux.SanitizeSingleLine(sessID))
	}
	return conjoinerDoctorCheck{Name: "session_isolation", Status: "pass", Summary: summary}
}

func renderDoctorOutput(stdout io.Writer, asJSON, quiet bool, overall, runtimeDir string, strict bool, sessID string, checks []conjoinerDoctorCheck, remediation string) {
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{
			"tool":            "conjoiner",
			"overall_status":  overall,
			"runtime_dir":     runtimeDir,
			"strict_mode":     strict,
			"session_id":      sessID,
			"checks":          checks,
			"remediation_cmd": remediation,
		})
		return
	}
	if !quiet || overall != "READY" {
		_, _ = fmt.Fprintf(stdout, "conjoiner doctor: %s (runtime=%s)\n", overall, runtimeDir)
		for _, c := range checks {
			_, _ = fmt.Fprintf(stdout, "  [%s] %-18s %s\n", strings.ToUpper(c.Status), c.Name, c.Summary)
			if c.Remediation != "" && c.Status != "pass" {
				_, _ = fmt.Fprintf(stdout, "         fix: %s\n", c.Remediation)
			}
		}
	}
}

func inspectAndMaybeFixRuntimeDir(runtimeDir string, fix bool) conjoinerDoctorCheck {
	lfi, err := os.Lstat(runtimeDir)
	if err != nil {
		if os.IsNotExist(err) {
			if fix {
				if mkErr := os.MkdirAll(runtimeDir, 0700); mkErr != nil {
					return conjoinerDoctorCheck{Name: "runtime_dir", Status: "fail", Summary: fmt.Sprintf("Failed creating %s: %v", runtimeDir, mkErr)}
				}
				return conjoinerDoctorCheck{Name: "runtime_dir", Status: "pass", Summary: fmt.Sprintf("Created runtime dir %s with mode 0700", runtimeDir)}
			}
			return conjoinerDoctorCheck{
				Name:        "runtime_dir",
				Status:      "warn",
				Summary:     fmt.Sprintf("Runtime directory %s not yet initialized", runtimeDir),
				Remediation: "conjoiner doctor --fix",
			}
		}
		return conjoinerDoctorCheck{Name: "runtime_dir", Status: "fail", Summary: err.Error()}
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return conjoinerDoctorCheck{Name: "runtime_dir", Status: "fail", Summary: fmt.Sprintf("Refusing symlink or non-dir at %s", runtimeDir)}
	}
	perm := lfi.Mode().Perm()
	if perm != 0700 {
		if fix {
			if chErr := os.Chmod(runtimeDir, 0700); chErr != nil {
				return conjoinerDoctorCheck{Name: "runtime_dir", Status: "fail", Summary: fmt.Sprintf("Failed chmod 0700 on %s: %v", runtimeDir, chErr)}
			}
			return conjoinerDoctorCheck{Name: "runtime_dir", Status: "pass", Summary: fmt.Sprintf("Repaired runtime dir %s mode %04o -> 0700", runtimeDir, perm)}
		}
		return conjoinerDoctorCheck{
			Name:        "runtime_dir",
			Status:      "warn",
			Summary:     fmt.Sprintf("Runtime dir %s has permissive mode %04o (expected 0700)", runtimeDir, perm),
			Remediation: "conjoiner doctor --fix",
		}
	}
	return conjoinerDoctorCheck{
		Name:    "runtime_dir",
		Status:  "pass",
		Summary: fmt.Sprintf("Runtime directory %s verified (mode=0700)", runtimeDir),
	}
}

func inspectAndMaybeFixBrokerKey(runtimeDir string, fix bool) conjoinerDoctorCheck {
	if _, err := os.Lstat(runtimeDir); os.IsNotExist(err) {
		return conjoinerDoctorCheck{
			Name:        "broker_key",
			Status:      "warn",
			Summary:     "ML-DSA-87 broker key not yet initialized (generated lazily on first token issue)",
			Remediation: "conjoiner token issue --scope fs:read:./src",
		}
	}
	root, err := os.OpenRoot(runtimeDir)
	if err != nil {
		return conjoinerDoctorCheck{Name: "broker_key", Status: "fail", Summary: fmt.Sprintf("open root %s: %v", runtimeDir, err)}
	}
	defer root.Close()

	const keyName = "broker.mldsa87.key"
	lfi, err := root.Lstat(keyName)
	if err != nil {
		if os.IsNotExist(err) {
			return conjoinerDoctorCheck{
				Name:        "broker_key",
				Status:      "warn",
				Summary:     fmt.Sprintf("%s absent (generated lazily on first token issue)", filepath.Join(runtimeDir, keyName)),
				Remediation: "conjoiner token issue --scope fs:read:./src",
			}
		}
		return conjoinerDoctorCheck{Name: "broker_key", Status: "fail", Summary: err.Error()}
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return conjoinerDoctorCheck{Name: "broker_key", Status: "fail", Summary: fmt.Sprintf("Refusing symlinked or non-regular broker key %s", keyName)}
	}
	if lfi.Size() != int64(token.MLDSA87SeedSize) {
		return conjoinerDoctorCheck{Name: "broker_key", Status: "fail", Summary: fmt.Sprintf("Invalid broker key size %d (expected %d-byte ML-DSA-87 seed)", lfi.Size(), token.MLDSA87SeedSize)}
	}
	perm := lfi.Mode().Perm()
	if perm != 0600 {
		if fix {
			if f, oerr := root.OpenFile(keyName, os.O_RDONLY|openNoFollowFlag, 0); oerr == nil {
				chErr := f.Chmod(0600)
				_ = f.Close()
				if chErr == nil {
					return conjoinerDoctorCheck{Name: "broker_key", Status: "pass", Summary: fmt.Sprintf("Repaired broker key mode %04o -> 0600 (%d-byte ML-DSA-87 seed)", perm, token.MLDSA87SeedSize)}
				}
			}
		}
		return conjoinerDoctorCheck{
			Name:        "broker_key",
			Status:      "fail",
			Summary:     fmt.Sprintf("Broker key %s has insecure permissions %04o (expected 0600)", filepath.Join(runtimeDir, keyName), perm),
			Remediation: "conjoiner doctor --fix",
		}
	}
	return conjoinerDoctorCheck{
		Name:    "broker_key",
		Status:  "pass",
		Summary: fmt.Sprintf("ML-DSA-87 broker key %s valid (%d bytes, mode=0600)", filepath.Join(runtimeDir, keyName), lfi.Size()),
	}
}

func inspectAndMaybeFixRevocations(runtimeDir, revPath string, fix bool) conjoinerDoctorCheck {
	if revPath == "" {
		return conjoinerDoctorCheck{Name: "revocations", Status: "pass", Summary: "No revocations path configured"}
	}
	lfi, err := os.Lstat(revPath)
	if err != nil {
		if os.IsNotExist(err) {
			return conjoinerDoctorCheck{Name: "revocations", Status: "pass", Summary: fmt.Sprintf("Revocations file %s clean (none recorded)", revPath)}
		}
		return conjoinerDoctorCheck{Name: "revocations", Status: "fail", Summary: err.Error()}
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return conjoinerDoctorCheck{Name: "revocations", Status: "fail", Summary: fmt.Sprintf("Refusing symlinked or non-regular revocations file %s", revPath)}
	}
	perm := lfi.Mode().Perm()
	if perm != 0600 {
		if fix && filepath.Dir(revPath) == runtimeDir {
			root, rerr := os.OpenRoot(runtimeDir)
			if rerr != nil {
				return conjoinerDoctorCheck{Name: "revocations", Status: "fail", Summary: fmt.Sprintf("Failed confining revocations directory %s: %v", runtimeDir, rerr)}
			}
			f, oerr := root.OpenFile(filepath.Base(revPath), os.O_RDONLY|openNoFollowFlag, 0)
			if oerr != nil {
				_ = root.Close()
				return conjoinerDoctorCheck{Name: "revocations", Status: "fail", Summary: fmt.Sprintf("Failed opening revocations file %s: %v", revPath, oerr)}
			}
			fdInfo, serr := f.Stat()
			if serr != nil || !fdInfo.Mode().IsRegular() || !os.SameFile(lfi, fdInfo) {
				_ = f.Close()
				_ = root.Close()
				return conjoinerDoctorCheck{Name: "revocations", Status: "fail", Summary: fmt.Sprintf("Refusing revocations file %s whose identity changed", revPath)}
			}
			cerr := f.Chmod(0600)
			_ = f.Close()
			_ = root.Close()
			if cerr != nil {
				return conjoinerDoctorCheck{Name: "revocations", Status: "fail", Summary: fmt.Sprintf("Failed enforcing 0600 on %s: %v", revPath, cerr)}
			}
		} else {
			return conjoinerDoctorCheck{
				Name:        "revocations",
				Status:      "fail",
				Summary:     fmt.Sprintf("Revocations file %s has insecure permissions %04o (expected 0600)", revPath, perm),
				Remediation: "conjoiner doctor --fix",
			}
		}
	}
	store := token.NewMemoryRevocationStore()
	if lerr := token.LoadScopedRevocationsFromFile(store, revPath, resolveActiveSessionID()); lerr != nil {
		return conjoinerDoctorCheck{
			Name:        "revocations",
			Status:      "fail",
			Summary:     fmt.Sprintf("Failed parsing revocations %s: %v", revPath, lerr),
			Remediation: "Inspect or repair " + revPath,
		}
	}
	return conjoinerDoctorCheck{
		Name:    "revocations",
		Status:  "pass",
		Summary: fmt.Sprintf("Revocations readable (%s, %d active for current session)", revPath, store.ActiveRevocationsCount()),
	}
}
