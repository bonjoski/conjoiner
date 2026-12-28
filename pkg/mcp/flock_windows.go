//go:build windows

package mcp

import "os"

// Intra-process writes are serialized by pinFileMu; cross-process advisory locking
// uses Unix syscall.Flock (matching pkg/token and Unix-only pkg/ledger).
// Windows callers operate under a single-writer constraint per pin manifest.
func lockFile(_ *os.File) error { return nil }

func unlockFile(_ *os.File) {}
