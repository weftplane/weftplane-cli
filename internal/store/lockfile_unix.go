//go:build !windows

package store

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Lock is a flock-style lock held during token refresh so two concurrent
// wftctl processes cannot race the rotating refresh token (§4.4) — a true
// race would otherwise trigger the S-core-3.2 family-kill.
type Lock struct {
	f *os.File
}

// AcquireLock takes an exclusive lock on ~/.weftplane/lock[.<context>],
// blocking until available. Close releases it.
func AcquireLock(context string) (*Lock, error) {
	path, err := lockPath(context)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, fmt.Errorf("acquire lock %s: %w", path, err)
	}
	return &Lock{f: f}, nil
}

// Close releases the lock.
func (l *Lock) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	_ = syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	return l.f.Close()
}

func lockPath(context string) (string, error) {
	home, err := Home()
	if err != nil {
		return "", err
	}
	path := filepath.Join(home, "lock")
	if context != "" {
		path += "." + SanitizeContextName(context)
	}
	return path, nil
}
