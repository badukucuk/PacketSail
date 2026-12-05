package instance

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestAcquireInDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "packetsail")

	first, err := acquireInDir(dir)
	if err != nil {
		t.Fatalf("acquire first lock: %v", err)
	}
	defer first.Close()

	// A second acquisition must fail while the first handle is open.
	second, err := acquireInDir(dir)
	if err == nil {
		second.Close()
		t.Fatal("expected second lock acquisition to fail")
	}

	if !errors.Is(err, syscall.Errno(32)) {
		t.Fatalf("expected Windows sharing violation, got %v", err)
	}

	// Once released, the same lock can be acquired again.
	if err := first.Close(); err != nil {
		t.Fatalf("release first lock: %v", err)
	}

	third, err := acquireInDir(dir)
	if err != nil {
		t.Fatalf("acquire lock after release: %v", err)
	}
	defer third.Close()

	// Releasing the handle must not delete the lock file.
	path := filepath.Join(dir, lockFileName)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("lock file should remain: %v", err)
	}
}

func TestLockCloseIsIdempotent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "packetsail")

	lock, err := acquireInDir(dir)
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}

	if err := lock.Close(); err != nil {
		t.Fatalf("first Close() failed: %v", err)
	}

	if err := lock.Close(); err != nil {
		t.Fatalf("second Close() failed: %v", err)
	}
}
