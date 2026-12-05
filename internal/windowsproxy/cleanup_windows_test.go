package windowsproxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveSnapshotFromDir(t *testing.T) {
	dir := t.TempDir()

	snapshot := recoverySnapshot{
		Version:  snapshotVersion,
		RawFlags: proxyTypeDirect | proxyTypeAutoDetect,
	}

	path, err := saveSnapshotToDir(dir, snapshot)
	if err != nil {
		t.Fatalf("save recovery snapshot: %v", err)
	}

	if err := removeSnapshotFromDir(dir, snapshot); err != nil {
		t.Fatalf("remove recovery snapshot: %v", err)
	}

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("recovery backup should be removed: %v", err)
	}
}

func TestRemoveSnapshotRejectsDifferentBackup(t *testing.T) {
	dir := t.TempDir()

	saved := recoverySnapshot{
		Version:  snapshotVersion,
		RawFlags: proxyTypeDirect | proxyTypeAutoDetect,
	}

	expected := recoverySnapshot{
		Version:  snapshotVersion,
		RawFlags: proxyTypeDirect,
	}

	path, err := saveSnapshotToDir(dir, saved)
	if err != nil {
		t.Fatalf("save recovery snapshot: %v", err)
	}

	if err := removeSnapshotFromDir(dir, expected); err == nil {
		t.Fatal("expected mismatched backup to be rejected")
	}

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("original backup must remain: %v", err)
	}
}

func TestRemoveSnapshotRejectsInvalidBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, recoveryFileName)

	if err := os.WriteFile(path, []byte("{invalid"), 0600); err != nil {
		t.Fatalf("write invalid recovery backup: %v", err)
	}

	expected := recoverySnapshot{
		Version:  snapshotVersion,
		RawFlags: proxyTypeDirect,
	}

	if err := removeSnapshotFromDir(dir, expected); err == nil {
		t.Fatal("expected invalid recovery backup to be rejected")
	}

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("invalid backup must not be deleted: %v", err)
	}
}

func TestRemoveSnapshotRejectsMissingBackup(t *testing.T) {
	dir := t.TempDir()

	expected := recoverySnapshot{
		Version:  snapshotVersion,
		RawFlags: proxyTypeDirect,
	}

	if err := removeSnapshotFromDir(dir, expected); err == nil {
		t.Fatal("expected missing backup to be rejected")
	}
}
