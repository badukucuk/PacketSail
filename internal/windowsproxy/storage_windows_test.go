package windowsproxy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSaveSnapshotToDir(t *testing.T) {
	dir := t.TempDir()

	original := recoverySnapshot{
		Version:  snapshotVersion,
		RawFlags: proxyTypeDirect | proxyTypeAutoDetect,
	}

	path, err := saveSnapshotToDir(dir, original)
	if err != nil {
		t.Fatalf("save snapshot: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved snapshot: %v", err)
	}

	restored, err := decodeRecoverySnapshot(data)
	if err != nil {
		t.Fatalf("decode saved snapshot: %v", err)
	}

	if restored != original {
		t.Fatalf("restored snapshot = %+v; want %+v",
			restored, original)
	}
}

func TestSaveSnapshotRejectsExistingBackup(t *testing.T) {
	dir := t.TempDir()

	original := recoverySnapshot{
		Version:  snapshotVersion,
		RawFlags: proxyTypeDirect | proxyTypeAutoDetect,
	}

	path, err := saveSnapshotToDir(dir, original)
	if err != nil {
		t.Fatalf("save original snapshot: %v", err)
	}

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := saveSnapshotToDir(dir, original); err == nil {
		t.Fatal("expected existing backup to be rejected")
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if string(before) != string(after) {
		t.Fatal("existing recovery backup was modified")
	}
}

func TestSaveSnapshotRejectsInvalidData(t *testing.T) {
	dir := t.TempDir()

	invalid := recoverySnapshot{
		Version:  99,
		RawFlags: proxyTypeDirect,
	}

	if _, err := saveSnapshotToDir(dir, invalid); err == nil {
		t.Fatal("expected invalid snapshot to be rejected")
	}

	path := filepath.Join(dir, recoveryFileName)

	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid snapshot created a file: %v", err)
	}
}

func TestSaveSnapshotRejectsMissingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")

	snapshot := recoverySnapshot{
		Version:  snapshotVersion,
		RawFlags: proxyTypeDirect,
	}

	if _, err := saveSnapshotToDir(dir, snapshot); err == nil {
		t.Fatal("expected missing directory to be rejected")
	}
}

func TestLoadSnapshotFromDir(t *testing.T) {
	dir := t.TempDir()

	original := recoverySnapshot{
		Version:  snapshotVersion,
		RawFlags: proxyTypeDirect | proxyTypeAutoDetect,
	}

	if _, err := saveSnapshotToDir(dir, original); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}

	loaded, err := loadSnapshotFromDir(dir)
	if err != nil {
		t.Fatalf("load snapshot: %v", err)
	}

	if loaded != original {
		t.Fatalf("loaded snapshot = %+v; want %+v",
			loaded, original)
	}
}

func TestLoadSnapshotRejectsMissingBackup(t *testing.T) {
	dir := t.TempDir()

	if _, err := loadSnapshotFromDir(dir); err == nil {
		t.Fatal("expected missing recovery backup to be rejected")
	}
}

func TestLoadSnapshotRejectsInvalidBackup(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "invalid JSON",
			data: []byte("{invalid"),
		},
		{
			name: "unsupported version",
			data: []byte(`{"version":99,"raw_flags":9}`),
		},
		{
			name: "oversized file",
			data: make([]byte, maxSnapshotBytes+1),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, recoveryFileName)

			if err := os.WriteFile(path, tt.data, 0600); err != nil {
				t.Fatalf("write invalid backup: %v", err)
			}

			if _, err := loadSnapshotFromDir(dir); err == nil {
				t.Fatal("expected invalid backup to be rejected")
			}
		})
	}
}
