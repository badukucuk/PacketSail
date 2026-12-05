package windowsproxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateRecoveryDirectory(t *testing.T) {
	t.Run("normal directory", func(t *testing.T) {
		dir := t.TempDir()

		if err := validateRecoveryDirectory(dir); err != nil {
			t.Fatalf("valid directory rejected: %v", err)
		}
	})

	t.Run("missing directory", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "missing")

		if err := validateRecoveryDirectory(dir); err == nil {
			t.Fatal("missing directory was accepted")
		}
	})

	t.Run("regular file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "file.txt")

		if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}

		if err := validateRecoveryDirectory(path); err == nil {
			t.Fatal("regular file was accepted as directory")
		}
	})

	t.Run("relative path", func(t *testing.T) {
		if err := validateRecoveryDirectory("relative"); err == nil {
			t.Fatal("relative path was accepted")
		}
	})

	t.Run("directory symlink", func(t *testing.T) {
		base := t.TempDir()
		target := filepath.Join(base, "target")
		link := filepath.Join(base, "link")

		if err := os.Mkdir(target, 0700); err != nil {
			t.Fatal(err)
		}

		if err := os.Symlink(target, link); err != nil {
			t.Skipf("directory symlinks unavailable: %v", err)
		}

		if err := validateRecoveryDirectory(link); err == nil {
			t.Fatal("directory symlink was accepted")
		}
	})

	t.Run("symlink in parent path", func(t *testing.T) {
		base := t.TempDir()
		target := filepath.Join(base, "target")
		link := filepath.Join(base, "link")

		if err := os.MkdirAll(
			filepath.Join(target, "child"), 0700,
		); err != nil {
			t.Fatal(err)
		}

		if err := os.Symlink(target, link); err != nil {
			t.Skipf("directory symlinks unavailable: %v", err)
		}

		path := filepath.Join(link, "child")

		if err := validateRecoveryDirectory(path); err == nil {
			t.Fatal("symlink in parent path was accepted")
		}
	})
}
