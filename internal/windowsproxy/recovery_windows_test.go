package windowsproxy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoverProxyFromDir(t *testing.T) {
	original := testOriginalSettings()
	managed := managedProxySettings()

	saveBackup := func(t *testing.T, dir string) string {
		t.Helper()

		snapshot, err := newRecoverySnapshot(original)
		if err != nil {
			t.Fatal(err)
		}

		path, err := saveSnapshotToDir(dir, snapshot)
		if err != nil {
			t.Fatal(err)
		}

		return path
	}

	t.Run("recover managed settings", func(t *testing.T) {
		dir := t.TempDir()
		path := saveBackup(t, dir)

		current := managed
		writes := 0

		read := func() (ProxySettings, error) {
			return current, nil
		}

		write := func(settings ProxySettings) error {
			writes++
			current = settings
			return nil
		}

		if err := recoverProxyFromDir(dir, read, write); err != nil {
			t.Fatalf("recover proxy: %v", err)
		}

		if current != original || writes != 1 {
			t.Fatalf(
				"unexpected recovery: current=%+v writes=%d",
				current, writes,
			)
		}

		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("backup should be removed: %v", err)
		}
	})

	t.Run("already restored", func(t *testing.T) {
		dir := t.TempDir()
		path := saveBackup(t, dir)

		writes := 0

		read := func() (ProxySettings, error) {
			return original, nil
		}

		write := func(ProxySettings) error {
			writes++
			return nil
		}

		if err := recoverProxyFromDir(dir, read, write); err != nil {
			t.Fatalf("recover proxy: %v", err)
		}

		if writes != 0 {
			t.Fatal("already restored settings must not be rewritten")
		}

		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("backup should be removed: %v", err)
		}
	})

	t.Run("external changes are preserved", func(t *testing.T) {
		dir := t.TempDir()
		path := saveBackup(t, dir)

		current := managed
		current.ProxyServer = "external-proxy:8080"

		writes := 0

		read := func() (ProxySettings, error) {
			return current, nil
		}

		write := func(ProxySettings) error {
			writes++
			return nil
		}

		if err := recoverProxyFromDir(dir, read, write); err == nil {
			t.Fatal("expected recovery to be rejected")
		}

		if writes != 0 {
			t.Fatal("external proxy settings were overwritten")
		}

		if _, err := os.Stat(path); err != nil {
			t.Fatalf("backup must remain: %v", err)
		}
	})

	t.Run("restore failure preserves backup", func(t *testing.T) {
		dir := t.TempDir()
		path := saveBackup(t, dir)

		restoreErr := errors.New("simulated restoration failure")

		read := func() (ProxySettings, error) {
			return managed, nil
		}

		write := func(ProxySettings) error {
			return restoreErr
		}

		err := recoverProxyFromDir(dir, read, write)

		if !errors.Is(err, restoreErr) {
			t.Fatalf("restoration error was lost: %v", err)
		}

		if _, err := os.Stat(path); err != nil {
			t.Fatalf("backup must remain: %v", err)
		}
	})

	t.Run("missing backup", func(t *testing.T) {
		dir := t.TempDir()

		writeCalled := false

		read := func() (ProxySettings, error) {
			return original, nil
		}

		write := func(ProxySettings) error {
			writeCalled = true
			return nil
		}

		if err := recoverProxyFromDir(dir, read, write); err == nil {
			t.Fatal("expected missing backup error")
		}

		if writeCalled {
			t.Fatal("writer must not run without a backup")
		}
	})

	t.Run("corrupted backup", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, recoveryFileName)

		if err := os.WriteFile(path, []byte("{invalid"), 0600); err != nil {
			t.Fatal(err)
		}

		writeCalled := false

		read := func() (ProxySettings, error) {
			return managed, nil
		}

		write := func(ProxySettings) error {
			writeCalled = true
			return nil
		}

		if err := recoverProxyFromDir(dir, read, write); err == nil {
			t.Fatal("expected corrupted backup error")
		}

		if writeCalled {
			t.Fatal("writer must not run with corrupted backup")
		}

		if _, err := os.Stat(path); err != nil {
			t.Fatalf("corrupted backup must remain: %v", err)
		}
	})
}
