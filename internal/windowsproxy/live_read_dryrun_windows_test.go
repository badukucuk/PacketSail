package windowsproxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsProxyLifecycleDryRun(t *testing.T) {
	// Read the actual Windows settings once.
	// No real Windows proxy writes are performed.
	original, err := ReadProxySettings()
	if err != nil {
		t.Fatalf("read Windows proxy settings: %v", err)
	}

	// This test supports only configurations PacketSail currently knows how to preserve and restore.
	if err := validateInitialSettings(original); err != nil {
		t.Skipf("unsupported Windows proxy configuration: %v", err)
	}

	t.Logf("Original Windows proxy flags: 0x%X", original.RawFlags)

	t.Run("normal shutdown", func(t *testing.T) {
		dir := t.TempDir()
		current := original
		writes := 0

		// All subsequent reads use simulated state.
		read := func() (ProxySettings, error) {
			return current, nil
		}

		// Never call setProxySettings here.
		write := func(settings ProxySettings) error {
			writes++
			current = settings
			return nil
		}

		session, err := startProxySessionInDir(dir, read, write)
		if err != nil {
			t.Fatalf("start dry-run session: %v", err)
		}

		if current != managedProxySettings() {
			t.Fatal("managed settings were not simulated")
		}

		path := filepath.Join(dir, recoveryFileName)
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("recovery backup missing: %v", err)
		}

		if err := session.Stop(); err != nil {
			t.Fatalf("stop dry-run session: %v", err)
		}

		if current != original {
			t.Fatal("original settings were not restored")
		}

		if writes != 2 {
			t.Fatalf("writes = %d; want 2", writes)
		}

		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("backup should be removed: %v", err)
		}
	})

	t.Run("simulated crash recovery", func(t *testing.T) {
		dir := t.TempDir()
		current := original

		read := func() (ProxySettings, error) {
			return current, nil
		}

		write := func(settings ProxySettings) error {
			current = settings
			return nil
		}

		_, err := startProxySessionInDir(dir, read, write)
		if err != nil {
			t.Fatalf("start dry-run session: %v", err)
		}

		if current != managedProxySettings() {
			t.Fatal("managed settings were not simulated")
		}

		// Simulate a crash by not calling session.Stop().
		// The recovery file is intentionally left in place.
		path := filepath.Join(dir, recoveryFileName)

		if _, err := os.Stat(path); err != nil {
			t.Fatalf("recovery backup missing: %v", err)
		}

		// Simulate the next PacketSail process recovering.
		if err := recoverProxyFromDir(dir, read, write); err != nil {
			t.Fatalf("recover dry-run session: %v", err)
		}

		if current != original {
			t.Fatal("crash recovery did not restore original settings")
		}

		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("backup should be removed: %v", err)
		}
	})
}
