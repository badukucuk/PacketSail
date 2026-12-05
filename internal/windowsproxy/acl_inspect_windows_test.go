package windowsproxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInspectDirectoryDACL(t *testing.T) {
	t.Run("temporary directory", func(t *testing.T) {
		dir := t.TempDir()

		result, err := inspectDirectoryDACL(dir)
		if err != nil {
			t.Fatalf("inspect DACL: %v", err)
		}

		if result.AceCount == 0 {
			t.Fatal("expected at least one ACE")
		}

		t.Logf("Temporary directory ACE count: %d", result.AceCount)
	})

	t.Run("missing directory", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "missing")

		if _, err := inspectDirectoryDACL(dir); err == nil {
			t.Fatal("expected missing directory to be rejected")
		}
	})

	t.Run("regular file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "regular.txt")

		if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}

		if _, err := inspectDirectoryDACL(path); err == nil {
			t.Fatal("expected regular file to be rejected")
		}
	})
}

func TestInspectPacketSailDirectoryDACL(t *testing.T) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(configDir, "packetsail")

	if _, err := os.Stat(dir); os.IsNotExist(err) {
		t.Skip("PacketSail directory does not exist")
	} else if err != nil {
		t.Fatal(err)
	}

	result, err := inspectDirectoryDACL(dir)
	if err != nil {
		t.Fatalf("inspect PacketSail DACL: %v", err)
	}

	t.Logf("PacketSail directory ACE count: %d", result.AceCount)
}
