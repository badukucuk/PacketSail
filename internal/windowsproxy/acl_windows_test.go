package windowsproxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadDirectorySecurityDescriptor(t *testing.T) {
	t.Run("temporary directory", func(t *testing.T) {
		dir := t.TempDir()

		sddl, err := readDirectorySecurityDescriptor(dir)
		if err != nil {
			t.Fatalf("read directory security: %v", err)
		}

		if !strings.Contains(sddl, "O:") {
			t.Fatal("security descriptor has no owner")
		}

		if !strings.Contains(sddl, "D:") {
			t.Fatal("security descriptor has no DACL section")
		}

		t.Logf("Temporary directory SDDL: %s", sddl)
	})

	t.Run("missing directory", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "missing")

		if _, err := readDirectorySecurityDescriptor(dir); err == nil {
			t.Fatal("missing directory was accepted")
		}
	})

	t.Run("regular file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "test.txt")

		if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}

		if _, err := readDirectorySecurityDescriptor(path); err == nil {
			t.Fatal("regular file was accepted as directory")
		}
	})
}

// This test reads the actual PacketSail configuration directory.
// It does not create files or modify Windows proxy settings.
func TestReadPacketSailDirectorySecurity(t *testing.T) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatalf("get user config directory: %v", err)
	}

	dir := filepath.Join(configDir, "packetsail")

	if _, err := os.Stat(dir); os.IsNotExist(err) {
		t.Skip("PacketSail configuration directory does not exist")
	} else if err != nil {
		t.Fatalf("inspect configuration directory: %v", err)
	}

	sddl, err := readDirectorySecurityDescriptor(dir)
	if err != nil {
		t.Fatalf("read PacketSail directory security: %v", err)
	}

	if !strings.Contains(sddl, "O:") ||
		!strings.Contains(sddl, "D:") {
		t.Fatalf("incomplete security descriptor: %s", sddl)
	}

	t.Logf("PacketSail directory SDDL: %s", sddl)
}
