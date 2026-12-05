package windowsproxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInspectDirectoryACEs(t *testing.T) {
	dir := t.TempDir()

	entries, err := inspectDirectoryACEs(dir)
	if err != nil {
		t.Fatalf("inspect directory ACEs: %v", err)
	}

	if len(entries) == 0 {
		t.Fatal("expected at least one ACE")
	}

	for i, entry := range entries {
		if entry.SID == "" ||
			!strings.HasPrefix(entry.SID, "S-") {
			t.Fatalf("ACE %d has invalid SID: %q", i, entry.SID)
		}

		t.Logf(
			"ACE %d: type=%d flags=0x%02X mask=0x%08X SID=%s",
			i, entry.Type, entry.Flags, entry.Mask, entry.SID,
		)
	}
}

func TestInspectPacketSailACEs(t *testing.T) {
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

	entries, err := inspectDirectoryACEs(dir)
	if err != nil {
		t.Fatalf("inspect PacketSail ACEs: %v", err)
	}

	if len(entries) == 0 {
		t.Fatal("PacketSail DACL has no ACEs")
	}

	for i, entry := range entries {
		t.Logf(
			"PacketSail ACE %d: type=%d flags=0x%02X mask=0x%08X SID=%s",
			i, entry.Type, entry.Flags, entry.Mask, entry.SID,
		)
	}
}
