package windowsproxy

import (
	"testing"
	"unsafe"
)

// These tests verify the native WinINet structure layout used by the Windows amd64 build.
// They do not read or modify system proxy settings.

func TestWinINetOptionLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("layout test targets Windows amd64")
	}

	var option perConnectionOption

	if got := unsafe.Sizeof(option); got != 16 {
		t.Fatalf("option size = %d; want 16", got)
	}

	if got := unsafe.Offsetof(option.Option); got != 0 {
		t.Fatalf("Option offset = %d; want 0", got)
	}

	if got := unsafe.Offsetof(option.Value); got != 8 {
		t.Fatalf("Value offset = %d; want 8", got)
	}
}

func TestWinINetOptionListLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("layout test targets Windows amd64")
	}

	var list perConnectionOptionList

	if got := unsafe.Sizeof(list); got != 32 {
		t.Fatalf("list size = %d; want 32", got)
	}

	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"Size", unsafe.Offsetof(list.Size), 0},
		{"Connection", unsafe.Offsetof(list.Connection), 8},
		{"OptionCount", unsafe.Offsetof(list.OptionCount), 16},
		{"OptionError", unsafe.Offsetof(list.OptionError), 20},
		{"Options", unsafe.Offsetof(list.Options), 24},
	}

	for _, check := range checks {
		if check.got != check.want {
			t.Errorf(
				"%s offset = %d; want %d",
				check.name,
				check.got,
				check.want,
			)
		}
	}
}

func TestWinINetOptionConstants(t *testing.T) {
	if internetOptionPerConnectionOption != 75 {
		t.Fatal("unexpected per-connection option constant")
	}

	if internetPerConnFlags != 1 {
		t.Fatal("unexpected flags write constant")
	}

	if internetPerConnFlagsUI != 10 {
		t.Fatal("unexpected flags UI query constant")
	}

	if internetOptionRefresh != 37 {
		t.Fatal("unexpected refresh constant")
	}

	if internetOptionSettingsChanged != 39 {
		t.Fatal("unexpected settings changed constant")
	}
}
