package windowsproxy

import (
	"fmt"
	"testing"
)

func TestValidateRestoreState(t *testing.T) {
	original := ProxySettings{
		RawFlags: proxyTypeDirect | proxyTypeAutoDetect,
		Flags: ProxyFlags{
			Direct:     true,
			AutoDetect: true,
		},
	}

	managed := ProxySettings{
		RawFlags: proxyTypeDirect | proxyTypeProxy,
		Flags: ProxyFlags{
			Direct: true,
			Manual: true,
		},
		ProxyServer: "https=127.0.0.1:9877",
	}

	externallyChanged := ProxySettings{
		RawFlags: proxyTypeDirect | proxyTypeProxy,
		Flags: ProxyFlags{
			Direct: true,
			Manual: true,
		},
		ProxyServer: "proxy.example.com:8080",
	}

	tests := []struct {
		name        string
		current     ProxySettings
		wantRestore bool
		wantErr     bool
	}{
		{
			name:    "original settings unchanged",
			current: original,
		},
		{
			name:        "PacketSail settings active",
			current:     managed,
			wantRestore: true,
		},
		{
			name:    "settings changed by another application",
			current: externallyChanged,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			restore, err := validateRestoreState(
				original,
				tt.current,
				managed,
			)

			if (err != nil) != tt.wantErr {
				t.Fatalf(
					"error = %v; wantErr = %t",
					err, tt.wantErr,
				)
			}

			if restore != tt.wantRestore {
				t.Fatalf(
					"restore = %t; want %t",
					restore, tt.wantRestore,
				)
			}
		})
	}
}

func TestRestoreProxyIfOwned(t *testing.T) {
	flags := uint32(proxyTypeDirect | proxyTypeAutoDetect)

	original := ProxySettings{
		RawFlags: flags,
		Flags:    decodeProxyFlags(flags),
	}

	managed := managedProxySettings()

	t.Run("restore managed configuration", func(t *testing.T) {
		current := managed
		writeCount := 0

		read := func() (ProxySettings, error) {
			return current, nil
		}

		write := func(settings ProxySettings) error {
			writeCount++
			current = settings
			return nil
		}

		if err := restoreProxyIfOwned(original, read, write); err != nil {
			t.Fatalf("restore proxy: %v", err)
		}

		if current != original || writeCount != 1 {
			t.Fatalf(
				"unexpected restoration: current=%+v writes=%d",
				current, writeCount,
			)
		}
	})

	t.Run("already restored", func(t *testing.T) {
		writeCalled := false

		read := func() (ProxySettings, error) {
			return original, nil
		}

		write := func(ProxySettings) error {
			writeCalled = true
			return nil
		}

		if err := restoreProxyIfOwned(original, read, write); err != nil {
			t.Fatalf("already restored: %v", err)
		}

		if writeCalled {
			t.Fatal("unexpected write")
		}
	})

	t.Run("external changes are preserved", func(t *testing.T) {
		current := managed
		current.ProxyServer = "other-proxy:8080"

		writeCalled := false

		read := func() (ProxySettings, error) {
			return current, nil
		}

		write := func(ProxySettings) error {
			writeCalled = true
			return nil
		}

		if err := restoreProxyIfOwned(original, read, write); err == nil {
			t.Fatal("expected external change to be rejected")
		}

		if writeCalled {
			t.Fatal("external settings must not be overwritten")
		}
	})

	t.Run("write failure", func(t *testing.T) {
		read := func() (ProxySettings, error) {
			return managed, nil
		}

		write := func(ProxySettings) error {
			return fmt.Errorf("simulated write failure")
		}

		if err := restoreProxyIfOwned(original, read, write); err == nil {
			t.Fatal("expected restoration failure")
		}
	})

	t.Run("verification failure", func(t *testing.T) {
		read := func() (ProxySettings, error) {
			return managed, nil
		}

		write := func(ProxySettings) error {
			return nil
		}

		if err := restoreProxyIfOwned(original, read, write); err == nil {
			t.Fatal("expected verification failure")
		}
	})

	t.Run("read failure", func(t *testing.T) {
		writeCalled := false

		read := func() (ProxySettings, error) {
			return ProxySettings{}, fmt.Errorf("simulated read failure")
		}

		write := func(ProxySettings) error {
			writeCalled = true
			return nil
		}

		if err := restoreProxyIfOwned(original, read, write); err == nil {
			t.Fatal("expected read failure")
		}

		if writeCalled {
			t.Fatal("writer must not be called")
		}
	})
}
