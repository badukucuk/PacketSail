package windowsproxy

import "testing"

func TestPrepareWriteSettings(t *testing.T) {
	originalFlags := uint32(
		proxyTypeDirect | proxyTypeAutoDetect,
	)

	original := ProxySettings{
		RawFlags: originalFlags,
		Flags:    decodeProxyFlags(originalFlags),
	}

	t.Run("original configuration", func(t *testing.T) {
		got, err := prepareWriteSettings(original)
		if err != nil {
			t.Fatalf("prepare original settings: %v", err)
		}

		if got.Flags != originalFlags ||
			got.ProxyServer != "" ||
			got.ProxyBypass != "" {
			t.Fatalf("unexpected original write settings: %+v", got)
		}
	})

	t.Run("PacketSail configuration", func(t *testing.T) {
		got, err := prepareWriteSettings(managedProxySettings())
		if err != nil {
			t.Fatalf("prepare managed settings: %v", err)
		}

		if got.Flags != proxyTypeDirect|proxyTypeProxy ||
			got.ProxyServer != managedProxyServer ||
			got.ProxyBypass != "" {
			t.Fatalf("unexpected managed write settings: %+v", got)
		}
	})

	t.Run("unsupported manual proxy", func(t *testing.T) {
		flags := uint32(proxyTypeDirect | proxyTypeProxy)

		settings := ProxySettings{
			RawFlags:    flags,
			Flags:       decodeProxyFlags(flags),
			ProxyServer: "proxy.example.com:8080",
		}

		if _, err := prepareWriteSettings(settings); err == nil {
			t.Fatal("expected unsupported manual proxy to be rejected")
		}
	})

	t.Run("inconsistent flags", func(t *testing.T) {
		settings := ProxySettings{
			RawFlags: proxyTypeDirect | proxyTypeAutoDetect,
			Flags:    ProxyFlags{Direct: true},
		}

		if _, err := prepareWriteSettings(settings); err == nil {
			t.Fatal("expected inconsistent flags to be rejected")
		}
	})
}
