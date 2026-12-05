package windowsproxy

import "testing"

func TestManagedProxySettings(t *testing.T) {
	settings := managedProxySettings()

	expectedFlags := uint32(proxyTypeDirect | proxyTypeProxy)

	if settings.RawFlags != expectedFlags {
		t.Fatalf(
			"managed flags = 0x%X; want 0x%X",
			settings.RawFlags,
			expectedFlags,
		)
	}

	if !settings.Flags.Direct || !settings.Flags.Manual {
		t.Fatal("managed configuration must enable direct and manual proxy modes")
	}

	if settings.Flags.AutoDetect || settings.Flags.AutoConfigURL {
		t.Fatal("managed configuration must disable automatic proxy modes")
	}

	if settings.ProxyServer != "https=127.0.0.1:9877" {
		t.Fatalf("unexpected managed proxy server: %q", settings.ProxyServer)
	}

	if settings.ProxyBypass != "" || settings.AutoConfigURL != "" {
		t.Fatal("managed configuration contains unexpected proxy options")
	}
}

func TestRestoreDecisionWithManagedSettings(t *testing.T) {
	rawFlags := uint32(proxyTypeDirect | proxyTypeAutoDetect)

	original := ProxySettings{
		RawFlags: rawFlags,
		Flags:    decodeProxyFlags(rawFlags),
	}

	restore, err := validateRestoreState(
		original,
		managedProxySettings(),
		managedProxySettings(),
	)
	if err != nil {
		t.Fatalf("validate restore state: %v", err)
	}

	if !restore {
		t.Fatal("expected managed proxy configuration to require restoration")
	}
}
