package windowsproxy

import "testing"

func TestDecodeProxyFlags(t *testing.T) {
	tests := []struct {
		name  string
		input uint32
		want  ProxyFlags
	}{
		{
			name:  "direct connection",
			input: proxyTypeDirect,
			want: ProxyFlags{
				Direct: true,
			},
		},
		{
			name:  "direct with auto detection",
			input: proxyTypeDirect | proxyTypeAutoDetect,
			want: ProxyFlags{
				Direct:     true,
				AutoDetect: true,
			},
		},
		{
			name:  "manual proxy",
			input: proxyTypeDirect | proxyTypeProxy,
			want: ProxyFlags{
				Direct: true,
				Manual: true,
			},
		},
		{
			name:  "automatic configuration script",
			input: proxyTypeDirect | proxyTypeAutoConfigURL,
			want: ProxyFlags{
				Direct:        true,
				AutoConfigURL: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := decodeProxyFlags(tt.input)
			if got != tt.want {
				t.Fatalf("decodeProxyFlags(%d) = %+v; want %+v",
					tt.input, got, tt.want)
			}
		})
	}
}

// This test reads actual Windows settings without modifying them.
func TestReadProxyFlags(t *testing.T) {
	flags, err := ReadProxyFlags()
	if err != nil {
		t.Fatalf("read Windows proxy flags: %v", err)
	}

	t.Logf("Current Windows proxy flags: %+v", flags)
}

func TestReadProxySettings(t *testing.T) {
	settings, err := ReadProxySettings()
	if err != nil {
		t.Fatalf("read Windows proxy settings: %v", err)
	}

	t.Logf("Proxy flags: %+v", settings.Flags)
	t.Logf("Manual proxy configured: %t", settings.ProxyServer != "")
	t.Logf("Proxy bypass configured: %t", settings.ProxyBypass != "")
	t.Logf("PAC URL configured: %t", settings.AutoConfigURL != "")
}

func TestValidateCurrentProxySettings(t *testing.T) {
	settings, err := ReadProxySettings()
	if err != nil {
		t.Fatalf("read current Windows proxy settings: %v", err)
	}

	t.Logf("Current raw proxy flags: 0x%X", settings.RawFlags)

	if err := validateInitialSettings(settings); err != nil {
		t.Logf("Current configuration is not eligible for automatic management: %v", err)
		return
	}

	t.Log("Current configuration is eligible for automatic management")
}
