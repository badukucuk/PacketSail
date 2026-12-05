package windowsproxy

import "testing"

func TestValidateInitialSettings(t *testing.T) {
	tests := []struct {
		name     string
		settings ProxySettings
		wantErr  bool
	}{
		{
			name: "direct connection",
			settings: ProxySettings{
				RawFlags: proxyTypeDirect,
			},
		},
		{
			name: "direct with automatic detection",
			settings: ProxySettings{
				RawFlags: proxyTypeDirect | proxyTypeAutoDetect,
			},
		},
		{
			name: "existing manual proxy",
			settings: ProxySettings{
				RawFlags:    proxyTypeDirect | proxyTypeProxy,
				ProxyServer: "proxy.example.com:8080",
			},
			wantErr: true,
		},
		{
			name: "existing PAC configuration",
			settings: ProxySettings{
				RawFlags:      proxyTypeDirect | proxyTypeAutoConfigURL,
				AutoConfigURL: "https://example.com/proxy.pac",
			},
			wantErr: true,
		},
		{
			name: "unknown proxy flags",
			settings: ProxySettings{
				RawFlags: proxyTypeDirect | 0x1000,
			},
			wantErr: true,
		},
		{
			name: "direct connection disabled",
			settings: ProxySettings{
				RawFlags: proxyTypeAutoDetect,
			},
			wantErr: true,
		},
		{
			name: "disabled manual proxy value is preserved",
			settings: ProxySettings{
				RawFlags:    proxyTypeDirect,
				ProxyServer: "proxy.example.com:8080",
			},
			wantErr: true,
		},
		{
			name: "existing proxy bypass",
			settings: ProxySettings{
				RawFlags:    proxyTypeDirect,
				ProxyBypass: "localhost",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateInitialSettings(tt.settings)

			if (err != nil) != tt.wantErr {
				t.Fatalf(
					"validateInitialSettings() error = %v, wantErr = %t",
					err,
					tt.wantErr,
				)
			}
		})
	}
}
