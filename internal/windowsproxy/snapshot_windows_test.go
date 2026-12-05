package windowsproxy

import (
	"bytes"
	"testing"
)

func TestRecoverySnapshotRoundTrip(t *testing.T) {
	original := ProxySettings{
		RawFlags: proxyTypeDirect | proxyTypeAutoDetect,
		Flags: ProxyFlags{
			Direct:     true,
			AutoDetect: true,
		},
	}

	snapshot, err := newRecoverySnapshot(original)
	if err != nil {
		t.Fatalf("create recovery snapshot: %v", err)
	}

	data, err := encodeRecoverySnapshot(snapshot)
	if err != nil {
		t.Fatalf("encode recovery snapshot: %v", err)
	}

	decoded, err := decodeRecoverySnapshot(data)
	if err != nil {
		t.Fatalf("decode recovery snapshot: %v", err)
	}

	restored, err := decoded.settings()
	if err != nil {
		t.Fatalf("reconstruct original settings: %v", err)
	}

	if restored != original {
		t.Fatalf("restored settings = %+v; want %+v",
			restored, original)
	}
}

func TestRecoverySnapshotRejectsInvalidData(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "empty data",
			data: nil,
		},
		{
			name: "invalid JSON",
			data: []byte("{invalid"),
		},
		{
			name: "unsupported version",
			data: []byte(`{"version":2,"raw_flags":9}`),
		},
		{
			name: "unsupported proxy flags",
			data: []byte(`{"version":1,"raw_flags":11}`),
		},
		{
			name: "existing manual proxy value",
			data: []byte(`{"version":1,"raw_flags":9,"proxy_server":"proxy.example.com:8080"}`),
		},
		{
			name: "unknown field",
			data: []byte(`{"version":1,"raw_flags":9,"unexpected":true}`),
		},
		{
			name: "additional JSON object",
			data: []byte(`{"version":1,"raw_flags":9}{}`),
		},
		{
			name: "oversized snapshot",
			data: bytes.Repeat([]byte("x"), maxSnapshotBytes+1),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := decodeRecoverySnapshot(tt.data); err == nil {
				t.Fatal("expected invalid snapshot to be rejected")
			}
		})
	}
}

func TestRecoverySnapshotRejectsUnsupportedSettings(t *testing.T) {
	settings := ProxySettings{
		RawFlags:    proxyTypeDirect | proxyTypeProxy,
		ProxyServer: "proxy.example.com:8080",
	}

	if _, err := newRecoverySnapshot(settings); err == nil {
		t.Fatal("expected unsupported proxy settings to be rejected")
	}
}
