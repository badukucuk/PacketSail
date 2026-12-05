package windowsproxy

import "testing"

func TestRecoverySnapshotRejectsAmbiguousFields(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{
			name: "duplicate version",
			data: `{"version":1,"version":1,"raw_flags":9}`,
		},
		{
			name: "duplicate raw flags",
			data: `{"version":1,"raw_flags":9,"raw_flags":1}`,
		},
		{
			name: "missing version",
			data: `{"raw_flags":9}`,
		},
		{
			name: "missing raw flags",
			data: `{"version":1}`,
		},
		{
			name: "unknown field",
			data: `{"version":1,"raw_flags":9,"extra":true}`,
		},
		{
			name: "case variant field",
			data: `{"Version":1,"raw_flags":9}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := decodeRecoverySnapshot(
				[]byte(tt.data),
			); err == nil {
				t.Fatal("expected recovery snapshot to be rejected")
			}
		})
	}
}

func TestRecoverySnapshotAcceptsRequiredFields(t *testing.T) {
	data := []byte(`{"version":1,"raw_flags":9}`)

	snapshot, err := decodeRecoverySnapshot(data)
	if err != nil {
		t.Fatalf("decode valid snapshot: %v", err)
	}

	if snapshot.Version != snapshotVersion {
		t.Fatalf("unexpected version: %d", snapshot.Version)
	}

	if snapshot.RawFlags != proxyTypeDirect|proxyTypeAutoDetect {
		t.Fatalf("unexpected flags: 0x%X", snapshot.RawFlags)
	}
}
