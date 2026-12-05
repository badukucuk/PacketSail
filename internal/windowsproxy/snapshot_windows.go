package windowsproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

const (
	snapshotVersion  = 1
	maxSnapshotBytes = 4096
)

// recoverySnapshot is the versioned format used to preserve the original Windows proxy configuration.
type recoverySnapshot struct {
	Version       int    `json:"version"`
	RawFlags      uint32 `json:"raw_flags"`
	ProxyServer   string `json:"proxy_server"`
	ProxyBypass   string `json:"proxy_bypass"`
	AutoConfigURL string `json:"auto_config_url"`
}

// newRecoverySnapshot creates a snapshot only for a configuration PacketSail currently supports.
func newRecoverySnapshot(settings ProxySettings) (recoverySnapshot, error) {
	if err := validateInitialSettings(settings); err != nil {
		return recoverySnapshot{}, fmt.Errorf(
			"validate original proxy settings: %w", err,
		)
	}

	return recoverySnapshot{
		Version:       snapshotVersion,
		RawFlags:      settings.RawFlags,
		ProxyServer:   settings.ProxyServer,
		ProxyBypass:   settings.ProxyBypass,
		AutoConfigURL: settings.AutoConfigURL,
	}, nil
}

// settings reconstructs the original proxy configuration.
func (snapshot recoverySnapshot) settings() (ProxySettings, error) {
	if snapshot.Version != snapshotVersion {
		return ProxySettings{}, fmt.Errorf(
			"unsupported recovery snapshot version: %d",
			snapshot.Version,
		)
	}

	settings := ProxySettings{
		RawFlags:      snapshot.RawFlags,
		Flags:         decodeProxyFlags(snapshot.RawFlags),
		ProxyServer:   snapshot.ProxyServer,
		ProxyBypass:   snapshot.ProxyBypass,
		AutoConfigURL: snapshot.AutoConfigURL,
	}

	if err := validateInitialSettings(settings); err != nil {
		return ProxySettings{}, fmt.Errorf(
			"invalid recovery snapshot settings: %w", err,
		)
	}

	return settings, nil
}

// encodeRecoverySnapshot serializes a validated snapshot.
func encodeRecoverySnapshot(snapshot recoverySnapshot) ([]byte, error) {
	if _, err := snapshot.settings(); err != nil {
		return nil, err
	}

	data, err := json.Marshal(snapshot)
	if err != nil {
		return nil, fmt.Errorf("encode recovery snapshot: %w", err)
	}

	if len(data) > maxSnapshotBytes {
		return nil, fmt.Errorf("recovery snapshot exceeds size limit")
	}

	return data, nil
}

// decodeRecoverySnapshot validates untrusted snapshot data.
func decodeRecoverySnapshot(data []byte) (recoverySnapshot, error) {
	if len(data) == 0 || len(data) > maxSnapshotBytes {
		return recoverySnapshot{}, fmt.Errorf(
			"invalid recovery snapshot size",
		)
	}

	if err := validateSnapshotJSONFields(data); err != nil {
		return recoverySnapshot{}, fmt.Errorf(
			"invalid recovery snapshot fields: %w", err,
		)
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	var snapshot recoverySnapshot
	if err := decoder.Decode(&snapshot); err != nil {
		return recoverySnapshot{}, fmt.Errorf(
			"decode recovery snapshot: %w", err,
		)
	}

	// Reject additional JSON values or trailing non-whitespace data.
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return recoverySnapshot{}, fmt.Errorf(
			"unexpected trailing recovery snapshot data",
		)
	}

	if _, err := snapshot.settings(); err != nil {
		return recoverySnapshot{}, err
	}

	return snapshot, nil
}
