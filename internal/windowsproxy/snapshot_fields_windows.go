package windowsproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// validateSnapshotJSONFields rejects duplicate, unknown, or missing required fields before decoding a snapshot.
func validateSnapshotJSONFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))

	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("read snapshot object: %w", err)
	}

	if token != json.Delim('{') {
		return fmt.Errorf("recovery snapshot must be a JSON object")
	}

	allowed := map[string]bool{
		"version":         true,
		"raw_flags":       true,
		"proxy_server":    true,
		"proxy_bypass":    true,
		"auto_config_url": true,
	}

	seen := make(map[string]bool)

	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("read snapshot field: %w", err)
		}

		key, ok := token.(string)
		if !ok {
			return fmt.Errorf("invalid snapshot field name")
		}

		if !allowed[key] {
			return fmt.Errorf("unknown recovery snapshot field %q", key)
		}

		if seen[key] {
			return fmt.Errorf("duplicate recovery snapshot field %q", key)
		}

		seen[key] = true

		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return fmt.Errorf("decode snapshot field %q: %w", key, err)
		}
	}

	if _, err := decoder.Token(); err != nil {
		return fmt.Errorf("close snapshot object: %w", err)
	}

	if !seen["version"] {
		return fmt.Errorf("recovery snapshot is missing version")
	}

	if !seen["raw_flags"] {
		return fmt.Errorf("recovery snapshot is missing raw_flags")
	}

	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected data after recovery snapshot")
		}
		return fmt.Errorf("invalid trailing snapshot data: %w", err)
	}

	return nil
}
