package windowsproxy

import "fmt"

// proxyReader returns the current Windows proxy configuration.
type proxyReader func() (ProxySettings, error)

// proxyWriter applies a Windows proxy configuration.
type proxyWriter func(ProxySettings) error

// applyAndVerifyProxy validates the current configuration, applies a supported target, and verifies the result.
// The caller must hold PacketSail's instance lock and ensure that a valid recovery backup is already durable.
// This function does not perform rollback on failure.
func applyAndVerifyProxy(
	expectedBefore ProxySettings,
	target ProxySettings,
	read proxyReader,
	write proxyWriter,
) error {
	if read == nil || write == nil {
		return fmt.Errorf("proxy reader and writer are required")
	}

	// Reject unsupported target configurations before writing.
	if _, err := prepareWriteSettings(target); err != nil {
		return fmt.Errorf("invalid target proxy settings: %w", err)
	}

	// Check for changes made by another application.
	current, err := read()
	if err != nil {
		return fmt.Errorf("read current proxy settings: %w", err)
	}

	if current != expectedBefore {
		return fmt.Errorf(
			"Windows proxy settings changed before applying; refusing to overwrite",
		)
	}

	// Apply the requested configuration.
	if err := write(target); err != nil {
		return fmt.Errorf(
			"apply Windows proxy settings: %w",
			err,
		)
	}

	// Confirm what Windows actually reports.
	actual, err := read()
	if err != nil {
		return fmt.Errorf(
			"read applied Windows proxy settings: %w",
			err,
		)
	}

	if actual != target {
		return fmt.Errorf(
			"Windows proxy settings do not match the requested configuration",
		)
	}

	return nil
}
