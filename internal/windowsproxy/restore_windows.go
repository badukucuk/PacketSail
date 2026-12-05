package windowsproxy

import (
	"fmt"
)

// validateRestoreState checks whether restoring the original configuration would overwrite an unrelated proxy change.
// It returns true when restoration is needed and false when the original settings are already present.
func validateRestoreState(
	original ProxySettings,
	current ProxySettings,
	managed ProxySettings,
) (bool, error) {
	// Verify that the recovery backup describes settings PacketSail is capable of restoring.
	if err := validateInitialSettings(original); err != nil {
		return false, fmt.Errorf(
			"invalid original proxy settings: %w", err,
		)
	}

	if current == original {
		return false, nil
	}

	if current == managed {
		return true, nil
	}

	return false, fmt.Errorf(
		"Windows proxy settings were changed externally; refusing to overwrite them",
	)
}

// restoreProxyIfOwned restores the original configuration only when PacketSail's managed proxy settings are still active.
// The caller must hold the instance lock and retain the recovery backup until restoration has been verified.
// This function does not delete the recovery backup.
func restoreProxyIfOwned(
	original ProxySettings,
	read proxyReader,
	write proxyWriter,
) error {
	if read == nil || write == nil {
		return fmt.Errorf("proxy reader and writer are required")
	}

	if err := validateInitialSettings(original); err != nil {
		return fmt.Errorf("invalid original proxy settings: %w", err)
	}

	current, err := read()
	if err != nil {
		return fmt.Errorf("read proxy settings before restoration: %w", err)
	}

	needsRestore, err := validateRestoreState(
		original,
		current,
		managedProxySettings(),
	)
	if err != nil {
		return fmt.Errorf("unsafe proxy restoration: %w", err)
	}

	if !needsRestore {
		return nil
	}

	if err := applyAndVerifyProxy(
		current,
		original,
		read,
		write,
	); err != nil {
		return fmt.Errorf("restore Windows proxy settings: %w", err)
	}

	return nil
}
