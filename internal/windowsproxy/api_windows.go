package windowsproxy

import (
	"fmt"
	"os"
	"path/filepath"
)

// recoveryDirectory returns PacketSail's user-specific Windows configuration directory.
func recoveryDirectory() (string, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf(
			"find Windows user configuration directory: %w",
			err,
		)
	}

	return filepath.Join(configDir, "packetsail"), nil
}

// Start begins a recovery-protected Windows proxy session.
// The caller must hold PacketSail's instance lock.
// The HTTP CONNECT listener must already be running.
// This API is not yet connected to the production CLI.
func Start() (func() error, error) {
	dir, err := recoveryDirectory()
	if err != nil {
		return nil, err
	}

	// Create the per-user recovery directory on first launch.
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf(
			"create Windows recovery directory: %w",
			err,
		)
	}

	// The recovery directory must exist and pass the current structural path checks.
	if err := validateRecoveryDirectory(dir); err != nil {
		return nil, fmt.Errorf(
			"validate Windows recovery directory: %w",
			err,
		)
	}

	session, err := startProxySessionInDir(
		dir,
		ReadProxySettings,
		setProxySettings,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"start Windows proxy management: %w",
			err,
		)
	}

	return session.Stop, nil
}

// Recover restores a previous Windows proxy configuration.
// The caller must hold PacketSail's instance lock.
func Recover() error {
	dir, err := recoveryDirectory()
	if err != nil {
		return err
	}

	if err := validateRecoveryDirectory(dir); err != nil {
		return fmt.Errorf(
			"validate Windows recovery directory: %w",
			err,
		)
	}

	if err := recoverProxyFromDir(
		dir,
		ReadProxySettings,
		setProxySettings,
	); err != nil {
		return fmt.Errorf(
			"recover Windows proxy configuration: %w",
			err,
		)
	}

	return nil
}
