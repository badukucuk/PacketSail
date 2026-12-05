package windowsproxy

import "fmt"

// recoverProxyFromDir restores the original proxy settings using an existing recovery snapshot.
// The caller must hold PacketSail's instance lock and use a trusted, access-controlled directory.
// The backup is removed only after restoration is verified.
func recoverProxyFromDir(
	dir string,
	read proxyReader,
	write proxyWriter,
) error {
	if read == nil || write == nil {
		return fmt.Errorf("proxy reader and writer are required")
	}

	// 1. Load and validate the existing recovery backup.
	snapshot, err := loadSnapshotFromDir(dir)
	if err != nil {
		return fmt.Errorf("load Windows proxy recovery backup: %w", err)
	}

	// 2. Reconstruct the original Windows configuration.
	original, err := snapshot.settings()
	if err != nil {
		return fmt.Errorf("decode original proxy settings: %w", err)
	}

	// 3. Restore only if PacketSail still owns the settings.
	if err := restoreProxyIfOwned(original, read, write); err != nil {
		return fmt.Errorf("recover Windows proxy settings: %w", err)
	}

	// 4. Verify the final configuration.
	current, err := read()
	if err != nil {
		return fmt.Errorf("verify recovered proxy settings: %w", err)
	}

	if current != original {
		return fmt.Errorf(
			"recovered Windows proxy settings do not match the original",
		)
	}

	// 5. Remove the backup only after successful verification.
	if err := removeSnapshotFromDir(dir, snapshot); err != nil {
		return fmt.Errorf("remove completed recovery backup: %w", err)
	}

	return nil
}
