package windowsproxy

import (
	"errors"
	"fmt"
)

// rollbackFailedApply attempts to restore the original configuration after a proxy application failure.
// It must be called only while PacketSail holds the instance lock and retains the recovery backup.
// This function never deletes the recovery backup.
func rollbackFailedApply(
	original ProxySettings,
	applyErr error,
	read proxyReader,
	write proxyWriter,
) error {
	if applyErr == nil {
		return fmt.Errorf("rollback requires an application error")
	}

	// The previous write may have partially succeeded.
	// Re-read the actual state before attempting restoration.
	restoreErr := restoreProxyIfOwned(
		original,
		read,
		write,
	)

	if restoreErr != nil {
		return errors.Join(
			fmt.Errorf("Windows proxy application failed: %w", applyErr),
			fmt.Errorf("automatic rollback failed: %w", restoreErr),
		)
	}

	// Even if rollback succeeds, the original application failure must still be reported to the caller.
	return fmt.Errorf(
		"Windows proxy application failed; rollback completed: %w",
		applyErr,
	)
}
