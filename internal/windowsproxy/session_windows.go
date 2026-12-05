package windowsproxy

import (
	"fmt"
)

// proxySession represents one managed Windows proxy session.
// The caller must hold PacketSail's instance lock for the entire lifetime of this session.
type proxySession struct {
	dir      string
	original ProxySettings
	snapshot recoverySnapshot
	read     proxyReader
	write    proxyWriter
	stopped  bool
}

// startProxySessionInDir starts a recovery-protected proxy session in a trusted, access-controlled directory.
func startProxySessionInDir(
	dir string,
	read proxyReader,
	write proxyWriter,
) (*proxySession, error) {
	if read == nil || write == nil {
		return nil, fmt.Errorf("proxy reader and writer are required")
	}

	// 1. Read and validate the original configuration.
	original, err := read()
	if err != nil {
		return nil, fmt.Errorf("read original proxy settings: %w", err)
	}

	if err := validateInitialSettings(original); err != nil {
		return nil, fmt.Errorf("unsupported original proxy settings: %w", err)
	}

	// 2. Create the recovery snapshot.
	snapshot, err := newRecoverySnapshot(original)
	if err != nil {
		return nil, fmt.Errorf("create recovery snapshot: %w", err)
	}

	// Existing backups must never be overwritten.
	if _, err := saveSnapshotToDir(dir, snapshot); err != nil {
		return nil, fmt.Errorf("save recovery snapshot: %w", err)
	}

	// 3. Read the saved backup and verify its contents.
	saved, err := loadSnapshotFromDir(dir)
	if err != nil {
		return nil, fmt.Errorf("verify saved recovery snapshot: %w", err)
	}

	if saved != snapshot {
		return nil, fmt.Errorf("saved recovery snapshot does not match")
	}

	// 4. Apply and verify PacketSail's settings.
	if err := applyAndVerifyProxy(
		original,
		managedProxySettings(),
		read,
		write,
	); err != nil {
		// A failed write may have changed Windows settings.
		// Attempt recovery, but always retain the backup.
		rollbackErr := rollbackFailedApply(
			original,
			err,
			read,
			write,
		)

		return nil, fmt.Errorf(
			"start Windows proxy session: %w",
			rollbackErr,
		)
	}

	return &proxySession{
		dir:      dir,
		original: original,
		snapshot: snapshot,
		read:     read,
		write:    write,
	}, nil
}

// Stop restores the original configuration and removes the recovery backup only after successful verification.
// A failed Stop preserves the backup for later recovery.
func (session *proxySession) Stop() error {
	if session == nil {
		return fmt.Errorf("proxy session is nil")
	}

	if session.stopped {
		return nil
	}

	// Verify that the backup is still the expected one.
	saved, err := loadSnapshotFromDir(session.dir)
	if err != nil {
		return fmt.Errorf("load recovery backup before stop: %w", err)
	}

	if saved != session.snapshot {
		return fmt.Errorf("recovery backup changed; refusing cleanup")
	}

	// Restore only if PacketSail's settings are still active.
	if err := restoreProxyIfOwned(
		session.original,
		session.read,
		session.write,
	); err != nil {
		return fmt.Errorf("restore Windows proxy settings: %w", err)
	}

	// Verify the final state even if restoration was a no-op.
	current, err := session.read()
	if err != nil {
		return fmt.Errorf("verify restored proxy settings: %w", err)
	}

	if current != session.original {
		return fmt.Errorf("original Windows proxy settings are not active")
	}

	// Only now may the recovery backup be removed.
	if err := removeSnapshotFromDir(
		session.dir,
		session.snapshot,
	); err != nil {
		return fmt.Errorf("remove completed recovery backup: %w", err)
	}

	session.stopped = true
	return nil
}
