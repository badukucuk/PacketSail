package windowsproxy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const recoveryFileName = "proxy-recovery.json"

func saveSnapshotToDir(dir string, snapshot recoverySnapshot) (string, error) {
	if err := validateRecoveryDirectory(dir); err != nil {
		return "", fmt.Errorf("unsafe recovery directory: %w", err)
	}

	data, err := encodeRecoverySnapshot(snapshot)
	if err != nil {
		return "", fmt.Errorf("encode recovery snapshot: %w", err)
	}

	path := filepath.Join(dir, recoveryFileName)

	// Never overwrite an existing recovery backup.
	file, err := os.OpenFile(
		path,
		os.O_WRONLY|os.O_CREATE|os.O_EXCL,
		0600,
	)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf(
				"an existing Windows proxy recovery backup must be resolved first: %w",
				err,
			)
		}

		return "", fmt.Errorf("create recovery backup: %w", err)
	}

	// Preserve the file on failure so its unresolved state prevents another recovery backup from replacing it.
	n, writeErr := file.Write(data)

	if writeErr == nil && n != len(data) {
		writeErr = io.ErrShortWrite
	}

	if writeErr == nil {
		writeErr = file.Sync()
	}

	// Close exactly once, including after a write or sync failure.
	closeErr := file.Close()

	if writeErr != nil {
		return "", fmt.Errorf(
			"persist recovery backup: %w",
			errors.Join(writeErr, closeErr),
		)
	}

	if closeErr != nil {
		return "", fmt.Errorf("close recovery backup: %w", closeErr)
	}

	return path, nil
}

// loadSnapshotFromDir reads and validates an existing recovery backup.
// The caller must hold PacketSail's instance lock and use a trusted, access-controlled directory.
func loadSnapshotFromDir(dir string) (recoverySnapshot, error) {
	if err := validateRecoveryDirectory(dir); err != nil {
		return recoverySnapshot{}, fmt.Errorf(
			"unsafe recovery directory: %w", err,
		)
	}

	path := filepath.Join(dir, recoveryFileName)

	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return recoverySnapshot{}, fmt.Errorf(
			"encode recovery backup path: %w", err,
		)
	}

	// Open the final path component without following a reparse point.
	// Deny file sharing while the backup is being inspected and read.
	handle, err := syscall.CreateFile(
		name,
		syscall.GENERIC_READ,
		0,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return recoverySnapshot{}, fmt.Errorf(
			"open recovery backup: %w", err,
		)
	}

	file := os.NewFile(uintptr(handle), path)
	defer file.Close()

	// Inspect the opened handle rather than the path.
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &info); err != nil {
		return recoverySnapshot{}, fmt.Errorf(
			"inspect recovery backup: %w", err,
		)
	}

	if info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|
		syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return recoverySnapshot{}, fmt.Errorf(
			"recovery backup must be a regular file",
		)
	}

	// Read at most one byte beyond the supported limit.
	// This lets us reject oversized files without loading them fully.
	data, err := io.ReadAll(
		io.LimitReader(file, maxSnapshotBytes+1),
	)
	if err != nil {
		return recoverySnapshot{}, fmt.Errorf(
			"read recovery backup: %w", err,
		)
	}

	snapshot, err := decodeRecoverySnapshot(data)
	if err != nil {
		return recoverySnapshot{}, fmt.Errorf(
			"validate recovery backup: %w", err,
		)
	}

	return snapshot, nil
}
