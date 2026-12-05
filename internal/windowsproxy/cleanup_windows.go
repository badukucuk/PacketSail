package windowsproxy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	deleteFileAccess    = 0x00010000
	fileDispositionInfo = 4
)

var procSetFileInformationByHandle = syscall.NewLazyDLL(
	"kernel32.dll",
).NewProc("SetFileInformationByHandle")

type fileDisposition struct {
	DeleteFile byte
}

// removeSnapshotFromDir removes only the expected recovery backup.
// The caller must hold the instance lock, use a trusted directory, and verify that the original system proxy settings are restored.
func removeSnapshotFromDir(
	dir string,
	expected recoverySnapshot,
) (err error) {
	if err := validateRecoveryDirectory(dir); err != nil {
		return fmt.Errorf("unsafe recovery directory: %w", err)
	}

	if _, err := expected.settings(); err != nil {
		return fmt.Errorf("invalid expected recovery snapshot: %w", err)
	}

	path := filepath.Join(dir, recoveryFileName)

	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode recovery backup path: %w", err)
	}

	// Open the backup for reading and deletion without sharing.
	handle, err := syscall.CreateFile(
		name,
		syscall.GENERIC_READ|deleteFileAccess,
		0,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("open recovery backup for cleanup: %w", err)
	}

	file := os.NewFile(uintptr(handle), path)

	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			err = errors.Join(
				err,
				fmt.Errorf("close recovery backup: %w", closeErr),
			)
		}
	}()

	// Reject directories and reparse points.
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &info); err != nil {
		return fmt.Errorf("inspect recovery backup: %w", err)
	}

	if info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|
		syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return fmt.Errorf("recovery backup must be a regular file")
	}

	data, err := io.ReadAll(io.LimitReader(file, maxSnapshotBytes+1))
	if err != nil {
		return fmt.Errorf("read recovery backup: %w", err)
	}

	actual, err := decodeRecoverySnapshot(data)
	if err != nil {
		return fmt.Errorf("validate recovery backup: %w", err)
	}

	// Never delete a backup different from the one expected.
	if actual != expected {
		return fmt.Errorf(
			"recovery backup changed; refusing to remove it",
		)
	}

	// Windows BOOLEAN occupies one byte.
	disposition := fileDisposition{DeleteFile: 1}

	result, _, callErr := procSetFileInformationByHandle.Call(
		uintptr(handle),
		uintptr(fileDispositionInfo),
		uintptr(unsafe.Pointer(&disposition)),
		unsafe.Sizeof(disposition),
	)

	if result == 0 {
		return fmt.Errorf("mark recovery backup for deletion: %w", callErr)
	}

	return nil
}
