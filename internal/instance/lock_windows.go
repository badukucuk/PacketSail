package instance

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const lockFileName = "packetsail.lock"

// Lock holds the exclusive Windows file handle for one PacketSail instance.
type Lock struct {
	handle syscall.Handle
}

func Acquire() (*Lock, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return nil, fmt.Errorf("find user configuration directory: %w", err)
	}

	return acquireInDir(filepath.Join(configDir, "packetsail"))
}

// acquireInDir allows tests to acquire a lock in an isolated directory.
func acquireInDir(dir string) (*Lock, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create PacketSail state directory: %w", err)
	}

	path := filepath.Join(dir, lockFileName)

	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("encode PacketSail lock file path: %w", err)
	}

	// A zero sharing mode prevents other processes from opening this file while PacketSail holds the handle.
	handle, err := syscall.CreateFile(
		name,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		0,
		nil,
		syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL|syscall.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		// Windows error 32 indicates a file sharing violation.
		if errors.Is(err, syscall.Errno(32)) {
			return nil, fmt.Errorf(
				"another PacketSail instance may already be running: %w",
				err,
			)
		}

		return nil, fmt.Errorf("open PacketSail lock file: %w", err)
	}

	// Inspect the opened handle rather than trusting the file path.
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &info); err != nil {
		syscall.CloseHandle(handle)
		return nil, fmt.Errorf("inspect PacketSail lock file: %w", err)
	}

	// Never accept a directory or reparse point as a lock file.
	if info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		syscall.CloseHandle(handle)
		return nil, fmt.Errorf("PacketSail lock file must be a regular file")
	}

	return &Lock{handle: handle}, nil
}

// Close releases the exclusive file handle.
// The lock file remains on disk for subsequent runs.
func (lock *Lock) Close() error {
	if lock == nil || lock.handle == 0 {
		return nil
	}

	err := syscall.CloseHandle(lock.handle)
	if err != nil {
		return fmt.Errorf("release PacketSail lock: %w", err)
	}

	lock.handle = 0
	return nil
}
