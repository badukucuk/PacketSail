package windowsproxy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// validateRecoveryDirectory rejects non-directories and reparse points anywhere along the supplied directory path.
// This is a preliminary path check, not a complete defense against concurrent directory replacement or unsafe ACLs.
func validateRecoveryDirectory(dir string) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("recovery directory must be absolute")
	}

	abs := filepath.Clean(dir)
	volume := filepath.VolumeName(abs)

	if volume == "" {
		return fmt.Errorf("recovery directory has no volume")
	}

	root := volume + string(os.PathSeparator)

	relative, err := filepath.Rel(root, abs)
	if err != nil {
		return fmt.Errorf("resolve recovery directory: %w", err)
	}

	parts := []string{}
	if relative != "." {
		parts = strings.Split(relative, string(os.PathSeparator))
	}

	current := root

	for _, part := range append([]string{""}, parts...) {
		if part != "" {
			current = filepath.Join(current, part)
		}

		name, err := syscall.UTF16PtrFromString(current)
		if err != nil {
			return fmt.Errorf("encode directory path: %w", err)
		}

		attributes, err := syscall.GetFileAttributes(name)
		if err != nil {
			return fmt.Errorf(
				"inspect recovery directory component %q: %w",
				current,
				err,
			)
		}

		if attributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf(
				"recovery directory path contains a reparse point: %q",
				current,
			)
		}

		if attributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return fmt.Errorf(
				"recovery directory path contains a non-directory: %q",
				current,
			)
		}
	}

	return nil
}
