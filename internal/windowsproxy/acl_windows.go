package windowsproxy

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	aclReadControl      = 0x00020000
	aclShareRead        = 0x00000001
	aclShareWrite       = 0x00000002
	aclShareDelete      = 0x00000004
	aclFileObject       = 1
	aclOwnerInformation = 0x00000001
	aclDACLInformation  = 0x00000004
	aclSDDLRevision     = 1
	aclBackupSemantics  = 0x02000000
)

var (
	aclAdvapi32 = syscall.NewLazyDLL("advapi32.dll")

	aclGetSecurityInfo = aclAdvapi32.NewProc(
		"GetSecurityInfo",
	)

	aclConvertToString = aclAdvapi32.NewProc(
		"ConvertSecurityDescriptorToStringSecurityDescriptorW",
	)

	aclKernel32 = syscall.NewLazyDLL("kernel32.dll")

	aclLocalFree = aclKernel32.NewProc("LocalFree")
)

// readDirectorySecurityDescriptor reads the owner and DACL of the opened directory object.
// The returned SDDL is diagnostic information only.
// This function does not determine whether an ACL is safe.
func readDirectorySecurityDescriptor(dir string) (string, error) {
	if err := validateRecoveryDirectory(dir); err != nil {
		return "", fmt.Errorf(
			"validate recovery directory: %w", err,
		)
	}

	name, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return "", fmt.Errorf("encode directory path: %w", err)
	}

	handle, err := syscall.CreateFile(
		name,
		aclReadControl,
		aclShareRead|aclShareWrite|aclShareDelete,
		nil,
		syscall.OPEN_EXISTING,
		aclBackupSemantics|syscall.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return "", fmt.Errorf(
			"open directory for security inspection: %w", err,
		)
	}
	defer syscall.CloseHandle(handle)

	runtime.KeepAlive(name)

	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &info); err != nil {
		return "", fmt.Errorf(
			"inspect directory handle: %w", err,
		)
	}

	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return "", fmt.Errorf("security target is not a directory")
	}

	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", fmt.Errorf("security target is a reparse point")
	}

	securityInformation := uintptr(
		aclOwnerInformation | aclDACLInformation,
	)

	var descriptor uintptr

	// GetSecurityInfo returns a Win32 error code, not a BOOL success/failure value.
	result, _, _ := aclGetSecurityInfo.Call(
		uintptr(handle),
		uintptr(aclFileObject),
		securityInformation,
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&descriptor)),
	)

	if result != 0 {
		return "", fmt.Errorf(
			"GetSecurityInfo: %w", syscall.Errno(result),
		)
	}

	if descriptor == 0 {
		return "", fmt.Errorf(
			"GetSecurityInfo returned an empty descriptor",
		)
	}

	defer aclLocalFree.Call(descriptor)

	var sddl *uint16
	var length uint32

	success, _, callErr := aclConvertToString.Call(
		descriptor,
		uintptr(aclSDDLRevision),
		securityInformation,
		uintptr(unsafe.Pointer(&sddl)),
		uintptr(unsafe.Pointer(&length)),
	)

	if success == 0 {
		return "", fmt.Errorf(
			"convert security descriptor to SDDL: %w",
			callErr,
		)
	}

	if sddl == nil {
		return "", fmt.Errorf("empty SDDL result")
	}

	defer aclLocalFree.Call(uintptr(unsafe.Pointer(sddl)))

	return syscall.UTF16ToString(
		unsafe.Slice(sddl, int(length)),
	), nil
}
