package windowsproxy

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	aclSizeInformationClass = 2
)

var (
	aclGetDescriptorDACL = aclAdvapi32.NewProc(
		"GetSecurityDescriptorDacl",
	)
	aclGetInformation = aclAdvapi32.NewProc(
		"GetAclInformation",
	)
)

type aclSizeInformation struct {
	AceCount      uint32
	AclBytesInUse uint32
	AclBytesFree  uint32
}

// daclInspection summarizes the structure of a Windows DACL.
// It does not determine whether the permissions are safe.
type daclInspection struct {
	AceCount uint32
}

// inspectDirectoryDACL reads the DACL of an opened directory.
// It rejects missing, NULL, and empty DACLs.
// This is a structural inspection, not an authorization check.
func inspectDirectoryDACL(dir string) (daclInspection, error) {
	if err := validateRecoveryDirectory(dir); err != nil {
		return daclInspection{}, fmt.Errorf(
			"validate recovery directory: %w", err,
		)
	}

	name, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return daclInspection{}, fmt.Errorf(
			"encode directory path: %w", err,
		)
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
		return daclInspection{}, fmt.Errorf(
			"open directory: %w", err,
		)
	}
	defer syscall.CloseHandle(handle)

	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &info); err != nil {
		return daclInspection{}, fmt.Errorf(
			"inspect directory handle: %w", err,
		)
	}

	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return daclInspection{}, fmt.Errorf(
			"security target must be a normal directory",
		)
	}

	var descriptor uintptr

	result, _, _ := aclGetSecurityInfo.Call(
		uintptr(handle),
		uintptr(aclFileObject),
		uintptr(aclDACLInformation),
		0, 0, 0, 0,
		uintptr(unsafe.Pointer(&descriptor)),
	)
	if result != 0 {
		return daclInspection{}, fmt.Errorf(
			"GetSecurityInfo: %w", syscall.Errno(result),
		)
	}

	if descriptor == 0 {
		return daclInspection{}, fmt.Errorf(
			"empty security descriptor",
		)
	}
	defer aclLocalFree.Call(descriptor)

	var present int32
	var dacl uintptr
	var defaulted int32

	success, _, callErr := aclGetDescriptorDACL.Call(
		descriptor,
		uintptr(unsafe.Pointer(&present)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&defaulted)),
	)
	if success == 0 {
		return daclInspection{}, fmt.Errorf(
			"GetSecurityDescriptorDacl: %w", callErr,
		)
	}

	if present == 0 {
		return daclInspection{}, fmt.Errorf(
			"security descriptor has no DACL",
		)
	}

	if dacl == 0 {
		return daclInspection{}, fmt.Errorf(
			"security descriptor contains a NULL DACL",
		)
	}

	var sizeInfo aclSizeInformation

	success, _, callErr = aclGetInformation.Call(
		dacl,
		uintptr(unsafe.Pointer(&sizeInfo)),
		unsafe.Sizeof(sizeInfo),
		uintptr(aclSizeInformationClass),
	)
	if success == 0 {
		return daclInspection{}, fmt.Errorf(
			"GetAclInformation: %w", callErr,
		)
	}

	if sizeInfo.AceCount == 0 {
		return daclInspection{}, fmt.Errorf(
			"directory DACL contains no access rules",
		)
	}

	return daclInspection{
		AceCount: sizeInfo.AceCount,
	}, nil
}
