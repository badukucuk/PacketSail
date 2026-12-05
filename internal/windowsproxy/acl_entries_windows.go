package windowsproxy

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	aceTypeAllow = 0
	aceTypeDeny  = 1
)

var (
	procGetAce = aclAdvapi32.NewProc("GetAce")

	procIsValidSID = aclAdvapi32.NewProc("IsValidSid")

	procGetLengthSID = aclAdvapi32.NewProc("GetLengthSid")

	procConvertSIDToString = aclAdvapi32.NewProc("ConvertSidToStringSidW")
)

type aceHeader struct {
	Type  uint8
	Flags uint8
	Size  uint16
}

type aceEntry struct {
	Type  uint8
	Flags uint8
	Mask  uint32
	SID   string
}

// inspectDirectoryACEs reads standard allow/deny entries.
// Unknown ACE types are rejected rather than misinterpreted.
// This is diagnostic inspection, not an ACL trust decision.
func inspectDirectoryACEs(dir string) ([]aceEntry, error) {
	if err := validateRecoveryDirectory(dir); err != nil {
		return nil, fmt.Errorf("validate directory: %w", err)
	}

	name, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return nil, err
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
		return nil, fmt.Errorf("open directory: %w", err)
	}
	defer syscall.CloseHandle(handle)

	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &info); err != nil {
		return nil, err
	}

	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, fmt.Errorf("expected a normal directory")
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
		return nil, fmt.Errorf(
			"GetSecurityInfo: %w", syscall.Errno(result),
		)
	}

	if descriptor == 0 {
		return nil, fmt.Errorf("empty security descriptor")
	}
	defer aclLocalFree.Call(descriptor)

	var present int32
	var dacl uintptr
	var defaulted int32

	ok, _, callErr := aclGetDescriptorDACL.Call(
		descriptor,
		uintptr(unsafe.Pointer(&present)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&defaulted)),
	)
	if ok == 0 {
		return nil, fmt.Errorf(
			"GetSecurityDescriptorDacl: %w", callErr,
		)
	}

	if present == 0 || dacl == 0 {
		return nil, fmt.Errorf("missing or NULL DACL")
	}

	var sizeInfo aclSizeInformation

	ok, _, callErr = aclGetInformation.Call(
		dacl,
		uintptr(unsafe.Pointer(&sizeInfo)),
		unsafe.Sizeof(sizeInfo),
		uintptr(aclSizeInformationClass),
	)
	if ok == 0 {
		return nil, fmt.Errorf("GetAclInformation: %w", callErr)
	}

	if sizeInfo.AceCount == 0 {
		return nil, fmt.Errorf("empty DACL")
	}

	entries := make([]aceEntry, 0, sizeInfo.AceCount)

	for i := uint32(0); i < sizeInfo.AceCount; i++ {
		var ace unsafe.Pointer

		ok, _, callErr := procGetAce.Call(
			dacl,
			uintptr(i),
			uintptr(unsafe.Pointer(&ace)),
		)
		if ok == 0 {
			return nil, fmt.Errorf("GetAce(%d): %w", i, callErr)
		}

		if ace == nil {
			return nil, fmt.Errorf("ACE %d is empty", i)
		}

		header := (*aceHeader)(ace)

		if header.Type != aceTypeAllow &&
			header.Type != aceTypeDeny {
			return nil, fmt.Errorf(
				"unsupported ACE type %d at index %d",
				header.Type, i,
			)
		}

		// Standard allow/deny ACE:
		// 4-byte header, 4-byte mask, then SID.
		if header.Size < 12 {
			return nil, fmt.Errorf("ACE %d is too small", i)
		}

		mask := *(*uint32)(unsafe.Add(ace, 4))
		sid := unsafe.Add(ace, 8)

		valid, _, _ := procIsValidSID.Call(uintptr(sid))
		if valid == 0 {
			return nil, fmt.Errorf("ACE %d has invalid SID", i)
		}

		sidLength, _, _ := procGetLengthSID.Call(uintptr(sid))

		if sidLength == 0 ||
			sidLength > uintptr(header.Size)-8 {
			return nil, fmt.Errorf(
				"ACE %d SID exceeds entry size", i,
			)
		}

		var sidString *uint16

		ok, _, callErr = procConvertSIDToString.Call(
			uintptr(sid),
			uintptr(unsafe.Pointer(&sidString)),
		)
		if ok == 0 {
			return nil, fmt.Errorf(
				"ConvertSidToStringSidW: %w", callErr,
			)
		}

		if sidString == nil {
			return nil, fmt.Errorf("ACE %d SID string is empty", i)
		}

		sidText := utf16PtrToString(sidString)
		aclLocalFree.Call(uintptr(unsafe.Pointer(sidString)))

		entries = append(entries, aceEntry{
			Type:  header.Type,
			Flags: header.Flags,
			Mask:  mask,
			SID:   sidText,
		})
	}

	return entries, nil
}

func utf16PtrToString(ptr *uint16) string {
	if ptr == nil {
		return ""
	}

	const maxUTF16Length = 256

	length := 0
	for length < maxUTF16Length {
		value := *(*uint16)(unsafe.Pointer(
			uintptr(unsafe.Pointer(ptr)) + uintptr(length)*2,
		))

		if value == 0 {
			break
		}

		length++
	}

	return syscall.UTF16ToString(
		unsafe.Slice(ptr, length),
	)
}
