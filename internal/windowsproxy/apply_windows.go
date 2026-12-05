package windowsproxy

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// callInternetSetOption invokes the Windows WinINet API.
func callInternetSetOption(
	option uint32,
	buffer uintptr,
	size uint32,
) error {
	result, _, callErr := procInternetSetOptionW.Call(
		0,
		uintptr(option),
		buffer,
		uintptr(size),
	)

	if result == 0 {
		return fmt.Errorf(
			"InternetSetOptionW option %d: %w",
			option,
			callErr,
		)
	}

	return nil
}

// setProxySettings writes a validated Windows LAN proxy configuration.
// Function must only be called by the recovery-aware lifecycle manager after the original settings have been safely backed up.
func setProxySettings(settings ProxySettings) error {
	prepared, err := prepareWriteSettings(settings)
	if err != nil {
		return fmt.Errorf("prepare Windows proxy settings: %w", err)
	}

	server, err := syscall.UTF16PtrFromString(prepared.ProxyServer)
	if err != nil {
		return fmt.Errorf("encode proxy server: %w", err)
	}

	bypass, err := syscall.UTF16PtrFromString(prepared.ProxyBypass)
	if err != nil {
		return fmt.Errorf("encode proxy bypass: %w", err)
	}

	options := [3]perConnectionOption{
		{
			Option: internetPerConnFlags,
			Value:  uintptr(prepared.Flags),
		},
		{
			Option: internetPerConnProxyServer,
			Value:  uintptr(unsafe.Pointer(server)),
		},
		{
			Option: internetPerConnProxyBypass,
			Value:  uintptr(unsafe.Pointer(bypass)),
		},
	}

	list := perConnectionOptionList{
		Size:        uint32(unsafe.Sizeof(perConnectionOptionList{})),
		OptionCount: uint32(len(options)),
		Options:     &options[0],
	}

	err = callInternetSetOption(
		internetOptionPerConnectionOption,
		uintptr(unsafe.Pointer(&list)),
		uint32(unsafe.Sizeof(list)),
	)

	runtime.KeepAlive(server)
	runtime.KeepAlive(bypass)
	runtime.KeepAlive(options)
	runtime.KeepAlive(list)

	if err != nil {
		return fmt.Errorf("write Windows LAN proxy settings: %w", err)
	}

	// Inform WinINet that the settings have changed.
	if err := callInternetSetOption(
		internetOptionSettingsChanged,
		0,
		0,
	); err != nil {
		return fmt.Errorf("notify Windows proxy settings change: %w", err)
	}

	// Request that WinINet refresh its cached settings.
	if err := callInternetSetOption(
		internetOptionRefresh,
		0,
		0,
	); err != nil {
		return fmt.Errorf("refresh Windows proxy settings: %w", err)
	}

	return nil
}
