package windowsproxy

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	internetOptionPerConnectionOption = 75

	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39

	internetPerConnFlags         = 1
	internetPerConnProxyServer   = 2
	internetPerConnProxyBypass   = 3
	internetPerConnAutoConfigURL = 4
	internetPerConnFlagsUI       = 10

	proxyTypeDirect        = 0x00000001
	proxyTypeProxy         = 0x00000002
	proxyTypeAutoConfigURL = 0x00000004
	proxyTypeAutoDetect    = 0x00000008
)

var (
	wininet                  = syscall.NewLazyDLL("wininet.dll")
	procInternetQueryOptionW = wininet.NewProc("InternetQueryOptionW")
	procInternetSetOptionW   = wininet.NewProc("InternetSetOptionW")

	kernel32       = syscall.NewLazyDLL("kernel32.dll")
	procGlobalFree = kernel32.NewProc("GlobalFree")
)

// perConnectionOption matches INTERNET_PER_CONN_OPTIONW.
// The Value field represents the native union.
type perConnectionOption struct {
	Option uint32
	Value  uintptr
}

// perConnectionOptionList matches INTERNET_PER_CONN_OPTION_LISTW.
type perConnectionOptionList struct {
	Size        uint32
	Connection  *uint16
	OptionCount uint32
	OptionError uint32
	Options     *perConnectionOption
}

// ProxyFlags describes the configured connection modes.
type ProxyFlags struct {
	Direct        bool
	Manual        bool
	AutoConfigURL bool
	AutoDetect    bool
}

// ProxySettings contains the current user's default LAN proxy configuration.
type ProxySettings struct {
	RawFlags      uint32
	Flags         ProxyFlags
	ProxyServer   string
	ProxyBypass   string
	AutoConfigURL string
}

// ReadProxyFlags queries the current user's default LAN proxy modes.
// It does not modify Windows proxy settings.
func ReadProxyFlags() (ProxyFlags, error) {
	options := [1]perConnectionOption{
		{Option: internetPerConnFlagsUI},
	}

	list := perConnectionOptionList{
		Size:        uint32(unsafe.Sizeof(perConnectionOptionList{})),
		OptionCount: uint32(len(options)),
		Options:     &options[0],
	}

	size := list.Size

	result, _, callErr := procInternetQueryOptionW.Call(
		0,
		internetOptionPerConnectionOption,
		uintptr(unsafe.Pointer(&list)),
		uintptr(unsafe.Pointer(&size)),
	)

	runtime.KeepAlive(options)
	runtime.KeepAlive(list)

	if result == 0 {
		return ProxyFlags{}, fmt.Errorf(
			"query Windows proxy connection flags: %w",
			callErr,
		)
	}

	return decodeProxyFlags(uint32(options[0].Value)), nil
}

func decodeProxyFlags(flags uint32) ProxyFlags {
	return ProxyFlags{
		Direct:        flags&proxyTypeDirect != 0,
		Manual:        flags&proxyTypeProxy != 0,
		AutoConfigURL: flags&proxyTypeAutoConfigURL != 0,
		AutoDetect:    flags&proxyTypeAutoDetect != 0,
	}
}

func ReadProxySettings() (ProxySettings, error) {
	options := [4]perConnectionOption{
		{Option: internetPerConnFlagsUI},
		{Option: internetPerConnProxyServer},
		{Option: internetPerConnProxyBypass},
		{Option: internetPerConnAutoConfigURL},
	}

	list := perConnectionOptionList{
		Size:        uint32(unsafe.Sizeof(perConnectionOptionList{})),
		OptionCount: uint32(len(options)),
		Options:     &options[0],
	}

	size := list.Size

	result, _, callErr := procInternetQueryOptionW.Call(
		0,
		internetOptionPerConnectionOption,
		uintptr(unsafe.Pointer(&list)),
		uintptr(unsafe.Pointer(&size)),
	)

	runtime.KeepAlive(options)
	runtime.KeepAlive(list)

	// WinINet allocates memory for string results.
	// Free every returned pointer, including on query failure.
	defer func() {
		for i := 1; i < len(options); i++ {
			if options[i].Value != 0 {
				procGlobalFree.Call(options[i].Value)
			}
		}
	}()

	if result == 0 {
		return ProxySettings{}, fmt.Errorf(
			"query Windows proxy settings: %w",
			callErr,
		)
	}

	server, err := readWinINetString(
		*(**uint16)(unsafe.Pointer(&options[1].Value)),
	)
	if err != nil {
		return ProxySettings{}, fmt.Errorf("read proxy server: %w", err)
	}

	bypass, err := readWinINetString(
		*(**uint16)(unsafe.Pointer(&options[2].Value)),
	)
	if err != nil {
		return ProxySettings{}, fmt.Errorf("read proxy bypass: %w", err)
	}

	autoConfigURL, err := readWinINetString(
		*(**uint16)(unsafe.Pointer(&options[3].Value)),
	)
	if err != nil {
		return ProxySettings{}, fmt.Errorf("read auto-configuration URL: %w", err)
	}

	rawFlags := uint32(options[0].Value)

	return ProxySettings{
		RawFlags:      rawFlags,
		Flags:         decodeProxyFlags(rawFlags),
		ProxyServer:   server,
		ProxyBypass:   bypass,
		AutoConfigURL: autoConfigURL,
	}, nil
}

// readWinINetString copies a null-terminated UTF-16 string before the owning Windows allocation is released.
func readWinINetString(ptr *uint16) (string, error) {
	if ptr == nil {
		return "", nil
	}

	const maxUTF16Units = 32768

	units := make([]uint16, 0, 64)

	for i := 0; i < maxUTF16Units; i++ {
		value := *(*uint16)(unsafe.Add(
			unsafe.Pointer(ptr),
			uintptr(i)*unsafe.Sizeof(uint16(0)),
		))

		if value == 0 {
			return syscall.UTF16ToString(units), nil
		}

		units = append(units, value)
	}

	return "", fmt.Errorf("Windows proxy string exceeds supported length")
}
