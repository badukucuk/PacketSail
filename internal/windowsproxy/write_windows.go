package windowsproxy

import "fmt"

// writeSettings describes the values that will eventually be passed to WinINet when changing the LAN proxy configuration.
type writeSettings struct {
	Flags       uint32
	ProxyServer string
	ProxyBypass string
}

// prepareWriteSettings accepts only a supported original configuration or PacketSail's exact managed configuration.
// It does not modify Windows settings.
func prepareWriteSettings(settings ProxySettings) (writeSettings, error) {
	managed := managedProxySettings()

	if settings != managed {
		if err := validateInitialSettings(settings); err != nil {
			return writeSettings{}, fmt.Errorf(
				"unsupported proxy configuration for writing: %w",
				err,
			)
		}
	}

	// ProxyFlags is derived information.
	// Do not accept inconsistent values when preparing a system change.
	if settings.Flags != decodeProxyFlags(settings.RawFlags) {
		return writeSettings{}, fmt.Errorf(
			"Windows proxy flags do not match raw flags",
		)
	}

	return writeSettings{
		Flags:       settings.RawFlags,
		ProxyServer: settings.ProxyServer,
		ProxyBypass: settings.ProxyBypass,
	}, nil
}
