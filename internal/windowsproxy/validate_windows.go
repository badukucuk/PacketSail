package windowsproxy

import "fmt"

const supportedProxyFlags = proxyTypeDirect | proxyTypeAutoDetect

// validateInitialSettings checks whether PacketSail currently supports managing this Windows proxy configuration.
// This is a conservative eligibility check, not a guarantee that the settings can already be restored.
func validateInitialSettings(settings ProxySettings) error {
	// Reject flags that PacketSail does not understand or support.
	if unknown := settings.RawFlags &^ supportedProxyFlags; unknown != 0 {
		return fmt.Errorf(
			"unsupported Windows proxy flags: 0x%X",
			unknown,
		)
	}

	// The default LAN configuration must allow direct connections.
	if settings.RawFlags&proxyTypeDirect == 0 {
		return fmt.Errorf(
			"Windows proxy configuration does not allow direct connections",
		)
	}

	// Preserve configurations with existing manual proxy values.
	// Even disabled values may be needed for exact restoration.
	if settings.ProxyServer != "" {
		return fmt.Errorf(
			"existing Windows proxy server configuration is not supported yet",
		)
	}

	if settings.ProxyBypass != "" {
		return fmt.Errorf(
			"existing Windows proxy bypass configuration is not supported yet",
		)
	}

	if settings.AutoConfigURL != "" {
		return fmt.Errorf(
			"existing Windows automatic configuration URL is not supported yet",
		)
	}

	return nil
}
