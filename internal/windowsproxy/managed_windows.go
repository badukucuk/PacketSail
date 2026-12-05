package windowsproxy

const (
	managedProxyServer = "https=127.0.0.1:9877"
)

// managedProxySettings describes the Windows LAN proxy configuration PacketSail intends to apply.
// It does not change any Windows settings.
func managedProxySettings() ProxySettings {
	rawFlags := uint32(proxyTypeDirect | proxyTypeProxy)

	return ProxySettings{
		RawFlags:    rawFlags,
		Flags:       decodeProxyFlags(rawFlags),
		ProxyServer: managedProxyServer,
	}
}
