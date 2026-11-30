# PacketSail

PacketSail is an open-source DPI circumvention tool written in Go, designed to help restore access to online services on networks where connectivity is restricted by Deep Packet Inspection (DPI).

The project aims to provide a lightweight, cross-platform solution for users affected by network-level restrictions.

Discord connectivity on macOS is the first implemented and verified use case. Windows support is planned for the future.

## Features

- Local SOCKS5 and HTTP CONNECT proxies
- Experimental TLS ClientHello fragmentation
- Three fragmentation strategies: `sni-midpoint`, `before-sni`, and `dual-split`
- DNS-over-HTTPS (DoH) resolution
- Support for Discord Voice Gateway TLS ports
- Automatic macOS HTTPS system proxy configuration and restoration
- Recovery command for interrupted macOS proxy sessions

## Project Status

PacketSail is currently in active development and remains experimental.

The latest available version can be found on the [GitHub Releases](https://github.com/badukucuk/PacketSail/releases) page.

PacketSail has successfully enabled Discord desktop connectivity on macOS across multiple tested networks, including messaging, media transfers, and voice communication.

The `dual-split` fragmentation strategy is currently the recommended configuration for the tested Discord environment.

PacketSail remains experimental. Compatibility may vary depending on the network, service, and filtering mechanisms involved.

## Requirements

- macOS (Apple Silicon or Intel)
- Go 1.27.3 or later (only when building from source)

## Installation

### Prebuilt macOS Binaries

Starting with v0.3.0, PacketSail provides prebuilt binaries for Apple Silicon (`arm64`) and Intel (`amd64`) Macs.

Download the appropriate archive and `SHA256SUMS` file from the [GitHub Releases](https://github.com/badukucuk/PacketSail/releases) page.

Verify the downloaded archive in the directory containing the archive and checksum file:

```bash
shasum -a 256 -c SHA256SUMS
```

Extract the archive matching your Mac's architecture:

```bash
tar -xzf packetsail_v0.3.0_darwin_arm64.tar.gz
```

For Intel Macs, use the `darwin_amd64` archive instead.

Run PacketSail from the extracted directory:

```bash
cd packetsail_v0.3.0_darwin_arm64
./packetsail --version
```

Replace `v0.3.0` with the version you downloaded.

### macOS Security

Prebuilt PacketSail binaries are not currently signed with an Apple Developer ID certificate or notarized by Apple.

macOS Gatekeeper may prevent the application from launching because Apple cannot verify it.

If you downloaded PacketSail from the official GitHub repository, verified the archive checksum, and trust the application:

1. Attempt to launch PacketSail.
2. Open **System Settings > Privacy & Security**.
3. Find the security message concerning PacketSail.
4. Select **Open Anyway**, if available, and confirm.

Do not bypass macOS security warnings that explicitly identify the application as malicious or potentially damaging.

Checksum verification confirms file integrity against the published checksum; it does not establish that software is safe.

### Building from Source

To build PacketSail yourself, install Go 1.27.3 or later:

```bash
git clone https://github.com/badukucuk/PacketSail.git
cd PacketSail
go build -o bin/packetsail ./cmd/packetsail
```

Development builds report `PacketSail dev` unless a version is supplied through build-time linker flags.

## Usage

### Discord on macOS

Start PacketSail with the HTTP CONNECT proxy and the `dual-split` strategy:

```bash
./bin/packetsail --http-proxy --fragment \
  --fragment-strategy=dual-split
```

On macOS, PacketSail automatically detects the active network service and configures its HTTPS proxy to use `127.0.0.1:9877`.

When PacketSail is stopped normally with `Ctrl+C`, it attempts to restore the original HTTPS proxy settings and removes the recovery backup after successful verification.

PacketSail also supports initially disabled HTTPS proxy configurations with an empty server and port. These settings are preserved and restored automatically after a normal shutdown.

To manage the system HTTPS proxy manually instead:

```bash
./bin/packetsail --http-proxy --fragment \
  --fragment-strategy=dual-split --no-auto-proxy
```

In manual mode, configure your macOS network service's HTTPS proxy:

- **Server:** `127.0.0.1`
- **Port:** `9877`

Disable or restore that configuration manually after stopping PacketSail.

### Proxy Recovery

An unexpected termination may leave the macOS HTTPS proxy pointing to PacketSail after its local server has stopped.

If a previous recovery backup exists, run:

```bash
./bin/packetsail --recover-proxy
```

PacketSail checks the saved configuration and restores it only when the current settings are compatible with safe recovery.

If the settings have been changed by another application or by the user, PacketSail refuses to overwrite them and preserves the backup.

The recovery command requires an existing backup and cannot run alongside another PacketSail instance.

Do not manually delete a recovery backup before verifying that the original network settings have been restored.

### SOCKS5 Proxy

```bash
./bin/packetsail --proxy
```

The SOCKS5 proxy listens on `127.0.0.1:9876`.

### TLS Fragmentation Strategies

Enable TLS fragmentation using one of the supported strategies:

| Strategy | Description |
|---|---|
| `sni-midpoint` | Splits the ClientHello within the SNI hostname (default) |
| `before-sni` | Splits immediately before the SNI hostname |
| `dual-split` | Splits within the SNI and uses separate initial TCP writes |

Fragmentation is disabled by default.

### Debugging

Enable additional HTTP CONNECT logging with `--debug`:

```bash
./bin/packetsail --http-proxy --fragment \
  --fragment-strategy=dual-split --debug
```

Diagnostics include connection attempts, destination addresses, errors, and tunnel lifecycle events.

Debug logging is disabled by default.

### Other Commands

```bash
./bin/packetsail --help
./bin/packetsail --version
```

## Limitations

- IPv4 TCP connections only
- No UDP relay or IPv6 support
- No SOCKS5 authentication
- HTTP CONNECT supports port `443` and selected additional TLS ports for `*.discord.media`
- Discord voice UDP traffic is not routed through PacketSail
- TLS fragmentation does not guarantee successful DPI circumvention
- TLS fragmentation does not guarantee connectivity on every restricted network
- Automatic system proxy management is currently available on macOS only
- Active network service detection is performed at startup; switching networks while PacketSail runs is not automatically handled
- VPN and complex routing configurations may not be supported
- Authenticated HTTPS proxy configurations are not supported for automatic restoration
- Unexpected termination requires recovery using `--recover-proxy`; recovery is not performed automatically
- Changing macOS proxy settings may require administrative privileges

PacketSail is intended for local experimental use.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
