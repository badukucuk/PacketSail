package main

import "github.com/badukucuk/PacketSail/internal/windowsproxy"

// startSystemProxy starts a recovery-protected Windows proxy session.
// The HTTP CONNECT listener must already be running.
// The caller must hold PacketSail's instance lock.
func startSystemProxy() (func() error, error) {
	return windowsproxy.Start()
}

// recoverSystemProxy restores the original Windows proxy settings from a previously saved PacketSail recovery snapshot.
func recoverSystemProxy() error {
	return windowsproxy.Recover()
}
