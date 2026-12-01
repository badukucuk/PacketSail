package main

import "github.com/badukucuk/PacketSail/internal/macosproxy"

// startSystemProxy preserves the existing macOS proxy lifecycle.
func startSystemProxy() (func() error, error) {
	session, err := macosproxy.Start()
	if err != nil {
		return nil, err
	}

	return session.Stop, nil
}

func recoverSystemProxy() error {
	return macosproxy.Recover()
}
