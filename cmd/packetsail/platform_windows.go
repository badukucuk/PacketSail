package main

import "fmt"

// Windows system proxy management is not implemented yet.
// Refuse automatic configuration rather than claiming it succeeded.
func startSystemProxy() (func() error, error) {
	return nil, fmt.Errorf("automatic Windows system proxy configuration is not supported yet; use --no-auto-proxy")
}

func recoverSystemProxy() error {
	return fmt.Errorf("Windows system proxy recovery is not supported yet")
}
