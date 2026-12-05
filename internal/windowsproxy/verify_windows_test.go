package windowsproxy

import (
	"errors"
	"testing"
)

func TestApplyAndVerifyProxy(t *testing.T) {
	originalFlags := uint32(
		proxyTypeDirect | proxyTypeAutoDetect,
	)

	original := ProxySettings{
		RawFlags: originalFlags,
		Flags:    decodeProxyFlags(originalFlags),
	}

	managed := managedProxySettings()

	t.Run("successful application", func(t *testing.T) {
		current := original
		writeCount := 0

		read := func() (ProxySettings, error) {
			return current, nil
		}

		write := func(settings ProxySettings) error {
			writeCount++
			current = settings
			return nil
		}

		err := applyAndVerifyProxy(
			original, managed, read, write,
		)
		if err != nil {
			t.Fatalf("apply and verify: %v", err)
		}

		if writeCount != 1 {
			t.Fatalf("write count = %d; want 1", writeCount)
		}

		if current != managed {
			t.Fatal("managed settings were not applied")
		}
	})

	t.Run("external change before application", func(t *testing.T) {
		current := original
		current.ProxyServer = "other-proxy:8080"

		writeCalled := false

		read := func() (ProxySettings, error) {
			return current, nil
		}

		write := func(ProxySettings) error {
			writeCalled = true
			return nil
		}

		err := applyAndVerifyProxy(
			original, managed, read, write,
		)
		if err == nil {
			t.Fatal("expected external change to be rejected")
		}

		if writeCalled {
			t.Fatal("proxy writer must not be called")
		}
	})

	t.Run("write failure", func(t *testing.T) {
		read := func() (ProxySettings, error) {
			return original, nil
		}

		write := func(ProxySettings) error {
			return errors.New("simulated write failure")
		}

		err := applyAndVerifyProxy(
			original, managed, read, write,
		)
		if err == nil {
			t.Fatal("expected write failure")
		}
	})

	t.Run("applied settings mismatch", func(t *testing.T) {
		read := func() (ProxySettings, error) {
			return original, nil
		}

		write := func(ProxySettings) error {
			return nil
		}

		err := applyAndVerifyProxy(
			original, managed, read, write,
		)
		if err == nil {
			t.Fatal("expected verification failure")
		}
	})

	t.Run("read failure", func(t *testing.T) {
		writeCalled := false

		read := func() (ProxySettings, error) {
			return ProxySettings{}, errors.New("simulated read failure")
		}

		write := func(ProxySettings) error {
			writeCalled = true
			return nil
		}

		err := applyAndVerifyProxy(
			original, managed, read, write,
		)
		if err == nil {
			t.Fatal("expected read failure")
		}

		if writeCalled {
			t.Fatal("proxy writer must not be called")
		}
	})

	t.Run("missing callbacks", func(t *testing.T) {
		err := applyAndVerifyProxy(
			original, managed, nil, nil,
		)

		if err == nil {
			t.Fatal("expected missing callbacks to be rejected")
		}
	})
}
