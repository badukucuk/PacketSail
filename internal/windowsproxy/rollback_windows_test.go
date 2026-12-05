package windowsproxy

import (
	"errors"
	"testing"
)

func TestRollbackFailedApply(t *testing.T) {
	flags := uint32(proxyTypeDirect | proxyTypeAutoDetect)

	original := ProxySettings{
		RawFlags: flags,
		Flags:    decodeProxyFlags(flags),
	}

	managed := managedProxySettings()
	applyErr := errors.New("simulated application failure")

	t.Run("managed settings are restored", func(t *testing.T) {
		current := managed
		writes := 0

		read := func() (ProxySettings, error) {
			return current, nil
		}

		write := func(settings ProxySettings) error {
			writes++
			current = settings
			return nil
		}

		err := rollbackFailedApply(
			original, applyErr, read, write,
		)

		if !errors.Is(err, applyErr) {
			t.Fatalf("original application error was lost: %v", err)
		}

		if current != original || writes != 1 {
			t.Fatalf("rollback failed: current=%+v, writes=%d",
				current, writes)
		}
	})

	t.Run("original settings require no write", func(t *testing.T) {
		writes := 0

		read := func() (ProxySettings, error) {
			return original, nil
		}

		write := func(ProxySettings) error {
			writes++
			return nil
		}

		err := rollbackFailedApply(
			original, applyErr, read, write,
		)

		if !errors.Is(err, applyErr) {
			t.Fatalf("original error was lost: %v", err)
		}

		if writes != 0 {
			t.Fatalf("unexpected writes: %d", writes)
		}
	})

	t.Run("external changes are preserved", func(t *testing.T) {
		current := managed
		current.ProxyServer = "another-proxy:8080"

		writes := 0

		read := func() (ProxySettings, error) {
			return current, nil
		}

		write := func(ProxySettings) error {
			writes++
			return nil
		}

		err := rollbackFailedApply(
			original, applyErr, read, write,
		)

		if err == nil || writes != 0 {
			t.Fatalf("unsafe rollback: err=%v writes=%d", err, writes)
		}

		if !errors.Is(err, applyErr) {
			t.Fatalf("application error was lost: %v", err)
		}
	})

	t.Run("rollback write failure", func(t *testing.T) {
		rollbackErr := errors.New("simulated rollback write failure")

		read := func() (ProxySettings, error) {
			return managed, nil
		}

		write := func(ProxySettings) error {
			return rollbackErr
		}

		err := rollbackFailedApply(
			original, applyErr, read, write,
		)

		if !errors.Is(err, applyErr) {
			t.Fatalf("application error was lost: %v", err)
		}

		if !errors.Is(err, rollbackErr) {
			t.Fatalf("rollback error was lost: %v", err)
		}
	})

	t.Run("rollback read failure", func(t *testing.T) {
		readErr := errors.New("simulated rollback read failure")
		writes := 0

		read := func() (ProxySettings, error) {
			return ProxySettings{}, readErr
		}

		write := func(ProxySettings) error {
			writes++
			return nil
		}

		err := rollbackFailedApply(
			original, applyErr, read, write,
		)

		if !errors.Is(err, applyErr) ||
			!errors.Is(err, readErr) {
			t.Fatalf("expected both errors: %v", err)
		}

		if writes != 0 {
			t.Fatal("writer must not run after read failure")
		}
	})

	t.Run("missing application error is rejected", func(t *testing.T) {
		err := rollbackFailedApply(
			original, nil, nil, nil,
		)

		if err == nil {
			t.Fatal("expected missing application error to be rejected")
		}
	})
}
