package windowsproxy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestProxySessionRejectsInitialReadFailure(t *testing.T) {
	dir := t.TempDir()
	readErr := errors.New("simulated initial read failure")

	read := func() (ProxySettings, error) {
		return ProxySettings{}, readErr
	}

	writeCalled := false
	write := func(ProxySettings) error {
		writeCalled = true
		return nil
	}

	session, err := startProxySessionInDir(dir, read, write)

	if session != nil {
		t.Fatal("failed startup returned a session")
	}

	if !errors.Is(err, readErr) {
		t.Fatalf("initial read error was lost: %v", err)
	}

	if writeCalled {
		t.Fatal("writer must not run after initial read failure")
	}

	path := filepath.Join(dir, recoveryFileName)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("unexpected recovery backup: %v", err)
	}
}

func TestProxySessionRejectsUnsupportedInitialSettings(t *testing.T) {
	dir := t.TempDir()

	flags := uint32(proxyTypeDirect | proxyTypeProxy)
	unsupported := ProxySettings{
		RawFlags:    flags,
		Flags:       decodeProxyFlags(flags),
		ProxyServer: "other-proxy:8080",
	}

	read := func() (ProxySettings, error) {
		return unsupported, nil
	}

	writeCalled := false
	write := func(ProxySettings) error {
		writeCalled = true
		return nil
	}

	session, err := startProxySessionInDir(dir, read, write)

	if err == nil || session != nil {
		t.Fatalf("unsupported settings accepted: session=%v err=%v",
			session, err)
	}

	if writeCalled {
		t.Fatal("unsupported settings must not be overwritten")
	}

	path := filepath.Join(dir, recoveryFileName)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("unexpected recovery backup: %v", err)
	}
}

func TestProxySessionRejectsChangeAfterBackup(t *testing.T) {
	dir := t.TempDir()
	original := testOriginalSettings()

	external := managedProxySettings()
	external.ProxyServer = "other-proxy:8080"

	readCount := 0
	writeCalled := false

	read := func() (ProxySettings, error) {
		readCount++
		if readCount == 1 {
			return original, nil
		}
		return external, nil
	}

	write := func(ProxySettings) error {
		writeCalled = true
		return nil
	}

	session, err := startProxySessionInDir(dir, read, write)

	if err == nil || session != nil {
		t.Fatalf("expected startup failure, got session=%v err=%v",
			session, err)
	}

	if writeCalled {
		t.Fatal("external proxy change must not be overwritten")
	}

	snapshot, err := loadSnapshotFromDir(dir)
	if err != nil {
		t.Fatalf("recovery backup must remain: %v", err)
	}

	savedOriginal, err := snapshot.settings()
	if err != nil {
		t.Fatalf("decode saved snapshot: %v", err)
	}

	if savedOriginal != original {
		t.Fatal("recovery backup does not contain original settings")
	}
}

func TestProxySessionPreservesBackupOnStopReadFailure(t *testing.T) {
	dir := t.TempDir()
	original := testOriginalSettings()
	current := original

	failRead := false

	read := func() (ProxySettings, error) {
		if failRead {
			return ProxySettings{}, errors.New("simulated read failure")
		}
		return current, nil
	}

	write := func(settings ProxySettings) error {
		current = settings
		return nil
	}

	session, err := startProxySessionInDir(dir, read, write)
	if err != nil {
		t.Fatalf("start session: %v", err)
	}

	failRead = true

	if err := session.Stop(); err == nil {
		t.Fatal("expected Stop to fail")
	}

	path := filepath.Join(dir, recoveryFileName)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("recovery backup must remain: %v", err)
	}

	if session.stopped {
		t.Fatal("failed session must not be marked as stopped")
	}

	// Restore test reader and verify Stop can be retried.
	failRead = false

	if err := session.Stop(); err != nil {
		t.Fatalf("retry Stop: %v", err)
	}

	if current != original {
		t.Fatal("retry did not restore original settings")
	}

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("backup should be removed after successful Stop: %v", err)
	}
}
