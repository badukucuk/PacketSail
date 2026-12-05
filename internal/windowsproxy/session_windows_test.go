package windowsproxy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func testOriginalSettings() ProxySettings {
	flags := uint32(proxyTypeDirect | proxyTypeAutoDetect)

	return ProxySettings{
		RawFlags: flags,
		Flags:    decodeProxyFlags(flags),
	}
}

func TestProxySessionStartAndStop(t *testing.T) {
	dir := t.TempDir()
	original := testOriginalSettings()
	current := original

	read := func() (ProxySettings, error) {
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

	if current != managedProxySettings() {
		t.Fatal("managed proxy settings were not applied")
	}

	path := filepath.Join(dir, recoveryFileName)

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("recovery backup missing: %v", err)
	}

	if err := session.Stop(); err != nil {
		t.Fatalf("stop session: %v", err)
	}

	if current != original {
		t.Fatal("original proxy settings were not restored")
	}

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("recovery backup should be removed: %v", err)
	}

	// Calling Stop twice must not perform another restoration.
	if err := session.Stop(); err != nil {
		t.Fatalf("second stop: %v", err)
	}
}

func TestProxySessionPreservesBackupOnApplyFailure(t *testing.T) {
	dir := t.TempDir()
	original := testOriginalSettings()
	current := original
	applyErr := errors.New("simulated apply failure")

	read := func() (ProxySettings, error) {
		return current, nil
	}

	write := func(settings ProxySettings) error {
		if settings == managedProxySettings() {
			current = settings
			return applyErr
		}

		current = settings
		return nil
	}

	session, err := startProxySessionInDir(dir, read, write)

	if session != nil {
		t.Fatal("failed application must not return a session")
	}

	if !errors.Is(err, applyErr) {
		t.Fatalf("application error was lost: %v", err)
	}

	if current != original {
		t.Fatal("rollback did not restore original settings")
	}

	path := filepath.Join(dir, recoveryFileName)

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("recovery backup must remain: %v", err)
	}
}

func TestProxySessionRejectsExistingBackup(t *testing.T) {
	dir := t.TempDir()
	original := testOriginalSettings()

	snapshot, err := newRecoverySnapshot(original)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := saveSnapshotToDir(dir, snapshot); err != nil {
		t.Fatal(err)
	}

	writeCalled := false

	read := func() (ProxySettings, error) {
		return original, nil
	}

	write := func(ProxySettings) error {
		writeCalled = true
		return nil
	}

	if _, err := startProxySessionInDir(dir, read, write); err == nil {
		t.Fatal("expected existing backup to block startup")
	}

	if writeCalled {
		t.Fatal("writer must not run with an unresolved backup")
	}
}

func TestProxySessionPreservesExternalChanges(t *testing.T) {
	dir := t.TempDir()
	original := testOriginalSettings()
	current := original

	read := func() (ProxySettings, error) {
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

	current = managedProxySettings()
	current.ProxyServer = "external-proxy:8080"

	if err := session.Stop(); err == nil {
		t.Fatal("expected external change to block restoration")
	}

	if current.ProxyServer != "external-proxy:8080" {
		t.Fatal("external settings were overwritten")
	}

	path := filepath.Join(dir, recoveryFileName)

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("recovery backup must remain: %v", err)
	}
}
