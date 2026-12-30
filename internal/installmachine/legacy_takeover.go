package installmachine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
)

const legacyTakeoverFormat = "tenetora-legacy-takeover-v1"

type legacyTakeoverJournal struct {
	Format     string `json:"format"`
	Home       string `json:"home"`
	Backup     string `json:"backup"`
	Phase      string `json:"phase"`
	Manifest   string `json:"manifest_sha256,omitempty"`
	Version    string `json:"version,omitempty"`
	FailedHome string `json:"failed_home,omitempty"`
	UpdatedAt  string `json:"updated_at"`
}

// legacyTakeoverEligible requires a complete historical Tenetora identity, but
// does not require every old wrapper or mirror byte to be replaceable. The
// takeover moves the whole old home into a retained backup; unknown, modified
// and redirected neighbors are never adopted by the new runtime.
func legacyTakeoverEligible(ctx context.Context, home string) (bool, error) {
	report, err := installownership.Inspect(ctx, installownership.Options{Home: home})
	if err != nil {
		return false, err
	}
	defer report.Close()
	if report.RuntimeResourcesVerified || len(report.LegacySources) == 0 || report.Layout != "LEGACY" && report.Layout != "MIXED" {
		return false, nil
	}
	return true, nil
}

func takeoverJournalPath(home string) string { return home + ".legacy-takeover.json" }

func writeLegacyTakeoverJournal(path string, value legacyTakeoverJournal) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0600)
}

func takeoverNonce() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func recoverLegacyTakeover(ctx context.Context, home string) error {
	marker := takeoverJournalPath(home)
	raw, err := os.ReadFile(marker)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var journal legacyTakeoverJournal
	if err := json.Unmarshal(raw, &journal); err != nil || journal.Format != legacyTakeoverFormat || journal.Home != home || journal.Backup == "" {
		return errors.New("legacy takeover journal is invalid; preserved for review")
	}
	if journal.Phase != "prepared" {
		return nil
	}
	if _, err := os.Lstat(home); err == nil {
		return errors.New("legacy takeover has an unfinished active home; preserved for recovery")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := os.Lstat(journal.Backup); err != nil {
		return errors.Join(errors.New("legacy takeover backup is missing; preserved for recovery"), err)
	}
	if err := os.Rename(journal.Backup, home); err != nil {
		return err
	}
	return os.Remove(marker)
}

func restoreLegacyLogs(backup, home string) error {
	source := filepath.Join(backup, "logs")
	target := filepath.Join(home, "logs")
	if _, err := os.Lstat(source); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if _, err := os.Lstat(target); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(source, target)
}

// takeoverLegacyRuntime moves the complete old home to a sibling backup before
// creating the native home. Only the diagnostic logs are restored into the new
// home; state, wrappers, caches and unknown entries remain in the backup so the
// native ownership contract cannot silently adopt them.
func takeoverLegacyRuntime(ctx context.Context, source, home, manifest string) (nativeinstall.Result, string, error) {
	if err := recoverLegacyTakeover(ctx, home); err != nil {
		return nativeinstall.Result{}, "", err
	}
	ok, err := legacyTakeoverEligible(ctx, home)
	if err != nil {
		return nativeinstall.Result{}, "", err
	}
	if !ok {
		return nativeinstall.Result{}, "", errors.New("legacy takeover requires a complete, unmodified Tenetora legacy home")
	}
	parent := filepath.Dir(home)
	nonce, err := takeoverNonce()
	if err != nil {
		return nativeinstall.Result{}, "", err
	}
	backup := home + ".legacy-backup-" + nonce
	marker := takeoverJournalPath(home)
	journal := legacyTakeoverJournal{Format: legacyTakeoverFormat, Home: home, Backup: backup, Phase: "prepared", Manifest: manifest, UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if err := writeLegacyTakeoverJournal(marker, journal); err != nil {
		return nativeinstall.Result{}, "", err
	}
	if err := os.Rename(home, backup); err != nil {
		_ = os.Remove(marker)
		return nativeinstall.Result{}, "", err
	}
	if err := os.Mkdir(home, 0700); err != nil {
		_ = os.Rename(backup, home)
		_ = os.Remove(marker)
		return nativeinstall.Result{}, "", err
	}
	activation, installErr := nativeinstall.Install(ctx, source, home, manifest)
	if installErr != nil {
		failedHome := home + ".native-failed-" + nonce
		if err := os.Rename(home, failedHome); err != nil {
			journal.Phase = "failed-recovery-required"
			journal.FailedHome = home
			journal.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
			_ = writeLegacyTakeoverJournal(marker, journal)
			return activation, backup, errors.Join(installErr, err)
		}
		restoreErr := os.Rename(backup, home)
		journal.Phase = "failed-restored"
		journal.FailedHome = failedHome
		journal.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		if writeErr := writeLegacyTakeoverJournal(marker, journal); writeErr != nil {
			restoreErr = errors.Join(restoreErr, writeErr)
		}
		return activation, backup, errors.Join(installErr, restoreErr)
	}
	if err := restoreLegacyLogs(backup, home); err != nil {
		return activation, backup, fmt.Errorf("native runtime installed but legacy logs could not be restored: %w", err)
	}
	journal.Phase = "committed"
	journal.Version = activation.Version
	journal.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := writeLegacyTakeoverJournal(filepath.Join(backup, "takeover.json"), journal); err != nil {
		return activation, backup, err
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		return activation, backup, err
	}
	_ = os.Chmod(parent, 0700)
	return activation, backup, nil
}
