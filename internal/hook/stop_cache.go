package hook

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
)

const stopReminderFormat = "tenetora-go-stop-reminder-v1"
const stopReminderTTL = 12 * time.Hour
const stopReminderLimit = 4096

type stopReminderRecord struct {
	Format          string `json:"format"`
	RootFingerprint string `json:"root_fingerprint"`
	ReminderHash    string `json:"reminder_hash"`
	ShownAt         string `json:"shown_at"`
}

func stopReminderHash(p Prepared) string {
	identity := p.Identity.ConversationID
	if identity == "" {
		identity = p.Identity.SessionID
	}
	if identity == "" {
		return ""
	}
	return observation.Hash([]byte("ordinary-stop\x00" + identity))
}

func stopReminderPath(p Prepared) (string, string) {
	prefix := p.cachePrefix
	if prefix == "" {
		prefix = CacheDirectory
	}
	base := prefix + "/" + p.Platform
	return base + "/.stop-" + p.stopReminderKey + ".json", base + "/.stop-" + p.stopReminderKey + ".lock"
}

func decodeStopReminder(raw []byte) (stopReminderRecord, error) {
	var value stopReminderRecord
	if err := strictjson.DecodeFields(raw, &value, "format", "root_fingerprint", "reminder_hash", "shown_at"); err != nil {
		return value, err
	}
	if value.Format != stopReminderFormat || !cacheDigest.MatchString(value.RootFingerprint) || !cacheDigest.MatchString(value.ReminderHash) {
		return value, errors.New("ordinary Stop reminder has invalid binding")
	}
	if _, err := time.Parse(time.RFC3339Nano, value.ShownAt); err != nil {
		return value, err
	}
	return value, nil
}

func stopReminderShown(ctx context.Context, p Prepared, now time.Time) (bool, error) {
	if !p.Governed || p.stopReminderKey == "" {
		return false, nil
	}
	location, err := openCache(ctx, p, false)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer location.close()
	if err := location.check(ctx); err != nil {
		return false, err
	}
	if err := cachePrivate(ctx, location.store, p, false); err != nil {
		return false, err
	}
	path, _ := stopReminderPath(p)
	raw, selected, err := location.store.SelectInput(ctx, path, stopReminderLimit, safeio.InputPrivateState)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := selected.Close(); err != nil {
		return false, err
	}
	record, err := decodeStopReminder(raw)
	if err != nil || record.RootFingerprint != observation.Hash([]byte(p.Root)) || record.ReminderHash != p.stopReminderKey {
		return false, err
	}
	shown, err := time.Parse(time.RFC3339Nano, record.ShownAt)
	if err != nil {
		return false, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return !shown.After(now) && now.Sub(shown) <= stopReminderTTL, nil
}

// FinalizeStopReminder records an ordinary Stop only after the host output was
// emitted successfully. It never stores the conversation or session identity.
func FinalizeStopReminder(ctx context.Context, p Prepared, now time.Time) error {
	if !p.Governed || !p.stopReminderEligible || p.stopReminderSuppressed || p.stopReminderKey == "" {
		return nil
	}
	location, err := openCache(ctx, p, true)
	if err != nil {
		return err
	}
	defer location.close()
	store := location.store
	if err := store.EnsureDirectory(ctx, p.cachePrefix+"/"+p.Platform); err != nil {
		return err
	}
	if err := cachePrivate(ctx, store, p, true); err != nil {
		return err
	}
	path, lock := stopReminderPath(p)
	if _, err := store.EntryKind(lock); errors.Is(err, fs.ErrNotExist) {
		if err := store.PublishNewContext(ctx, lock, nil); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	} else if err != nil {
		return err
	}
	lease, err := store.LockExistingNative(ctx, lock)
	if err != nil {
		return err
	}
	defer lease.Close()
	if raw, selected, err := store.SelectInput(ctx, path, stopReminderLimit, safeio.InputPrivateState); err == nil {
		if closeErr := selected.Close(); closeErr != nil {
			return closeErr
		}
		if _, decodeErr := decodeStopReminder(raw); decodeErr != nil {
			return decodeErr
		}
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	record, err := json.Marshal(stopReminderRecord{Format: stopReminderFormat, RootFingerprint: observation.Hash([]byte(p.Root)), ReminderHash: p.stopReminderKey, ShownAt: now.UTC().Format(time.RFC3339Nano)})
	if err != nil {
		return err
	}
	record = append(record, '\n')
	if strings.Contains(string(record), p.Identity.ConversationID) || strings.Contains(string(record), p.Identity.SessionID) {
		return errors.New("ordinary Stop reminder exposed host identity")
	}
	return store.PublishModeCheckedContext(ctx, path, record, 0600, func(check context.Context) error {
		return errors.Join(location.check(check), cachePrivate(check, store, p, true), lease.Check(check))
	})
}
