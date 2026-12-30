package hook

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
)

const CacheDirectory = ".tenetora/.cache/hook-context/go-v1"
const cacheFormat = "tenetora-go-hook-context-cache-v1"
const cacheLimit = 32768
const cacheTTL = 12 * time.Hour

type cacheEntry struct {
	SourceSHA256    string `json:"source_sha256"`
	RuleFingerprint string `json:"rule_fingerprint"`
	ObservedAt      string `json:"observed_at"`
	FullChars       int    `json:"full_chars"`
	EmittedChars    int    `json:"emitted_chars"`
}
type cacheDocument struct {
	Format             string                `json:"format"`
	StorageFingerprint string                `json:"storage_fingerprint"`
	RootFingerprint    string                `json:"root_fingerprint"`
	Platform           string                `json:"platform"`
	SessionHash        string                `json:"session_hash"`
	Entries            map[string]cacheEntry `json:"entries"`
}

func cachePaths(p Prepared) (string, string) {
	prefix := p.cachePrefix
	if prefix == "" {
		prefix = CacheDirectory
	}
	base := prefix + "/" + p.Platform
	return base + "/" + p.sessionHash + ".json", base + "/." + p.sessionHash + ".lock"
}
func cacheKey(p Prepared) string { return observation.HashValue(p.contexts) }
func cachePrivate(ctx context.Context, store *safeio.Store, p Prepared, creating bool) error {
	if err := CheckPrepared(ctx, p); err != nil {
		return err
	}
	for _, path := range []string{p.cachePrefix, p.cachePrefix + "/" + p.Platform} {
		entry, err := store.SelectMetadata(ctx, path, safeio.MetadataPrivateOwned)
		if errors.Is(err, fs.ErrNotExist) && !creating {
			continue
		}
		if err != nil {
			return err
		}
		facts, err := entry.Facts()
		if err := errors.Join(err, entry.Close()); err != nil {
			return err
		}
		if facts.Kind != "directory" || runtime.GOOS != "windows" && facts.Mode.Perm() != 0700 {
			return errors.New("Hook context cache directory is unsafe or not private")
		}
	}
	return nil
}
func readCache(ctx context.Context, store *safeio.Store, p Prepared) (cacheDocument, []byte, *safeio.InputVersion, error) {
	value := cacheDocument{Format: cacheFormat, RootFingerprint: observation.Hash([]byte(p.Root)), StorageFingerprint: store.Fingerprint(), Platform: p.Platform, SessionHash: p.sessionHash, Entries: map[string]cacheEntry{}}
	path, _ := cachePaths(p)
	raw, selected, err := store.SelectInput(ctx, path, cacheLimit, safeio.InputPrivateState)
	if errors.Is(err, fs.ErrNotExist) {
		return value, nil, nil, nil
	}
	if err != nil {
		return value, nil, nil, err
	}
	if strictjson.DecodeFields(raw, &value, "format", "root_fingerprint", "storage_fingerprint", "platform", "session_hash", "entries") != nil || value.Format != cacheFormat || value.RootFingerprint != observation.Hash([]byte(p.Root)) || value.StorageFingerprint != store.Fingerprint() || value.Platform != p.Platform || value.SessionHash != p.sessionHash || value.Entries == nil || len(value.Entries) > 32 {
		return value, raw, selected, errors.New("Hook context cache has invalid schema/binding")
	}
	var wire struct {
		Entries map[string]json.RawMessage `json:"entries"`
	}
	if json.Unmarshal(raw, &wire) != nil {
		return value, raw, selected, errors.New("invalid Hook cache entries")
	}
	for key, entry := range value.Entries {
		if strictjson.DecodeFields(wire.Entries[key], &entry, "source_sha256", "rule_fingerprint", "observed_at", "full_chars", "emitted_chars") != nil {
			return value, raw, selected, errors.New("Hook cache entry schema is not exact")
		}
		if !cacheDigest.MatchString(key) || !cacheDigest.MatchString(entry.SourceSHA256) || !cacheDigest.MatchString(entry.RuleFingerprint) || entry.FullChars <= 0 || entry.EmittedChars != entry.FullChars {
			return value, raw, selected, errors.New("Hook cache does not attest a complete prior context emission")
		}
		if _, err := time.Parse(time.RFC3339Nano, entry.ObservedAt); err != nil {
			return value, raw, selected, err
		}
	}
	return value, raw, selected, nil
}
func cacheHit(ctx context.Context, p Prepared, now time.Time) (bool, error) {
	if p.sessionHash == "" {
		return false, nil
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	location, err := openCache(ctx, p, false)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer location.close()
	store := location.store
	if err = location.check(ctx); err != nil {
		return false, err
	}
	if err = cachePrivate(ctx, store, p, false); err != nil {
		return false, err
	}
	value, _, selected, err := readCache(ctx, store, p)
	if selected != nil {
		err = errors.Join(err, selected.Close())
	}
	if err != nil {
		return false, err
	}
	entry, present := value.Entries[cacheKey(p)]
	if !present || entry.SourceSHA256 != p.SourceSHA256 || entry.RuleFingerprint != p.rulesFingerprint || entry.FullChars != p.FullChars {
		return false, nil
	}
	at, _ := time.Parse(time.RFC3339Nano, entry.ObservedAt)
	return !at.After(now) && now.Sub(at) <= cacheTTL, nil
}

// FinalizeEmission is called only after the actual response was successfully
// written. An unacknowledged or shortened emission cannot create a reuse hit.
func FinalizeEmission(ctx context.Context, p Prepared, now time.Time) error {
	if !p.CacheEligible {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if err := CheckPrepared(ctx, p); err != nil {
		return err
	}
	location, err := openCache(ctx, p, true)
	if err != nil {
		return err
	}
	defer location.close()
	store := location.store
	if err = store.EnsureDirectory(ctx, p.cachePrefix+"/"+p.Platform); err != nil {
		return err
	}
	if err = cachePrivate(ctx, store, p, true); err != nil {
		return err
	}
	path, lock := cachePaths(p)
	if _, err = store.EntryKind(lock); errors.Is(err, fs.ErrNotExist) {
		if err = store.PublishNewContext(ctx, lock, nil); err != nil && !errors.Is(err, fs.ErrExist) {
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
	fence := func(c context.Context) error {
		if err := location.check(c); err != nil {
			return err
		}
		if err := CheckPrepared(c, p); err != nil {
			return err
		}
		if err := cachePrivate(c, store, p, true); err != nil {
			return err
		}
		return lease.Check(c)
	}
	if err = fence(ctx); err != nil {
		return err
	}
	if _, err = store.RecoverFixed(ctx, path); err != nil {
		return err
	}
	value, raw, selected, err := readCache(ctx, store, p)
	if selected != nil {
		defer selected.Close()
	}
	if err != nil {
		return err
	}
	// The finite per-session set stores digests and numeric facts, never prompts,
	// rules, host IDs, native execution markers, or old authority snapshots.
	if len(value.Entries) >= 32 {
		value.Entries = map[string]cacheEntry{}
	}
	value.Entries[cacheKey(p)] = cacheEntry{SourceSHA256: p.SourceSHA256, RuleFingerprint: p.rulesFingerprint, ObservedAt: now.UTC().Format(time.RFC3339Nano), FullChars: p.FullChars, EmittedChars: p.EmittedChars}
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if err = fence(ctx); err != nil {
		return err
	}
	var proof safeio.PublicationProof
	capture := func(proposed safeio.PublicationProof) error { proof = proposed; return fence(ctx) }
	if selected == nil {
		err = store.PublishModeContext(ctx, path, encoded, 0600, capture)
	} else {
		err = store.ReplaceInput(ctx, path, observation.Hash(raw), 0600, selected, encoded, 0600, cacheLimit, capture)
	}
	if err != nil {
		return err
	}
	if err = store.CheckPublication(context.Background(), proof); err != nil {
		return err
	}
	if err = fence(context.Background()); err != nil {
		return err
	}
	return store.CleanupPublication(context.Background(), proof)
}

// CacheRoot is the actual native ordinary project locator, exposed for bounded
// integration assertions rather than an alternate configurable authority root.
func CacheRoot(root string) string {
	return filepath.Join(root, filepath.FromSlash(strings.TrimSuffix(CacheDirectory, "/")))
}

var cacheDigest = lazypattern.New(`^[a-f0-9]{64}$`)
