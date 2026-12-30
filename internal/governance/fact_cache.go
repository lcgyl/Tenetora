package governance

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"

	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const factCachePath = Canonical + "/.cache/go-v1/file-hashes.json"
const factCacheFormat = "tenetora-go-fact-hashes-v1"
const maxFactCacheEntries = 4096

type factCacheEntry struct {
	Signature string `json:"signature"`
	SHA256    string `json:"sha256"`
}
type factCache struct {
	Format string                    `json:"format"`
	Root   string                    `json:"root_sha256"`
	Basis  string                    `json:"basis"`
	Files  map[string]factCacheEntry `json:"files"`
	bytes  int
}

func newFactCache(root string) *factCache {
	return &factCache{Format: factCacheFormat, Root: root, Basis: "worktree-bytes", Files: map[string]factCacheEntry{}, bytes: 4096}
}
func validSHA(text string) bool {
	return len(text) == 64 && strings.Trim(text, "0123456789abcdef") == ""
}
func (cache *factCache) record(relative, signature, sha string) {
	if cache == nil || signature == "" || len(cache.Files) >= maxFactCacheEntries {
		return
	}
	entry := factCacheEntry{signature, sha}
	raw, _ := json.Marshal(entry)
	key, _ := json.Marshal(relative)
	cost := len(raw) + len(key) + 64
	if cache.bytes+cost > strictjson.MaxBytes {
		return
	}
	cache.Files[relative] = entry
	cache.bytes += cost
}
func (cache *factCache) lookup(relative, before, after string) (string, bool) {
	if cache == nil || before == "" || before != after {
		return "", false
	}
	entry, ok := cache.Files[relative]
	return entry.SHA256, ok && entry.Signature == after
}

// Cache entries are hints derived from original applied native publications,
// not permission or execution evidence. Python cache files are never opened.
// Unsafe/unrecognized/modified optional caches are preserved and not reused.
func loadFactCache(ctx context.Context, store *safeio.Store, protection localenv.Snapshot) (*factCache, bool, error) {
	if protectedProjectPath(factCachePath, protection.Paths) {
		return nil, false, nil
	}
	raw, err := store.ReadFile(factCachePath, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, nil
	}
	var value factCache
	if strictjson.DecodeFields(raw, &value, "format", "root_sha256", "basis", "files") != nil || value.Format != factCacheFormat || value.Root != store.Fingerprint() || value.Basis != "worktree-bytes" || value.Files == nil || len(value.Files) > maxFactCacheEntries {
		return nil, false, nil
	}
	for relative, entry := range value.Files {
		if !validReference(relative) || publicFact(relative) != relative || !validSHA(entry.SHA256) || entry.Signature == "" || len(entry.Signature) > 256 || sensitiveProjectFile(relative) || relative == Canonical || strings.HasPrefix(relative, Canonical+"/") {
			return nil, false, nil
		}
	}
	owned, err := knownInitDerivedOutputs(ctx, store)
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		return nil, false, nil
	}
	original, ok := owned[factCachePath]
	if !ok || original.SHA != digest(raw) {
		return nil, false, nil
	}
	if err := source.VerifyLifecyclePrivateFiles(ctx, store.Path(), []string{factCachePath}); err != nil {
		return nil, false, nil
	}
	return &value, true, ctx.Err()
}

func factCacheFile(cache *factCache) *BaselineFile {
	if cache == nil {
		return nil
	}
	// Canonical map encoding is stable; no timestamps or raw source bodies.
	raw := jsonDocument(cache)
	if len(raw) > strictjson.MaxBytes {
		return nil
	}
	return &BaselineFile{Path: factCachePath, Content: raw, Mode: 0600}
}
