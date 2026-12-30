package safeio

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/acceptancetrace"
)

// TraceSDKScene only observes retained originals. Discovered names are listed
// separately and never join the creator inventory or grant cleanup rights.
func (t *PrivateTemp) TraceSDKScene(ctx context.Context, phase string, writersClosed bool) {
	if t == nil || !acceptancetrace.PayloadEnabled() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.inventory.mu.Lock()
	defer t.inventory.mu.Unlock()
	t.traceSDKSceneLocked(ctx, phase, writersClosed)
}

func (t *PrivateTemp) traceSDKSceneLocked(ctx context.Context, phase string, writersClosed bool) {
	if !acceptancetrace.PayloadEnabled() {
		return
	}
	if len(t.inventory.entries) > 4096 {
		acceptancetrace.Payload("observation-incomplete", map[string]any{"phase": phase, "reason": "creator inventory exceeded observation bound"})
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	remainingBytes := int64(16 * 1024 * 1024)
	complete := true
	names := make([]string, 0, len(t.inventory.entries))
	for name := range t.inventory.entries {
		names = append(names, name)
	}
	sort.Strings(names)
	originals := make([]map[string]any, 0, len(names)+1)
	appendOriginal := func(name string, entry *sceneEntry) {
		if entry == nil {
			return
		}
		if ctx.Err() != nil {
			complete = false
			return
		}
		row := map[string]any{"path": name, "creator_id": entry.id(), "creator_security_digest": entry.security,
			"directory": entry.directory(), "current_taken": writersClosed}
		if entry.input != nil {
			row["expected_sha256"], row["expected_size"] = entry.input.sha, entry.input.size
		}
		if writersClosed {
			current := traceSceneNativeFacts(ctx, entry, &remainingBytes)
			row["current"] = current
			if _, failed := current["native_error"]; failed {
				complete = false
			}
			if _, failed := current["security_win32"]; failed {
				complete = false
			}
			for _, key := range []string{"hash_error", "security_error", "after_error"} {
				if value, found := current[key]; found && value != "<nil>" && value != "" {
					complete = false
				}
			}
			if value, found := current["version_stable"]; found && value != true {
				complete = false
			}
			base := path.Base(name)
			if !entry.directory() && (base == "installation_id" || strings.HasSuffix(base, ".sqlite") || strings.HasSuffix(base, "-wal") || strings.HasSuffix(base, "-shm")) && ctx.Err() == nil {
				prefix := make([]byte, 128)
				n, err := entry.file.ReadAt(prefix, 0)
				row["content_prefix_base64"] = prefix[:n]
				if err != nil && err != io.EOF {
					complete = false
					row["prefix_error"] = err.Error()
				}
			}
			if ctx.Err() != nil || remainingBytes <= 0 {
				complete = false
			}
		}
		originals = append(originals, row)
	}
	appendOriginal(".", t.rootObject)
	for _, name := range names {
		appendOriginal(name, t.inventory.entries[name])
	}
	currentNames := []string{}
	var inventoryError error
	if writersClosed {
		pending := []string{"."}
		for len(pending) != 0 && len(currentNames) < 4096 && ctx.Err() == nil {
			directory := pending[0]
			pending = pending[1:]
			file, err := t.created.Open(directory)
			if err != nil {
				inventoryError = err
				break
			}
			for ctx.Err() == nil && len(currentNames) < 4096 {
				entries, readErr := file.ReadDir(64)
				for _, entry := range entries {
					if len(currentNames) >= 4096 || ctx.Err() != nil {
						complete = false
						break
					}
					name := path.Join(directory, entry.Name())
					currentNames = append(currentNames, name)
					if entry.IsDir() && entry.Type()&fs.ModeSymlink == 0 {
						pending = append(pending, name)
					}
				}
				if readErr != nil {
					if readErr != io.EOF {
						inventoryError = readErr
					}
					break
				}
			}
			if err := file.Close(); err != nil {
				inventoryError = err
			}
		}
		if len(currentNames) >= 4096 {
			inventoryError = fmt.Errorf("observation inventory exceeded 4096 names")
		}
	}
	complete = complete && ctx.Err() == nil && inventoryError == nil
	sort.Strings(currentNames)
	acceptancetrace.Payload("sdk-scene", map[string]any{"phase": phase, "root": t.Path(), "writers_closed": writersClosed,
		"originals": originals, "creator_names": names, "current_names": currentNames, "inventory_error": fmt.Sprint(inventoryError),
		"deny_delete_guard_count": len(t.sceneReadGuards), "context_error": fmt.Sprint(ctx.Err())})
	if !complete {
		acceptancetrace.Payload("observation-incomplete", map[string]any{"phase": phase, "root": t.Path(),
			"context_error": fmt.Sprint(ctx.Err()), "inventory_error": fmt.Sprint(inventoryError), "bytes_remaining": remainingBytes})
	}
}

func traceOriginalHash(ctx context.Context, file *os.File, remaining *int64) (int64, string, error) {
	hash := sha256.New()
	buffer := make([]byte, 64*1024)
	var size int64
	for size <= 64*1024*1024 {
		if err := ctx.Err(); err != nil {
			return size, "", err
		}
		if *remaining <= 0 {
			return size, "", fmt.Errorf("observation byte budget exhausted")
		}
		want := int64(len(buffer))
		if want > *remaining {
			want = *remaining
		}
		n, err := file.ReadAt(buffer[:want], size)
		if n > 0 {
			_, _ = hash.Write(buffer[:n])
			size += int64(n)
			*remaining -= int64(n)
		}
		if err == io.EOF {
			return size, fmt.Sprintf("%x", hash.Sum(nil)), nil
		}
		if err != nil {
			return size, "", err
		}
		if n == 0 {
			return size, "", io.ErrNoProgress
		}
	}
	return size, "", fmt.Errorf("observation file exceeds size bound")
}
