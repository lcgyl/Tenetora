package maintenance

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// Legacy history can preserve referenced files during a reinstall. Its data
// is only used to withhold review candidates.
func legacyCacheHistory(ctx context.Context, store *safeio.Store, visit func(any)) bool {
	before, ok := scanLegacyCacheHistory(ctx, store, visit)
	if !ok {
		return false
	}
	after, ok := scanLegacyCacheHistory(ctx, store, nil)
	return ok && before == after
}

func scanLegacyCacheHistory(ctx context.Context, store *safeio.Store, visit func(any)) (string, bool) {
	const journal = ".tenetora/state/trail"
	const limit = 16 * 1024 * 1024
	lockAbsent := func() bool {
		_, err := store.EntryMode(ctx, ".tenetora/state/.governance-trail.json.lock")
		return errors.Is(err, fs.ErrNotExist)
	}
	if !lockAbsent() {
		return "", false
	}
	signature := sha256.New()
	const legacyView = ".tenetora/state/governance-trail.json"
	compatibility, err := store.ReadFile(legacyView, maxReferenceBytes)
	if !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return "", false
		}
		fmt.Fprintf(signature, "%q:%x\n", legacyView, sha256.Sum256(compatibility))
		if visit != nil {
			var view map[string]any
			if err := strictjson.DecodeBounded(compatibility, &view, maxReferenceBytes); err != nil {
				return "", false
			}
			events, ok := view["events"].([]any)
			if !ok {
				return "", false
			}
			for _, event := range events {
				if _, ok := event.(map[string]any); !ok {
					return "", false
				}
			}
			visit(view)
		}
	}
	dirs, err := store.ReadDirBounded(ctx, journal, 512)
	if errors.Is(err, fs.ErrNotExist) {
		return string(signature.Sum(nil)), lockAbsent()
	}
	if err != nil {
		return "", false
	}
	remaining := limit
	for _, dir := range dirs {
		if !dir.IsDir() {
			return "", false
		}
		name := path.Join(journal, dir.Name())
		files, err := store.ReadDirBounded(ctx, name, 512)
		if err != nil {
			return "", false
		}
		for _, file := range files {
			gz := dir.Name() == "archive" && strings.HasSuffix(file.Name(), ".jsonl.gz")
			if (!gz && !strings.HasSuffix(file.Name(), ".jsonl")) || !file.Type().IsRegular() || remaining == 0 {
				return "", false
			}
			location := path.Join(name, file.Name())
			raw, err := store.ReadFile(location, int64(min(remaining, maxReferenceBytes)))
			if err != nil {
				return "", false
			}
			remaining -= len(raw)
			fmt.Fprintf(signature, "%q:%x\n", location, sha256.Sum256(raw))
			if visit == nil {
				continue
			}
			if gz {
				reader, err := gzip.NewReader(bytes.NewReader(raw))
				if err != nil {
					return "", false
				}
				raw, err = io.ReadAll(io.LimitReader(reader, int64(remaining)+1))
				if closeErr := reader.Close(); errors.Join(err, closeErr) != nil || len(raw) > remaining {
					return "", false
				}
				remaining -= len(raw)
			}
			for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
				if line = bytes.TrimSpace(line); len(line) != 0 {
					var event map[string]any
					if err := strictjson.DecodeBounded(line, &event, maxReferenceBytes); err != nil || event == nil {
						return "", false
					}
					visit(event)
				}
			}
		}
	}
	return string(signature.Sum(nil)), lockAbsent()
}
