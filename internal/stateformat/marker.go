// Package stateformat owns the one project-level Go state identity marker.
// Domain data remains independently versioned and never inherits Python trust.
package stateformat

import (
	"encoding/json"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const Format = "tenetora-go-state-v1"
const Directory = ".tenetora/state/go-v1"
const Path = Directory + "/format.json"

type Marker struct {
	Format          string `json:"format"`
	Version         int    `json:"version"`
	RootFingerprint string `json:"root_fingerprint"`
}

func Validate(raw []byte, store *safeio.Store) error {
	var value Marker
	if err := strictjson.DecodeFields(raw, &value, "format", "version", "root_fingerprint"); err != nil {
		return err
	}
	if value != (Marker{Format: Format, Version: 1, RootFingerprint: store.Fingerprint()}) {
		return errors.New("Go execution state belongs to another project or format")
	}
	return nil
}

// Ensure uses exclusive publication so two domains may initialize identical
// markers concurrently, while foreign, unknown or modified markers are kept.
func Ensure(store *safeio.Store) error {
	kind, err := store.EntryKind(".tenetora")
	if err != nil || !kind.IsDir() {
		return errors.New("project governance is missing or unsafe")
	}
	raw, err := store.ReadFile(Path, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		raw, _ = json.Marshal(Marker{Format: Format, Version: 1, RootFingerprint: store.Fingerprint()})
		if err := store.PublishNew(Path, raw); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		raw, err = store.ReadFile(Path, strictjson.MaxBytes)
	}
	if err != nil {
		return err
	}
	return Validate(raw, store)
}
