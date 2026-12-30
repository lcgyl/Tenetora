// Package project reads project governance facts without inheriting old
// execution authority. This is the first status slice, not the full doctor.
package project

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const StateFormat = stateformat.Format
const StateDirectory = stateformat.Directory

type Marker = stateformat.Marker

type Status struct {
	Format          string   `json:"format"`
	Status          string   `json:"status"`
	Engine          string   `json:"engine"`
	RootFingerprint string   `json:"root_fingerprint"`
	Governance      string   `json:"governance"`
	ExecutionState  string   `json:"execution_state"`
	HistoryStatus   string   `json:"history_status"`
	HistoryEvents   int      `json:"history_events"`
	Diagnostics     []string `json:"diagnostics"`
	Limitations     []string `json:"limitations"`
}

func Inspect(root string) (Status, error) {
	value := Status{Format: "tenetora-go-status-v1", Status: "partial", Engine: "go", Governance: "missing", ExecutionState: "unverified", HistoryStatus: "missing",
		Diagnostics: []string{}, Limitations: []string{"skeleton-project-status-only", "native-hosts-and-machine-installations-not-inspected"}}
	store, err := safeio.Open(root)
	if err != nil {
		return value, errors.New("project root is unavailable")
	}
	defer store.Close()
	value.RootFingerprint = store.Fingerprint()
	kind, err := store.EntryKind(".tenetora")
	if errors.Is(err, fs.ErrNotExist) {
		return value, nil
	}
	if err != nil || !kind.IsDir() {
		return value, errors.New("governance directory is unsafe")
	}
	value.Governance = "needs-review"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	journal, err := history.Read(ctx, store)
	value.HistoryStatus, value.HistoryEvents = journal.Status, journal.Retained
	if err != nil {
		return value, err
	}
	raw, err := store.ReadFile(".tenetora/manifest.json", strictjson.MaxBytes)
	if err == nil {
		var manifest map[string]json.RawMessage
		if err := strictjson.Decode(raw, &manifest); err != nil || manifest == nil {
			return value, errors.New("governance manifest is invalid")
		}
		value.Governance = "manifest-present"
	} else if !errors.Is(err, fs.ErrNotExist) {
		return value, errors.New("governance manifest cannot be safely read")
	}
	raw, err = store.ReadFile(StateDirectory+"/format.json", strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		if _, err := store.EntryKind(".tenetora/state"); err == nil {
			value.ExecutionState = "legacy-or-unversioned-untrusted"
			value.Diagnostics = append(value.Diagnostics, "reinstall-and-verify-with-go; existing-data-preserved")
		} else if !errors.Is(err, fs.ErrNotExist) {
			return value, errors.New("execution state directory is unsafe")
		}
		return value, nil
	}
	if err != nil {
		return value, errors.New("Go state marker cannot be safely read")
	}
	if err := stateformat.Validate(raw, store); err != nil {
		return value, errors.New("Go state marker is invalid or belongs to another project")
	}
	value.ExecutionState = "go-format-present-unverified"
	return value, nil
}
