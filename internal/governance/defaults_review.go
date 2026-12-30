package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"slices"
	"time"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// DefaultsReviewInput pins advisory manifest metadata while the caller performs
// the real audit. It is neither a semantic-review proof nor operation authority.
type DefaultsReviewInput struct {
	RecordedVersion               int
	RuntimeVersion                int
	raw                           []byte
	manifest                      Manifest
	file                          *os.File
	canonical                     *os.Root
	info, rootInfo, canonicalInfo fs.FileInfo
	mode                          fs.FileMode
	root                          string
}

func (input *DefaultsReviewInput) Close() error {
	if input == nil {
		return nil
	}
	var err error
	if input.file != nil {
		err = input.file.Close()
		input.file = nil
	}
	if input.canonical != nil {
		other := input.canonical.Close()
		input.canonical = nil
		if err == nil {
			err = other
		}
	}
	return err
}

func ReadDefaultsReviewInput(store *safeio.Store) (*DefaultsReviewInput, error) {
	if store == nil {
		return nil, errors.New("defaults review requires the selected project store")
	}
	version, _, err := tenetora.ProjectDefaultPack()
	if err != nil {
		return nil, err
	}
	input := &DefaultsReviewInput{RuntimeVersion: version, root: store.Fingerprint()}
	failed := func(err error) (*DefaultsReviewInput, error) { input.Close(); return nil, err }
	input.rootInfo, err = store.RootInfo()
	if err != nil {
		return failed(err)
	}
	input.canonical, err = store.OpenDirectory(Canonical)
	if err != nil {
		return failed(err)
	}
	input.canonicalInfo, err = input.canonical.Stat(".")
	if err != nil {
		return failed(err)
	}
	input.file, err = store.OpenReadFile(Canonical+"/manifest.json", strictjson.MaxBytes)
	if err != nil {
		return failed(err)
	}
	input.info, err = input.file.Stat()
	if err != nil {
		return failed(err)
	}
	input.raw, err = store.ReadFileExpected(Canonical+"/manifest.json", strictjson.MaxBytes, input.info)
	if err != nil {
		return failed(err)
	}
	input.manifest, err = ParseManifest(input.raw)
	if err != nil {
		return failed(err)
	}
	input.RecordedVersion = input.manifest.DefaultsVersion
	input.mode = input.info.Mode().Perm()
	if err := input.check(store, nil); err != nil {
		return failed(err)
	}
	return input, nil
}

func (input *DefaultsReviewInput) check(store *safeio.Store, own map[string]string) error {
	if input == nil || input.file == nil || input.canonical == nil || input.root != store.Fingerprint() {
		return errors.New("defaults review input is absent, closed or belongs to another root")
	}
	if _, err := lexicalProjectRoot(store.Path()); err != nil {
		return err
	}
	actual, err := os.Stat(store.Path())
	if err != nil || !os.SameFile(input.rootInfo, actual) {
		return errors.New("defaults review selected root changed")
	}
	directory, err := store.OpenDirectory(Canonical)
	if err != nil {
		return err
	}
	defer directory.Close()
	info, err := directory.Stat(".")
	if err != nil || !os.SameFile(input.canonicalInfo, info) {
		return errors.New("defaults review governance directory changed")
	}
	relative := Canonical + "/manifest.json"
	if expected, exists := own[relative]; exists {
		raw, mode, present, err := readInitVersion(store, relative)
		if err != nil || !present || mode != input.mode || digest(raw) != expected {
			return errors.New("published defaults review metadata changed")
		}
		return nil
	}
	raw, err := store.ReadFileExpected(relative, strictjson.MaxBytes, input.info)
	mode, modeErr := store.EntryKind(relative)
	if err != nil || modeErr != nil || mode.Perm() != input.mode || !bytes.Equal(raw, input.raw) {
		return errors.New("defaults review manifest changed during assessment")
	}
	return nil
}

type DefaultsReviewMutation struct {
	Status               string   `json:"status"`
	TransactionID        string   `json:"transaction_id,omitempty"`
	RuntimeVersion       int      `json:"runtime_defaults_version"`
	RecordedVersion      int      `json:"project_defaults_version,omitempty"`
	AuditCodes           []string `json:"audit_codes"`
	OperationCommitted   bool     `json:"operation_committed"`
	PrivateStateRetained bool     `json:"private_state_retained"`
}

var defaultsAuditCode = lazypattern.New(`^[a-z0-9-]{1,80}$`)

// RecordDefaultsReview updates only the frozen advisory review fields. Its
// caller owns the explicit semantic attestation and shared audit decision.
func RecordDefaultsReview(ctx context.Context, store *safeio.Store, input *DefaultsReviewInput, state string, codes []string, now time.Time) (DefaultsReviewMutation, error) {
	result := DefaultsReviewMutation{Status: "not-applied", AuditCodes: []string{}}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if store == nil || input == nil || now.IsZero() || (state != "reviewed" && state != "audit-pending") {
		return result, errors.New("invalid defaults review update")
	}
	version, _, err := tenetora.ProjectDefaultPack()
	if err != nil || version != input.RuntimeVersion {
		return result, errors.New("defaults review runtime revision changed")
	}
	result.RuntimeVersion = version
	result.RecordedVersion = input.RecordedVersion
	for _, code := range codes {
		if defaultsAuditCode.MatchString(code) {
			result.AuditCodes = append(result.AuditCodes, code)
		}
	}
	slices.Sort(result.AuditCodes)
	result.AuditCodes = slices.Compact(result.AuditCodes)
	if len(result.AuditCodes) > 24 {
		result.AuditCodes = result.AuditCodes[:24]
	}
	if err := input.check(store, nil); err != nil {
		return result, err
	}
	fields := map[string]json.RawMessage{}
	for key, value := range input.manifest.Fields {
		fields[key] = append([]byte{}, value...)
	}
	fields["updated_at"], _ = json.Marshal(now.UTC().Format(time.RFC3339))
	if state == "reviewed" {
		fields["defaults_version"], _ = json.Marshal(version)
		delete(fields, "defaults_review")
	} else {
		fields["defaults_review"], _ = json.Marshal(map[string]any{"status": "audit-pending", "version": version, "reviewed_at": now.UTC().Format(time.RFC3339), "audit_codes": result.AuditCodes})
	}
	after := jsonDocument(fields)
	result.PrivateStateRetained = true
	if err := ensureInitPrivacy(ctx, store); err != nil {
		return result, err
	}
	if err := source.VerifyLifecyclePrivateStorage(ctx, store.Path(), stateformat.Directory); err != nil {
		return result, err
	}
	release, err := store.Lock(ctx, initTransactions+"/.init.lock")
	if err != nil {
		return result, err
	}
	defer release()
	if err := input.check(store, nil); err != nil {
		return result, err
	}
	if err := recoverPendingInit(ctx, store); err != nil {
		result.Status = "recovery-required"
		return result, err
	}
	if err := input.check(store, nil); err != nil {
		return result, err
	}
	id, err := initIdentifier()
	if err != nil {
		return result, err
	}
	result.TransactionID = id
	writes := []initWrite{{Path: Canonical + "/manifest.json", Before: input.raw, After: after, BeforePresent: true, BeforeMode: input.mode, AfterMode: input.mode}}
	applied, err := applyInitWritesReferenced(ctx, store, id, writes, nil, func(own map[string]string) error {
		if err := input.check(store, own); err != nil {
			return err
		}
		return source.VerifyLifecyclePrivateStorage(ctx, store.Path(), stateformat.Directory)
	}, nil)
	result.Status = applied
	result.OperationCommitted = applied == "applied" || applied == "applied-private-cleanup-required"
	if result.OperationCommitted {
		if state == "reviewed" {
			result.RecordedVersion = version
		}
		result.Status = state
	}
	return result, err
}
