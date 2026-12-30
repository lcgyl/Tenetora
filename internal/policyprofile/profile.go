// Package policyprofile manages the original project policy configuration.
// Ownership and administrator assertions here never grant runtime permission.
package policyprofile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

const Path = ".tenetora/state/policy-profile.json"
const lockPath = ".tenetora/state/.policy-profile.lock"
const Format = "tenetora-go-policy-profile-v1"

var identity = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:-]{3,127}$`)
var safeReason = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:@+/-]{0,127}$`)
var profiles = []string{"light", "standard", "strict"}

func gates() []string {
	return []string{"secret-scan", "local-path-scan", "identity-check", "destructive-action-confirmation"}
}
func digest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

type View struct {
	SchemaVersion                  int      `json:"schema_version"`
	Profile                        string   `json:"profile"`
	Source                         string   `json:"source"`
	OwnerID                        string   `json:"owner_id"`
	Revision                       uint64   `json:"revision"`
	CIMinimum                      string   `json:"ci_minimum"`
	ProtectedGates                 []string `json:"protected_gates"`
	Reason                         string   `json:"reason"`
	ChangedAt                      string   `json:"changed_at"`
	ProjectProfilePath             string   `json:"project_profile_path"`
	EffectiveProfile               string   `json:"effective_profile"`
	ProtectedGatesCannotBeDisabled bool     `json:"protected_gates_cannot_be_disabled"`
}

type SetRequest struct {
	Profile, OwnerID, AdminID, ConfiguredAdminID, AdminConfirmation, Reason, CIMinimum string
	ExpectedRevision                                                                   *uint64
}
type Activity struct {
	Status string `json:"status"`
	Code   string `json:"code"`
}
type Mutation struct {
	View
	Format                string   `json:"format"`
	Status                string   `json:"status"`
	OperationCommitted    bool     `json:"operation_committed"`
	Activity              Activity `json:"activity"`
	AuthorizationEligible bool     `json:"authorization_eligible"`
	Warnings              []string `json:"warnings"`
}
type input struct {
	raw     []byte
	fields  map[string]json.RawMessage
	view    View
	version *safeio.InputVersion
	mode    fs.FileMode
	exists  bool
}

func (i *input) close() {
	if i.version != nil {
		i.version.Close()
	}
}
func defaultView() View {
	return View{SchemaVersion: 1, Profile: "standard", Source: "default", CIMinimum: "standard", ProtectedGates: gates(), Reason: "no project profile configured; standard defaults apply", ProjectProfilePath: Path, EffectiveProfile: "standard", ProtectedGatesCannotBeDisabled: true}
}
func read(ctx context.Context, store *safeio.Store) (*input, error) {
	value := &input{fields: map[string]json.RawMessage{}, view: defaultView()}
	raw, version, err := store.SelectInput(ctx, Path, strictjson.MaxBytes, safeio.InputAuthored)
	if profileInputMissing(err) {
		return value, nil
	}
	if err != nil {
		return value, err
	}
	value.version = version
	facts, err := version.Facts()
	if err != nil {
		return value, err
	}
	value.raw, value.mode = raw, facts.Mode.Perm()
	value.exists = true
	if strictjson.Decode(value.raw, &value.fields) != nil || value.fields == nil {
		return value, errors.New("policy profile is corrupt; repair it explicitly before use")
	}
	var schema int
	if json.Unmarshal(value.fields["schema_version"], &schema) != nil || schema != 1 {
		return value, errors.New("policy profile schema is unsupported")
	}
	decode := func(name string, target any) bool {
		raw, present := value.fields[name]
		return present && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) && json.Unmarshal(raw, target) == nil
	}
	var view View
	if !decode("profile", &view.Profile) || !slices.Contains(profiles, view.Profile) || !decode("revision", &view.Revision) || !decode("ci_minimum", &view.CIMinimum) || !slices.Contains(profiles, view.CIMinimum) || !decode("protected_gates", &view.ProtectedGates) || !slices.Equal(view.ProtectedGates, gates()) || !decode("owner_id", &view.OwnerID) || !textpolicy.Opaque(view.OwnerID, identity.Compiled()) || !decode("reason", &view.Reason) || strings.TrimSpace(view.Reason) == "" {
		return value, errors.New("policy profile owner, version, value, reason or protected gates are invalid")
	}
	// Ordinary user configuration extensions are retained, not execution proof.
	json.Unmarshal(value.fields["source"], &view.Source)
	json.Unmarshal(value.fields["changed_at"], &view.ChangedAt)
	view.SchemaVersion = 1
	view.ProjectProfilePath = Path
	view.EffectiveProfile = view.Profile
	view.ProtectedGatesCannotBeDisabled = true
	view.Reason = inputguard.RedactData(view.Reason)
	view.Source = inputguard.RedactData(view.Source)
	view.ChangedAt = inputguard.RedactData(view.ChangedAt)
	value.view = view
	return value, nil
}
func Inspect(ctx context.Context, store *safeio.Store) (View, error) {
	if err := ctx.Err(); err != nil {
		return View{}, err
	}
	if store == nil {
		return View{}, errors.New("policy profile requires an explicit project store")
	}
	value, err := read(ctx, store)
	if value != nil {
		defer value.close()
	}
	if err != nil {
		return View{}, err
	}
	if value.version != nil {
		if err := value.version.Check(ctx, store, Path); err != nil {
			return View{}, err
		}
	}
	return value.view, ctx.Err()
}
func normalize(request SetRequest) (SetRequest, error) {
	request.Profile = strings.TrimSpace(request.Profile)
	request.OwnerID = strings.TrimSpace(request.OwnerID)
	request.AdminID = strings.TrimSpace(request.AdminID)
	request.ConfiguredAdminID = strings.TrimSpace(request.ConfiguredAdminID)
	request.Reason = strings.TrimSpace(request.Reason)
	if !slices.Contains(profiles, request.Profile) {
		return request, errors.New("profile must be light, standard or strict")
	}
	if !textpolicy.Opaque(request.OwnerID, identity.Compiled()) {
		return request, errors.New("a stable owner id is required")
	}
	if request.AdminID != "" && !textpolicy.Opaque(request.AdminID, identity.Compiled()) {
		return request, errors.New("administrator id is invalid")
	}
	if request.ConfiguredAdminID != "" && !textpolicy.Opaque(request.ConfiguredAdminID, identity.Compiled()) {
		return request, errors.New("configured administrator id is invalid")
	}
	if request.AdminID != "" && (request.ConfiguredAdminID == "" || request.AdminID != request.ConfiguredAdminID) {
		return request, errors.New("administrator id is not configured")
	}
	if len(request.Reason) > 256 || !safeReason.MatchString(strings.ReplaceAll(request.Reason, " ", "-")) {
		return request, errors.New("a concise safe reason is required")
	}
	if _, err := textpolicy.Safe(request.Reason, 256); err != nil {
		return request, errors.New("reason contains unsafe or private metadata")
	}
	if request.CIMinimum == "" {
		request.CIMinimum = "standard"
	}
	if !slices.Contains(profiles, request.CIMinimum) {
		return request, errors.New("CI minimum profile is invalid")
	}
	return request, nil
}
func authorize(current *input, request SetRequest, confirmation string) (uint64, string, bool, error) {
	isAdmin := request.AdminID != "" && request.AdminID == request.ConfiguredAdminID
	minimum := request.CIMinimum
	if current.exists {
		if request.ExpectedRevision == nil {
			return 0, "", false, errors.New("expected revision is required when changing an existing profile")
		}
		if *request.ExpectedRevision != current.view.Revision {
			return 0, "", false, errors.New("policy profile changed concurrently; reload inspect and retry")
		}
		if current.view.OwnerID != request.OwnerID && !isAdmin {
			return 0, "", false, errors.New("only the profile owner or configured administrator may change the profile")
		}
		if slices.Index(profiles, request.Profile) < slices.Index(profiles, current.view.Profile) {
			wanted := "downgrade:" + uintText(current.view.Revision)
			if !isAdmin || confirmation != wanted {
				return 0, "", false, errors.New("profile downgrade requires administrator confirmation")
			}
		}
		minimum = current.view.CIMinimum
		if current.view.Revision == math.MaxUint64 {
			return 0, "", false, errors.New("policy profile revision exceeds its supported bound")
		}
	} else {
		if request.ExpectedRevision != nil && *request.ExpectedRevision != 0 {
			return 0, "", false, errors.New("policy profile is absent at the requested revision")
		}
		isAdmin = false // Frozen first creation records its explicit owner.
	}
	if slices.Index(profiles, request.Profile) < slices.Index(profiles, minimum) {
		return 0, "", false, errors.New("profile cannot be lower than the CI minimum profile")
	}
	return current.view.Revision + 1, minimum, isAdmin, nil
}
func uintText(value uint64) string { raw, _ := json.Marshal(value); return string(raw) }

// Set preserves unknown same-schema configuration fields. All known argument,
// owner/admin, floor, revision and original-data refusals precede lock creation.
// AdminConfirmation stays request-only and is never persisted as metadata.
func Set(ctx context.Context, store *safeio.Store, request SetRequest, now time.Time) (Mutation, error) {
	return set(ctx, store, request, now, nil)
}
func set(ctx context.Context, store *safeio.Store, request SetRequest, now time.Time, afterPublication func() error) (Mutation, error) {
	result := Mutation{Format: Format, Status: "error", Activity: Activity{Status: "not-attempted"}, Warnings: []string{}}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if store == nil || now.IsZero() {
		return result, errors.New("policy set requires an explicit project store and clock")
	}
	confirmation := request.AdminConfirmation
	request, err := normalize(request)
	if err != nil {
		return result, err
	}
	selection, err := selectProfile(ctx, store)
	if err != nil {
		return result, err
	}
	defer selection.close()
	initial, err := read(ctx, store)
	if initial != nil {
		defer initial.close()
	}
	pending := profileInputPending(err)
	if err != nil && !pending {
		return result, err
	}
	if !pending {
		if _, _, _, err := authorize(initial, request, confirmation); err != nil {
			return result, err
		}
	}
	if _, err := selection.recording(ctx); err != nil {
		return result, err
	}
	if err := selection.prepare(ctx); err != nil {
		return result, err
	}
	release, err := selection.lock(ctx)
	if err != nil {
		return result, err
	}
	defer release()
	if recovery, recoverErr := store.RecoverFixed(ctx, Path); recoverErr != nil {
		if recovery.RecoveryRequired {
			result.Status = "recovery-required"
		}
		return result, recoverErr
	}
	current := initial
	if pending {
		// Only the explicitly settled original pending operation may select
		// its resulting input. Ordinary lock waits reuse the accepted version.
		current, err = read(ctx, store)
		if current != nil {
			defer current.close()
		}
	} else if initial.version != nil {
		var actual []byte
		actual, err = store.ReadInput(ctx, Path, strictjson.MaxBytes, initial.version)
		if err == nil && !bytes.Equal(actual, initial.raw) {
			err = safeio.ErrChanged
		}
	} else {
		_, appeared, checkErr := store.SelectInput(ctx, Path, strictjson.MaxBytes, safeio.InputAuthored)
		if appeared != nil {
			appeared.Close()
		}
		if !profileInputMissing(checkErr) {
			err = errors.Join(safeio.ErrChanged, checkErr)
		}
	}
	if err != nil {
		return result, errors.Join(err, errors.New("policy profile changed while acquiring its writer lock"))
	}
	revision, minimum, isAdmin, err := authorize(current, request, confirmation)
	if err != nil {
		return result, err
	}
	canRecord, err := selection.recording(ctx)
	if err != nil {
		return result, err
	}
	source := "owner"
	if isAdmin {
		source = "administrator"
	}
	fields := map[string]json.RawMessage{}
	for key, raw := range current.fields {
		fields[key] = append(json.RawMessage{}, raw...)
	}
	put := func(key string, value any) { fields[key], _ = json.Marshal(value) }
	put("schema_version", 1)
	put("profile", request.Profile)
	put("source", source)
	put("owner_id", request.OwnerID)
	put("revision", revision)
	put("ci_minimum", minimum)
	put("protected_gates", gates())
	put("reason", request.Reason)
	put("changed_at", now.UTC().Format(time.RFC3339))
	raw, err := json.MarshalIndent(fields, "", "  ")
	if err != nil || len(raw) > strictjson.MaxBytes {
		return result, errors.New("policy profile output exceeds its schema budget")
	}
	raw = append(raw, '\n')
	var proof safeio.PublicationProof
	capture := func(value safeio.PublicationProof) error { proof = value; return selection.check(ctx) }
	if current.exists {
		err = store.ReplaceInput(ctx, Path, digest(current.raw), current.mode, current.version, raw, current.mode, strictjson.MaxBytes, capture)
	} else {
		err = store.PublishModeContext(ctx, Path, raw, 0600, capture)
	}
	fixed, fixedError := safeio.FixedOutcomeFromError(err)
	if err == nil || fixedError && fixed.Committed || !fixedError && proof.Format != "" && store.CheckPublication(context.Background(), proof) == nil {
		result.OperationCommitted = true
	}
	if !result.OperationCommitted {
		if err == nil {
			err = errors.New("profile publication could not be confirmed")
		}
		result.Status = "publication-unconfirmed"
		return result, err
	}
	result.View = View{SchemaVersion: 1, Profile: request.Profile, Source: source, OwnerID: request.OwnerID, Revision: revision, CIMinimum: minimum, ProtectedGates: gates(), Reason: request.Reason, ChangedAt: now.UTC().Format(time.RFC3339), ProjectProfilePath: Path, EffectiveProfile: request.Profile, ProtectedGatesCannotBeDisabled: true}
	result.Status = "configured"
	if err != nil {
		result.Status = "committed-cleanup-reported-error"
		result.Warnings = append(result.Warnings, "profile-file-committed-durability-reported-error")
	}
	expectedMode := fs.FileMode(0600)
	if current.exists {
		expectedMode = current.mode
	}
	output, outputErr := pinProfileOutput(context.Background(), selection, proof, raw, expectedMode)
	if output != nil {
		defer output.version.Close()
	}
	changed := func(cause error) (Mutation, error) {
		result.Status = "committed-output-changed"
		activityStatus := "not-recorded"
		if result.Activity.Status == "recorded" {
			activityStatus = "unconfirmed"
		}
		result.Activity = Activity{Status: activityStatus, Code: "profile-output-changed"}
		return result, errors.Join(err, cause, errors.New("profile output or selection changed after publication"))
	}
	if outputErr != nil {
		return changed(outputErr)
	}
	if afterPublication != nil {
		hookErr := afterPublication()
		if outputErr := output.check(context.Background()); outputErr != nil {
			return changed(errors.Join(hookErr, outputErr))
		}
		if hookErr != nil {
			return result, errors.Join(err, hookErr)
		}
	}
	if !canRecord {
		result.Activity = Activity{Status: "not-applicable", Code: "native-state-uninitialized"}
	} else {
		metadata, _ := json.Marshal(map[string]any{"action": "set", "status": "pass", "profile": request.Profile, "source": source, "owner_id": request.OwnerID, "revision": revision, "ci_minimum": minimum, "reason": request.Reason})
		if markerErr := func() error {
			active, e := selection.recording(ctx)
			if e == nil && !active {
				e = errors.New("native recording initialization changed")
			}
			return e
		}(); markerErr != nil {
			result.Status = "committed-activity-unconfirmed"
			result.Activity = Activity{Status: "unconfirmed", Code: "profile-activity-record-failed"}
			err = errors.Join(err, markerErr)
		} else if _, recordErr := history.AppendChecked(ctx, store, "policy-profile-manager", "", "policy-profile", metadata, func(history.Snapshot) error {
			// Pure filesystem fence: do not reacquire history/control here.
			return output.check(ctx)
		}); recordErr != nil {
			result.Status = "committed-activity-unconfirmed"
			result.Activity = Activity{Status: "unconfirmed", Code: "profile-activity-record-failed"}
			err = errors.Join(err, recordErr)
		} else {
			result.Activity = Activity{Status: "recorded", Code: "profile-activity-recorded"}
		}
	}
	if outputErr := output.check(context.Background()); outputErr != nil {
		return changed(outputErr)
	}
	if proof.Format != "" {
		if cleanupErr := store.CleanupPublication(context.Background(), proof); cleanupErr != nil {
			result.Warnings = append(result.Warnings, "profile-publication-cleanup-unconfirmed")
			err = errors.Join(err, cleanupErr)
		}
	}
	if outputErr := output.check(context.Background()); outputErr != nil {
		return changed(outputErr)
	}
	return result, err
}
