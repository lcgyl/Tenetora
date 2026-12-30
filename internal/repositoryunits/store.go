package repositoryunits

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"reflect"
	"sort"

	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

func load(store *safeio.Store) (Registry, string, bool, error) {
	raw, err := store.ReadFile(RegistryPath, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return Registry{Root: store.Fingerprint(), Units: []Registration{}}, "", false, nil
	}
	if err != nil {
		return Registry{}, "", true, err
	}
	var wire struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA    string          `json:"sha256"`
	}
	if err := strictjson.DecodeFields(raw, &wire, "format", "body", "sha256"); err != nil {
		return Registry{}, "", true, err
	}
	if wire.Format != registryFormat || wire.SHA != hash(wire.Body) {
		return Registry{}, "", true, errors.New("repository registry format or bytes changed")
	}
	var value Registry
	if err := strictjson.DecodeFields(wire.Body, &value, "project_sha256", "revision", "units"); err != nil {
		return value, "", true, err
	}
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(wire.Body, &fields); err != nil {
		return value, "", true, err
	}
	var entries []json.RawMessage
	if err := strictjson.Decode(fields["units"], &entries); err != nil {
		return value, "", true, err
	}
	for _, rawEntry := range entries {
		var entry Registration
		if err := strictjson.DecodeFields(rawEntry, &entry, "gitlink_path", "module", "git_head", "child_root_sha256", "command_sha256", "reference_kind", "reference", "reference_sha256", "execution_assurance", "verification_scope"); err != nil {
			return value, "", true, err
		}
	}
	if err := value.validate(store.Fingerprint()); err != nil {
		return value, "", true, err
	}
	return value, hash(raw), true, nil
}
func reference(ctx context.Context, store *safeio.Store, unit source.RepositoryUnit, request RegisterRequest) (Registration, error) {
	value := Registration{Path: unit.Path, Module: request.Module, Head: unit.Pointer, ChildSHA256: unit.ChildSHA256, Scope: []string{}}
	if request.Command == "" || textpolicy.Content(request.Command, 128*1024) != nil || (request.ClaimID == "") == (request.File == "") {
		return value, errors.New("one verification reference and exact command are required")
	}
	if request.ClaimID != "" {
		evidence, err := claim.ReadRepositoryEvidence(ctx, unit.Root, request.ClaimID, request.Command, false)
		if err != nil {
			return value, err
		}
		value.ReferenceKind, value.Reference, value.ReferenceSHA256, value.Assurance, value.Scope = "native-claim", request.ClaimID, evidence.EvidenceSHA256, evidence.Assurance, evidence.Scope
		value.CommandSHA256 = evidence.CommandSHA256
	} else {
		if !source.CanonicalGitPath(request.File) {
			return value, errors.New("verification file must be project relative")
		}
		raw, err := store.ReadFile(request.File, strictjson.MaxBytes)
		if err != nil {
			return value, err
		}
		value.ReferenceKind, value.Reference, value.ReferenceSHA256, value.Assurance = "file-declaration", request.File, hash(raw), "file-declaration"
		value.CommandSHA256 = hash([]byte(request.Command))
	}
	return value, value.validate()
}
func checkReference(ctx context.Context, store *safeio.Store, unit source.RepositoryUnit, entry Registration, observed bool) error {
	if entry.Head != unit.Pointer || entry.ChildSHA256 != unit.ChildSHA256 {
		return errors.New("repository registered HEAD or child root differs")
	}
	if entry.ReferenceKind == "native-claim" {
		evidence, err := claim.ReadRepositoryEvidence(ctx, unit.Root, entry.Reference, "", observed)
		if err != nil {
			return err
		}
		if evidence.EvidenceSHA256 != entry.ReferenceSHA256 || evidence.CommandSHA256 != entry.CommandSHA256 || evidence.Assurance != entry.Assurance || !reflect.DeepEqual(evidence.Scope, entry.Scope) {
			return errors.New("registered child evidence identity changed")
		}
	} else {
		if observed {
			return errors.New("file declaration is not observed child verification")
		}
		raw, err := store.ReadFile(entry.Reference, strictjson.MaxBytes)
		if err != nil || hash(raw) != entry.ReferenceSHA256 {
			return errors.New("registered verification file is unavailable or changed")
		}
	}
	return ctx.Err()
}

func Register(ctx context.Context, root string, request RegisterRequest) (Result, error) {
	return register(ctx, root, request, nil)
}
func register(ctx context.Context, root string, request RegisterRequest, beforeFinal func() error) (Result, error) {
	value := Result{Format: registryFormat, Status: "fail", Code: "repository-unit-registration-invalid", Limitations: []string{"registration-is-not-operation-authority", "file-declaration-is-not-observed-verification", "child-verification-scope-is-preserved"}}
	snapshot, err := source.CaptureRepositoryUnits(ctx, root, "")
	if err != nil {
		return value, err
	}
	var selected *source.RepositoryUnit
	for i := range snapshot.Units {
		if snapshot.Units[i].Path == request.Path {
			selected = &snapshot.Units[i]
		}
	}
	if selected == nil || selected.Pointer == "" || !selected.Initialized || len(selected.Problems) > 0 || unitConflict(snapshot, request.Path) {
		return value, errors.New("registration requires a clean initialized indexed child with matching HEAD")
	}
	if request.Head != "" && request.Head != selected.Head {
		return value, errors.New("explicit child HEAD differs from the actual child")
	}
	store, err := safeio.Open(snapshot.Root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	if kind, err := store.EntryKind(".tenetora"); err != nil || !kind.IsDir() {
		return value, errors.New("repository registration governance is missing or unsafe")
	}
	entry, err := reference(ctx, store, *selected, request)
	if err != nil {
		return value, err
	}
	if err := ctx.Err(); err != nil {
		return value, err
	}
	if err := stateformat.Ensure(store); err != nil {
		return value, err
	}
	release, err := store.Lock(ctx, registryLock)
	if err != nil {
		return value, err
	}
	defer release()
	if _, err := store.RecoverFixed(ctx, RegistryPath); err != nil {
		return value, err
	}
	current, oldSHA, present, err := load(store)
	if err != nil {
		return value, err
	}
	unchanged := false
	indexed := map[string]bool{}
	for _, unit := range snapshot.Units {
		if unit.Pointer != "" {
			indexed[unit.Path] = true
		}
	}
	for _, existing := range current.Units {
		if !indexed[existing.Path] {
			return value, errors.New("repository registry contains an orphan entry; repair explicitly before adding registrations")
		}
		if existing.Path == entry.Path {
			if reflect.DeepEqual(existing, entry) {
				unchanged = true
				continue
			}
			if !request.Force {
				return value, errors.New("repository registration differs; explicit repair or force is required")
			}
		}
	}

	if err := checkReference(ctx, store, *selected, entry, false); err != nil {
		return value, err
	}
	if beforeFinal != nil {
		if err := beforeFinal(); err != nil {
			return value, err
		}
	}
	last, err := source.CaptureRepositoryUnits(ctx, root, "")
	if err != nil || !sameRegisteredUnit(snapshot, last, request.Path) {
		return value, errors.New("selected repository unit changed before registration")
	}
	if err := checkReferenceArtifacts(ctx, store, *selected, entry); err != nil {
		return value, err
	}
	_, finalRegistrySHA, finalPresent, finalErr := load(store)
	if finalErr != nil || finalPresent != present || finalRegistrySHA != oldSHA {
		return value, errors.New("repository registry changed before final registration")
	}
	if unchanged {
		value.Status, value.Code, value.Revision, value.Registration = "pass", "repository-unit-registration-unchanged", current.Revision, &entry
		return value, ctx.Err()
	}
	next := Registry{Root: store.Fingerprint(), Revision: current.Revision + 1, Units: []Registration{}}
	for _, existing := range current.Units {
		if existing.Path != entry.Path {
			next.Units = append(next.Units, existing)
		}
	}
	next.Units = append(next.Units, entry)
	sort.Slice(next.Units, func(i, j int) bool { return next.Units[i].Path < next.Units[j].Path })
	raw, err := encode(next)
	if err != nil {
		return value, err
	}
	if err := ctx.Err(); err != nil {
		return value, err
	}
	if present {
		err = store.ReplaceIfDigest(ctx, RegistryPath, oldSHA, raw, strictjson.MaxBytes)
	} else {
		err = store.PublishNew(RegistryPath, raw)
	}
	if err != nil {
		if outcome, ok := safeio.FixedOutcomeFromError(err); ok {
			value.Publication = &outcome
			if outcome.Committed {
				value.Status, value.Code, value.Revision, value.Registration = "error", "repository-unit-registration-committed-unconfirmed", next.Revision, &entry
				value.OperationCommitted = true
			}
		}
		return value, err
	}
	value.Status, value.Code, value.Revision, value.Registration = "pass", "repository-unit-registered", next.Revision, &entry
	value.OperationCommitted = true
	return value, nil
}

func unitConflict(snapshot source.RepositoryUnitsSnapshot, path string) bool {
	for _, name := range snapshot.Conflicts {
		if name == path {
			return true
		}
	}
	return false
}
func sameRegisteredUnit(first, last source.RepositoryUnitsSnapshot, path string) bool {
	if first.ProjectSHA256 != last.ProjectSHA256 || first.TargetSHA256 != last.TargetSHA256 || first.CommonSHA256 != last.CommonSHA256 || unitConflict(last, path) {
		return false
	}
	var left, right *source.RepositoryUnit
	for i := range first.Units {
		if first.Units[i].Path == path {
			left = &first.Units[i]
		}
	}
	for i := range last.Units {
		if last.Units[i].Path == path {
			right = &last.Units[i]
		}
	}
	return left != nil && right != nil && left.Pointer == right.Pointer && left.ChildSHA256 == right.ChildSHA256 && right.Head == left.Head && right.Initialized && right.Reachable && right.IndexedMode == "160000" && len(right.Problems) == 0 && len(right.Dirty) == 0
}
func checkReferenceArtifacts(ctx context.Context, store *safeio.Store, unit source.RepositoryUnit, entry Registration) error {
	if entry.ReferenceKind == "native-claim" {
		return claim.ValidateRepositoryArtifacts(ctx, unit.Root, entry.Reference, entry.ReferenceSHA256)
	}
	raw, err := store.ReadFile(entry.Reference, strictjson.MaxBytes)
	if err != nil || hash(raw) != entry.ReferenceSHA256 {
		return errors.New("verification file changed at terminal boundary")
	}
	return ctx.Err()
}
