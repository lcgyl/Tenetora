package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const initTransactions = stateformat.Directory + "/init-transactions"
const initCurrent = initTransactions + "/current.json"
const initOwner = "governance-init"
const initPlanKind = "init-transaction-plan-v1"
const initResultKind = "init-transaction-result-v1"
const initRemovalKind = "init-transaction-removal-v1"
const initPublicationKind = "init-transaction-publication-v1"
const maxInitFileBytes = 16 * 1024 * 1024

type initWrite struct {
	Path                  string
	Before, After         []byte
	BeforePresent         bool
	BeforeMode, AfterMode fs.FileMode
	Delete                bool
	BeforePublication     *safeio.PublicationProof
	ChangeOriginID        string
	Entrypoint            bool
	LegacyAdapter         bool
	LegacySkillMove       bool
	MigrationReport       []MigrationRewrite
	PreservePrivate       bool
	legacySkillSource     string
}
type initOperation struct {
	Path              string                   `json:"path"`
	BeforePresent     bool                     `json:"before_present"`
	BeforeSHA         string                   `json:"before_sha256"`
	AfterSHA          string                   `json:"after_sha256"`
	BeforeMode        uint32                   `json:"before_mode"`
	AfterMode         uint32                   `json:"after_mode"`
	Index             int                      `json:"index"`
	Delete            bool                     `json:"delete,omitempty"`
	BeforePublication *safeio.PublicationProof `json:"before_publication,omitempty"`
	ChangeOriginID    string                   `json:"change_origin_id,omitempty"`
	Entrypoint        bool                     `json:"entrypoint,omitempty"`
	LegacyAdapter     bool                     `json:"legacy_adapter,omitempty"`
	LegacySkillMove   bool                     `json:"legacy_skill_move,omitempty"`
	PreservePrivate   bool                     `json:"preserve_private,omitempty"`
}
type initTransaction struct {
	Format          string                   `json:"format"`
	ID              string                   `json:"transaction_id"`
	Root            string                   `json:"root_sha256"`
	CreatedAt       time.Time                `json:"created_at"`
	Operations      []initOperation          `json:"operations"`
	CandidateRefs   []string                 `json:"candidate_refs,omitempty"`
	MigrationReport []MigrationRewrite       `json:"migration_report,omitempty"`
	MachineBefore   *safeio.PublicationProof `json:"machine_before,omitempty"`
	MachineLegacy   bool                     `json:"machine_legacy,omitempty"`
}
type initPointer struct {
	Format  string `json:"format"`
	ID      string `json:"transaction_id"`
	Root    string `json:"root_sha256"`
	SHA     string `json:"plan_sha256"`
	State   string `json:"state"`
	EventID string `json:"event_id"`
}
type initPointerVersion struct {
	selection *safeio.InputVersion
	raw       []byte
}

func (v *initPointerVersion) close() {
	if v.selection != nil {
		v.selection.Close()
		v.selection = nil
	}
}

func readInitPointerVersion(ctx context.Context, store *safeio.Store) (*initPointerVersion, error) {
	raw, selected, err := store.SelectInput(ctx, initCurrent, strictjson.MaxBytes, safeio.InputPrivateState)
	return &initPointerVersion{selection: selected, raw: raw}, err
}

type initEvent struct {
	ID    string `json:"transaction_id"`
	SHA   string `json:"plan_sha256"`
	State string `json:"state"`
}
type initRemovalEvent struct {
	ID    string              `json:"transaction_id"`
	SHA   string              `json:"plan_sha256"`
	Proof safeio.RemovalProof `json:"proof"`
}
type initPublicationEvent struct {
	ID    string                  `json:"transaction_id"`
	SHA   string                  `json:"plan_sha256"`
	Index int                     `json:"index"`
	Proof safeio.PublicationProof `json:"proof"`
}

// A genuine terminal fact can commit before its derived pointer or view
// reports an error. It must not be mistaken for a precommit business failure.
type initTerminalError struct {
	state string
	cause error
}

func (e *initTerminalError) Error() string { return e.cause.Error() }
func (e *initTerminalError) Unwrap() error { return e.cause }

func initAppliedAfterError(err error) bool {
	var terminal *initTerminalError
	return errors.As(err, &terminal) && terminal.state == "applied"
}

func initPublicationProofs(ctx context.Context, store *safeio.Store, pointer initPointer, plan initTransaction) (map[int]safeio.PublicationProof, error) {
	retained, err := history.ReadRetained(ctx, store)
	if err != nil {
		return nil, err
	}
	return initPublicationProofsFromEvents(retained.Events, pointer, plan)
}
func initPublicationProofsFromEvents(events []history.Event, pointer initPointer, plan initTransaction) (map[int]safeio.PublicationProof, error) {
	result := map[int]safeio.PublicationProof{}
	for _, event := range events {
		if event.Body.OwnerID != initOwner || event.Body.Kind != initPublicationKind {
			continue
		}
		var facts initPublicationEvent
		if strictjson.Decode(event.Body.Data, &facts) != nil {
			return nil, errors.New("invalid initialization publication event")
		}
		if facts.ID != pointer.ID {
			continue
		}
		if facts.SHA != pointer.SHA || facts.Index < 0 || facts.Index >= len(plan.Operations) {
			return nil, errors.New("initialization publication belongs to another plan")
		}
		op := plan.Operations[facts.Index]
		if facts.Proof.Path != op.Path || facts.Proof.SHA != op.AfterSHA || facts.Proof.Mode != op.AfterMode {
			return nil, errors.New("initialization publication proof differs from planned output")
		}
		if _, exists := result[facts.Index]; exists {
			return nil, errors.New("duplicate initialization publication proof")
		}
		result[facts.Index] = facts.Proof
	}
	return result, nil
}
func cleanupInitPublications(ctx context.Context, store *safeio.Store, pointer initPointer, plan initTransaction, keepModules ...bool) error {
	proofs, err := initPublicationProofs(ctx, store, pointer, plan)
	if err != nil {
		return err
	}
	for index, proof := range proofs {
		operation := plan.Operations[index]
		if len(keepModules) > 0 && keepModules[0] && !operation.Delete && initDerivedPath(operation.Path) {
			continue
		}
		if err := store.CleanupPublication(ctx, proof); err != nil {
			return err
		}
	}
	return nil
}

func initPlanPath(id string) string { return initTransactions + "/" + id + "/plan.json" }
func initAssetPath(id string, index int, before bool) string {
	kind := "after"
	if before {
		kind = "before"
	}
	return initTransactions + "/" + id + "/" + kind + "/" + strconv.Itoa(index) + ".bin"
}
func initOperationAssetPath(plan initTransaction, operation initOperation, before bool) string {
	return initAssetPath(plan.ID, operation.Index, before || operation.Delete)
}
func initTargetAllowed(relative string) bool {
	return validReference(relative) && (relative == "AGENTS.md" || relative == ".gitignore" || strings.HasPrefix(relative, Canonical+"/")) && relative != stateformat.Directory && !strings.HasPrefix(relative, stateformat.Directory+"/")
}
func readInitVersion(store *safeio.Store, relative string) ([]byte, fs.FileMode, bool, error) {
	mode, err := store.EntryKind(relative)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, false, nil
	}
	if err != nil || !mode.IsRegular() {
		return nil, 0, false, errors.New("initialization target is redirected or not an ordinary file")
	}
	raw, err := store.ReadFile(relative, maxInitFileBytes)
	return raw, mode.Perm(), true, err
}

// A Windows private publication has a checked owner and DACL. Its displayed
// FileMode is not the logical mode stored in the transaction plan.
func readInitExpectedVersion(ctx context.Context, store *safeio.Store, relative string, expectedMode fs.FileMode) ([]byte, fs.FileMode, bool, error) {
	if runtime.GOOS != "windows" || expectedMode != 0600 {
		return readInitVersion(store, relative)
	}
	raw, selected, err := store.SelectInput(ctx, relative, maxInitFileBytes, safeio.InputPrivateState)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, false, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	facts, err := selected.Facts()
	if err != nil || facts.Mode.Perm()&0200 == 0 {
		return nil, 0, false, errors.Join(safeio.ErrChanged, err, selected.Close())
	}
	return raw, 0600, true, selected.Close()
}
func saveInitPointer(ctx context.Context, store *safeio.Store, pointer initPointer, previous string, input *initPointerVersion, capture ...*initPointerVersion) error {
	raw := jsonDocument(pointer)
	var proof safeio.PublicationProof
	authorize := func(value safeio.PublicationProof) error { proof = value; return ctx.Err() }
	var err error
	if previous == "" {
		err = store.PublishModeContext(ctx, initCurrent, raw, 0600, authorize)
	} else {
		if input == nil || input.selection == nil || digest(input.raw) != previous {
			return errors.New("initialization pointer has no original pinned input")
		}
		err = store.ReplaceInput(ctx, initCurrent, previous, 0600, input.selection, raw, 0600, strictjson.MaxBytes, authorize)
	}
	if err != nil {
		return err
	}
	if err = store.CheckPublication(ctx, proof); err != nil {
		return err
	}
	output, err := readInitPointerVersion(ctx, store)
	if err != nil {
		return err
	}
	defer output.close()
	facts, err := output.selection.Facts()
	if err != nil || facts.NativeID != proof.FileID || !bytes.Equal(output.raw, raw) {
		return errors.Join(errors.New("initialization pointer output changed before finalization"), err)
	}
	if err = store.CleanupPublication(ctx, proof); err != nil {
		return err
	}
	if err := output.selection.Check(ctx, store, initCurrent); err != nil {
		return errors.Join(errors.New("initialization pointer changed during publication cleanup"), err)
	}
	if len(capture) > 0 {
		*capture[0] = *output
		output.selection = nil
	}
	return nil
}
func verifyInitPlan(value initTransaction, store *safeio.Store) error {
	if value.Format != "tenetora-go-init-transaction-v1" || !initIDPattern.MatchString(value.ID) || value.Root != store.Fingerprint() || value.CreatedAt.IsZero() || value.Operations == nil || len(value.Operations) > 512 {
		return errors.New("invalid native initialization transaction")
	}
	if p := value.MachineBefore; p != nil {
		if p.Format != "tenetora-go-publication-v1" || !migrationDigestPattern.MatchString(p.SHA) ||
			p.Mode != 0600 || safeio.ValidateComponent(p.Path) != nil || len(value.Operations) == 0 && !value.MachineLegacy ||
			len(value.CandidateRefs) != 0 {
			return errors.New("invalid machine binding on initialization plan")
		}
	} else if value.MachineLegacy {
		return errors.New("machine legacy plan has no enclosing machine Before")
	}
	seen := map[string]bool{}
	if raw, _ := json.Marshal(value.MigrationReport); len(raw) > 512*1024 {
		return errors.New("migration report exceeds plan metadata bound")
	}
	if len(value.CandidateRefs) > 512 {
		return errors.New("initialization candidate reference count exceeds bound")
	}
	for n, reference := range value.CandidateRefs {
		if !candidatePath(reference) || n > 0 && value.CandidateRefs[n-1] >= reference {
			return errors.New("invalid initialization candidate references")
		}
	}
	for n, operation := range value.Operations {
		if operation.PreservePrivate && (!strings.HasPrefix(operation.Path, Canonical+"/skills/tenetora") || strings.Count(strings.TrimPrefix(operation.Path, Canonical+"/skills/"), "/") != 0 || !strings.HasSuffix(operation.Path, ".md") || operation.BeforePresent || operation.Delete) {
			return errors.New("invalid private migrated skill publication")
		}
		if operation.LegacySkillMove {
			paired := false
			for _, target := range value.Operations {
				if target.Path == canonicalSkillTarget(operation.Path) && target.Index < operation.Index && !target.Delete && !target.BeforePresent && target.AfterMode == uint32(legacyCopyMode(fs.FileMode(operation.BeforeMode))) {
					paired = true
				}
			}
			if !legacySkillPath(operation.Path) || !operation.Delete || !operation.BeforePresent || operation.BeforePublication == nil || !paired {
				return errors.New("invalid paired legacy skill move")
			}
		}
		legacyExcludeCreation := value.MachineLegacy && operation.Path == ".git/info/exclude"
		if operation.LegacyAdapter && (!legacyAdapterPath(operation.Path) || !operation.BeforePresent && !legacyExcludeCreation || operation.Delete) {
			return errors.New("invalid selected migration adapter operation")
		}
		if operation.Entrypoint && (!sourceEntrypointPath(operation.Path) || !operation.BeforePresent || operation.Delete) {
			return errors.New("invalid selected entrypoint operation")
		}
		if operation.ChangeOriginID != "" && (!changeManagedPath(operation.Path) || !initIDPattern.MatchString(operation.ChangeOriginID)) {
			return errors.New("invalid native change origin")
		}
		if operation.Index != n || !(initTargetAllowed(operation.Path) || operation.Entrypoint && sourceEntrypointPath(operation.Path) || operation.LegacyAdapter && legacyAdapterPath(operation.Path)) || seen[operation.Path] || operation.BeforeMode > 0777 || operation.AfterMode > 0777 || len(operation.AfterSHA) != 64 || operation.BeforePresent && len(operation.BeforeSHA) != 64 || !operation.BeforePresent && (operation.BeforeSHA != "" || operation.BeforeMode != 0) {
			return errors.New("invalid native initialization operation")
		}
		if operation.Delete && (!(moduleEvidencePath(operation.Path) || changeManagedPath(operation.Path) || operation.LegacySkillMove) || !operation.BeforePresent || operation.AfterSHA != operation.BeforeSHA || operation.AfterMode != operation.BeforeMode || operation.BeforePublication == nil && !operation.LegacySkillMove) {
			return errors.New("invalid derived module evidence deletion")
		}
		if proof := operation.BeforePublication; proof != nil {
			if !operation.BeforePresent || !(initDerivedPath(operation.Path) || operation.LegacySkillMove || value.MachineBefore != nil) || proof.Path != operation.Path || proof.SHA != operation.BeforeSHA || proof.Mode != operation.BeforeMode || proof.Root != store.Fingerprint() {
				return errors.New("invalid previous module publication identity")
			}
		}
		if value.MachineBefore != nil {
			allowed := strings.HasPrefix(operation.Path, Canonical+"/")
			if value.MachineLegacy {
				allowed = allowed || operation.Path == ".gitignore" && operation.BeforePresent || operation.LegacyAdapter
			}
			if !allowed || operation.Entrypoint || !value.MachineLegacy && operation.LegacyAdapter ||
				operation.ChangeOriginID != "" || operation.BeforePresent && operation.BeforePublication == nil {
				return errors.New("invalid machine-owned governance operation")
			}
		}
		seen[operation.Path] = true
	}
	return nil
}
func loadInitTransaction(ctx context.Context, store *safeio.Store, capture ...*initPointerVersion) (initPointer, initTransaction, string, error) {
	return loadInitTransactionMode(ctx, store, true, "", capture...)
}

// inspectInitTransaction authenticates original history and immutable plan
// without repairing its derived pointer. Pending pointer bytes are never
// adopted; the expected pointer comes only from that original lineage.
func inspectInitTransaction(ctx context.Context, store *safeio.Store) (initPointer, initTransaction, string, error) {
	return loadInitTransactionMode(ctx, store, false, "")
}

// Mutating callers own the existing initialization lock before repair=true.
func loadInitTransactionMode(ctx context.Context, store *safeio.Store, repair bool, historicalID string, capture ...*initPointerVersion) (initPointer, initTransaction, string, error) {
	var pointer initPointer
	var plan initTransaction
	input, readErr := readInitPointerVersion(ctx, store)
	defer input.close()
	raw := input.raw
	missing := errors.Is(readErr, fs.ErrNotExist)
	pending := errors.Is(readErr, safeio.ErrFixedPending)
	if readErr != nil && !missing && !(pending && !repair) {
		return pointer, plan, "", readErr
	}
	if !missing && !pending {
		if strictjson.DecodeFields(raw, &pointer, "format", "transaction_id", "root_sha256", "plan_sha256", "state", "event_id") != nil || pointer.Format != "tenetora-go-init-pointer-v1" || !initIDPattern.MatchString(pointer.ID) || pointer.Root != store.Fingerprint() {
			return pointer, plan, "", errors.New("invalid initialization transaction pointer")
		}
	}
	retained, err := history.ReadRetained(ctx, store)
	if err != nil {
		return pointer, plan, "", err
	}
	type lineage struct {
		facts   initEvent
		eventID string
	}
	events := map[string]lineage{}
	plans := map[string]string{}
	latest, historical := lineage{}, lineage{}
	for _, event := range retained.Events {
		if event.Body.OwnerID != initOwner || event.Body.SessionID != "" || event.Body.Kind != initPlanKind && event.Body.Kind != initResultKind {
			continue
		}
		var facts initEvent
		if strictjson.DecodeFields(event.Body.Data, &facts, "transaction_id", "plan_sha256", "state") != nil || !initIDPattern.MatchString(facts.ID) || len(facts.SHA) != 64 {
			return pointer, plan, "", errors.New("invalid initialization history metadata")
		}
		if event.Body.Kind == initPlanKind {
			if facts.State != "applying" {
				return pointer, plan, "", errors.New("invalid initialization plan phase")
			}
			if _, duplicate := plans[facts.ID]; duplicate {
				return pointer, plan, "", errors.New("duplicate initialization plan identity")
			}
			if latest.facts.ID != "" && latest.facts.State == "applying" {
				return pointer, plan, "", errors.New("initialization history superseded an unresolved plan")
			}
			plans[facts.ID] = facts.SHA
		} else {
			if plans[facts.ID] != facts.SHA || latest.facts.ID != facts.ID || !slices.Contains([]string{"applied", "rolled-back", "recovery-required"}, facts.State) {
				return pointer, plan, "", errors.New("initialization terminal lineage mismatch")
			}
		}
		latest = lineage{facts, event.Body.EventID}
		if facts.ID == historicalID {
			historical = latest
		}
		events[event.Body.EventID] = latest
	}
	if latest.facts.ID == "" {
		if missing && !pending {
			return pointer, plan, "", nil
		}
		return pointer, plan, "", errors.New("initialization pointer has no retained original lineage")
	}
	marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err != nil {
		return pointer, plan, "", err
	}
	if err := stateformat.Validate(marker, store); err != nil {
		return pointer, plan, "", err
	}
	if !missing && !pending {
		original, ok := events[pointer.EventID]
		if !ok || original.facts.ID != pointer.ID || original.facts.SHA != pointer.SHA || original.facts.State != pointer.State {
			return pointer, plan, "", errors.New("initialization pointer has no matching original event")
		}
	}
	selected := latest
	if historicalID != "" {
		if historical.facts.ID == "" {
			return initPointer{}, plan, "", fs.ErrNotExist
		}
		selected = historical
	}
	expected := initPointer{"tenetora-go-init-pointer-v1", selected.facts.ID, store.Fingerprint(), selected.facts.SHA, selected.facts.State, selected.eventID}
	body, err := store.ReadFile(initPlanPath(expected.ID), strictjson.MaxBytes)
	if err != nil || digest(body) != expected.SHA || strictjson.Decode(body, &plan) != nil || verifyInitPlan(plan, store) != nil {
		return pointer, plan, "", errors.New("latest initialization immutable plan is invalid")
	}
	previous := ""
	if !missing && !pending {
		previous = digest(raw)
	}
	if !repair {
		return expected, plan, previous, nil
	}
	if missing || pointer != expected {
		if err := saveInitPointer(ctx, store, expected, previous, input, capture...); err != nil {
			return pointer, plan, "", err
		}
		raw = jsonDocument(expected)
	} else if len(capture) > 0 {
		*capture[0] = *input
		input.selection = nil
	}
	return expected, plan, digest(raw), nil
}

func verifyInitAssets(store *safeio.Store, plan initTransaction) error {
	total := 0
	for _, operation := range plan.Operations {
		after, err := store.ReadFile(initOperationAssetPath(plan, operation, false), maxInitFileBytes)
		if err != nil || digest(after) != operation.AfterSHA {
			return errors.New("initialization generated bytes differ from immutable plan")
		}
		if !operation.Delete {
			total += len(after)
		}
		if operation.BeforePresent {
			before, err := store.ReadFile(initAssetPath(plan.ID, operation.Index, true), maxInitFileBytes)
			if err != nil || digest(before) != operation.BeforeSHA {
				return errors.New("initialization backup differs from immutable plan")
			}
			total += len(before)
			if operation.LegacySkillMove {
				expected := digest(rewrittenLegacyFile(legacyFile{Path: strings.TrimPrefix(operation.Path, Canonical+"/"), Raw: before}))
				for _, target := range plan.Operations {
					if target.Path == canonicalSkillTarget(operation.Path) && target.AfterSHA != expected {
						return errors.New("legacy skill target does not retain normalized original bytes")
					}
				}
			}
		}
		if total > 32*1024*1024 {
			return errors.New("initialization transaction exceeds byte bound")
		}
	}
	return nil
}
func finishInitTransaction(ctx context.Context, store *safeio.Store, pointer initPointer, state string, checks ...func() error) error {
	input, err := readInitPointerVersion(ctx, store)
	defer input.close()
	raw := input.raw
	if err != nil {
		return err
	}
	var current initPointer
	if strictjson.Decode(raw, &current) != nil || current.ID != pointer.ID || current.SHA != pointer.SHA {
		return errors.New("initialization current transaction changed")
	}
	event, err := history.AppendChecked(ctx, store, initOwner, "", initResultKind, jsonDocument(initEvent{pointer.ID, pointer.SHA, state}), func(_ history.Snapshot) error {
		if err := input.selection.Check(ctx, store, initCurrent); err != nil {
			return errors.Join(errors.New("initialization pointer changed before terminal publication"), err)
		}
		for _, check := range checks {
			if err := check(); err != nil {
				return err
			}
		}
		return ctx.Err()
	})
	if err != nil {
		var actual initEvent
		if event.Body.EventID != "" && event.Body.RootFingerprint == store.Fingerprint() && event.Body.OwnerID == initOwner && event.Body.SessionID == "" && event.Body.Kind == initResultKind && strictjson.DecodeFields(event.Body.Data, &actual, "transaction_id", "plan_sha256", "state") == nil && actual == (initEvent{pointer.ID, pointer.SHA, state}) {
			return &initTerminalError{state: state, cause: err}
		}
		return err
	}
	pointer.State, pointer.EventID = state, event.Body.EventID
	if err := saveInitPointer(ctx, store, pointer, digest(raw), input); err != nil {
		return &initTerminalError{state: state, cause: err}
	}
	return nil
}
func recoverInitRemovals(ctx context.Context, store *safeio.Store, pointer initPointer, plan initTransaction) error {
	publications, err := initPublicationProofs(ctx, store, pointer, plan)
	if err != nil {
		return err
	}
	retained, err := history.ReadRetained(ctx, store)
	if err != nil {
		return err
	}
	for _, event := range retained.Events {
		if event.Body.OwnerID != initOwner || event.Body.Kind != initRemovalKind {
			continue
		}
		var facts initRemovalEvent
		if strictjson.Decode(event.Body.Data, &facts) != nil {
			return errors.New("invalid initialization removal record")
		}
		if facts.ID != pointer.ID {
			continue
		}
		if facts.SHA != pointer.SHA {
			return errors.New("initialization removal belongs to another plan")
		}
		match := false
		var publication safeio.PublicationProof
		for _, operation := range plan.Operations {
			if (!operation.BeforePresent || operation.Delete) && facts.Proof.Original == operation.Path && facts.Proof.SHA256 == operation.AfterSHA {
				match = true
				var exists bool
				publication, exists = publications[operation.Index]
				if !exists {
					return errors.New("removal has no original publication identity")
				}
			}
		}
		if !match {
			return errors.New("initialization removal does not match a created file")
		}
		if err := store.RecoverRemovalProof(ctx, facts.Proof, func() error { return store.CheckPublicationFile(ctx, publication, facts.Proof.PrivatePath+"/value") }); err != nil {
			return err
		}
	}
	return nil
}
func rollbackInitTransaction(parent context.Context, store *safeio.Store, pointer initPointer, plan initTransaction, beforeRestore ...func(initOperation) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 30*time.Second)
	defer cancel()
	if err := verifyInitAssets(store, plan); err != nil {
		return err
	}
	// A failed publication authorizer can have committed its history event
	// while leaving that exact ledger/view publication pending. Settle only
	// the authenticated history before reading the original rollback proofs,
	// as the explicit retry path does. Unknown views remain refused.
	if _, err := history.RecoverKnownView(ctx, store); err != nil {
		return err
	}
	if err := recoverInitRemovals(ctx, store, pointer, plan); err != nil {
		return err
	}
	proofs, err := initPublicationProofs(ctx, store, pointer, plan)
	if err != nil {
		return err
	}
	for n := len(plan.Operations) - 1; n >= 0; n-- {
		operation := plan.Operations[n]
		current, mode, exists, err := readInitVersion(store, operation.Path)
		if err != nil {
			return err
		}
		if !exists && !operation.BeforePresent {
			continue
		}
		if operation.BeforePresent && exists && digest(current) == operation.BeforeSHA {
			beforeMatches := mode == fs.FileMode(operation.BeforeMode)
			if runtime.GOOS == "windows" && operation.BeforeMode == 0600 && operation.BeforePublication == nil {
				raw, _, present, err := readInitExpectedVersion(ctx, store, operation.Path, 0600)
				beforeMatches = err == nil && present && digest(raw) == operation.BeforeSHA
			}
			if operation.BeforePublication == nil && beforeMatches ||
				operation.BeforePublication != nil && store.CheckPublication(ctx, *operation.BeforePublication) == nil {
				continue
			}
			// A deletion may have republished unchanged bytes before its remove
			// failed. Restore our replacement inode; preserve a foreign one.
			if published, ok := proofs[n]; operation.BeforePublication != nil && (!ok || store.CheckPublication(ctx, published) != nil) {
				if plan.MachineBefore != nil {
					return errors.New("machine governance rollback preserved a replacement of an original file")
				}
				continue
			}
		}
		proof, published := proofs[n]
		if !published {
			if plan.MachineBefore != nil {
				return errors.New("machine governance rollback preserved an unqualified file change")
			}
			continue
		} // A planned file is not a publication receipt.
		if operation.Delete && !exists {
			// A deletion first republishes the exact prior bytes with an inode
			// anchor, then uses the same authenticated removal path as rollback.
			// Restore by exclusive publication only; a foreign name is never replaced.
			if err := store.CheckPublicationFile(ctx, proof, proof.Anchor); err != nil {
				return err
			}
			for _, hook := range beforeRestore {
				if err := hook(operation); err != nil {
					return err
				}
			}
			before, err := store.ReadFile(initAssetPath(plan.ID, n, true), maxInitFileBytes)
			if err != nil || digest(before) != operation.BeforeSHA {
				return errors.New("initialization deletion backup changed before restoration")
			}
			if operation.BeforePublication == nil {
				return errors.New("module deletion has no retained previous publication")
			}
			if err := store.RestorePreviousPublication(ctx, *operation.BeforePublication, nil); err != nil {
				return err
			}
			continue
		}
		if err := store.CheckPublication(ctx, proof); err != nil {
			return errors.Join(errors.New("initialization rollback preserved a file without matching publication identity"), err)
		}
		if operation.BeforePresent {
			for _, hook := range beforeRestore {
				if err := hook(operation); err != nil {
					return err
				}
			}
			before, err := store.ReadFile(initAssetPath(plan.ID, n, true), maxInitFileBytes)
			if err != nil || digest(before) != operation.BeforeSHA {
				return errors.New("initialization backup changed before restoration")
			}
			if operation.BeforePublication != nil {
				if err := store.RestorePreviousPublication(ctx, *operation.BeforePublication, &proof); err != nil {
					return err
				}
				continue
			}
			_, selected, err := store.SelectPublicationInput(ctx, proof, operation.Path, maxInitFileBytes)
			if err != nil {
				return err
			}
			err = store.ReplaceInput(ctx, operation.Path, operation.AfterSHA, fs.FileMode(operation.AfterMode),
				selected, before, fs.FileMode(operation.BeforeMode), maxInitFileBytes)
			if err := errors.Join(err, selected.Close()); err != nil {
				return err
			}
		} else {
			err := store.RemovePublishedWithProof(ctx, proof, maxInitFileBytes, func(removal safeio.RemovalProof) error {
				_, err := history.Append(ctx, store, initOwner, "", initRemovalKind, jsonDocument(initRemovalEvent{pointer.ID, pointer.SHA, removal}))
				return err
			})
			if err != nil {
				return err
			}
		}
	}
	if plan.MachineBefore != nil {
		// A restart before the rollback decision still needs the original
		// publications. The machine participant cleans them after this record.
		return finishInitTransaction(ctx, store, pointer, "rolled-back")
	}
	if err := cleanupInitPublications(ctx, store, pointer, plan); err != nil {
		return err
	}
	return finishInitTransaction(ctx, store, pointer, "rolled-back")
}
func recoverPendingInit(ctx context.Context, store *safeio.Store) error {
	// The original WAL is backed by native history. Its own bounded mutator
	// may settle an owned active/view publication; malformed or foreign views
	// remain refused. No other domain's current state is scanned or repaired.
	if _, err := history.RecoverKnownView(ctx, store); err != nil {
		return err
	}
	// Authenticate before touching even the derived fixed pointer. Only targets
	// with both the original plan and its matching publication receipt may be
	// recovered; a plan alone is not proof that a public write ever started.
	trusted, planned, _, err := inspectInitTransaction(ctx, store)
	if err != nil || trusted.ID == "" {
		return err
	}
	active := trusted.State != "applied" && trusted.State != "rolled-back"
	if active && planned.MachineBefore != nil {
		return errors.New("project governance is part of an unfinished machine update; retry the original machine command")
	}
	var proofs map[int]safeio.PublicationProof
	if active {
		if err := verifyInitAssets(store, planned); err != nil {
			return err
		}
		proofs, err = initPublicationProofs(ctx, store, trusted, planned)
		if err != nil {
			return err
		}
		for _, operation := range planned.Operations {
			if _, err := store.EntryKind(operation.Path); errors.Is(err, safeio.ErrFixedPending) {
				if _, exists := proofs[operation.Index]; !exists {
					return errors.New("initialization preserved pending metadata without an original publication receipt")
				}
			} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	if _, err := store.RecoverFixed(ctx, initCurrent); err != nil {
		return err
	}
	for _, operation := range planned.Operations {
		if _, exists := proofs[operation.Index]; !exists {
			continue
		}
		if _, err := store.RecoverFixed(ctx, operation.Path); err != nil {
			return err
		}
	}
	pointer, plan, _, err := loadInitTransaction(ctx, store)
	if err != nil {
		return err
	}
	if pointer.ID == "" {
		return nil
	}
	if pointer.State == "applied" || pointer.State == "rolled-back" {
		if err := cleanupInitPublications(ctx, store, pointer, plan, pointer.State == "applied"); err != nil {
			return err
		}
		return cleanupObsoleteInitAnchors(ctx, store)
	}
	return rollbackInitTransaction(ctx, store, pointer, plan)
}

// A write entry may restore its already authenticated WAL before preview needs
// a public manifest. Fresh projects create no recovery directory/lock here.
// Readonly PreviewInitialization never invokes this path.
func recoverInitializationBeforePreview(ctx context.Context, root string, options InitOptions) error {
	recoverRoot := func(project string) error {
		store, err := openClassificationRoot(project)
		if err != nil {
			return err
		}
		defer store.Close()
		rootInfo, err := store.RootInfo()
		if err != nil {
			return err
		}
		namespace, err := store.SelectMetadata(ctx, initTransactions, safeio.MetadataPrivateOwned)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return errors.Join(errors.New("initialization recovery namespace is unsafe"), err)
		}
		defer namespace.Close()
		facts, err := namespace.Facts()
		if err != nil || facts.Kind != "directory" || runtime.GOOS != "windows" && facts.Mode.Perm() != 0700 {
			return errors.Join(errors.New("initialization recovery namespace is unsafe"), err)
		}
		lease, err := store.LockExistingNative(ctx, initTransactions+"/.init.lock")
		if errors.Is(err, fs.ErrNotExist) {
			pointer, _, _, inspectErr := inspectInitTransaction(ctx, store)
			if inspectErr == nil && pointer.ID == "" {
				return nil
			}
		}
		if err != nil {
			return err
		}
		defer lease.Close()
		check := func() error {
			live, err := os.Stat(store.Path())
			if err != nil || !os.SameFile(rootInfo, live) || rootInfo.Mode() != live.Mode() {
				return errors.New("initialization selected recovery root changed")
			}
			return errors.Join(namespace.CheckDirectory(ctx, store, initTransactions), lease.Check(ctx))
		}
		if err := check(); err != nil {
			return err
		}
		if err := recoverPendingInit(ctx, store); err != nil {
			return err
		}
		return check()
	}
	request := strings.TrimSpace(options.RepositoryScope)
	if slices.Contains([]string{"parent", "root", "."}, request) {
		return recoverRoot(root)
	}
	// `all` explicitly includes the root. Restore only that known root first,
	// then use the ORIGINAL mode's complete discovery for independent children.
	// Other requests never recover an unselected parent to guess a selection.
	if request == "all" {
		if err := recoverRoot(root); err != nil {
			return err
		}
	}
	targets, err := selectedInitTargets(ctx, root, options)
	if err != nil {
		return err
	}
	if request == "ask" || request == "" {
		// Exact original discovery may allow fresh single-project init. It does
		// not silently choose a parent for repairing an unfinished older write.
		for _, project := range targets {
			store, err := openClassificationRoot(project)
			if err != nil {
				return err
			}
			pointer, _, previous, inspectErr := inspectInitTransaction(ctx, store)
			var current initPointer
			raw, readErr := store.ReadFile(initCurrent, strictjson.MaxBytes)
			store.Close()
			if inspectErr != nil {
				return inspectErr
			}
			if pointer.ID != "" && (pointer.State != "applied" && pointer.State != "rolled-back" || previous == "" || readErr != nil || json.Unmarshal(raw, &current) != nil || current != pointer) {
				return errors.New("pending initialization recovery requires explicit --repository-scope parent|all|<paths>")
			}
		}
		return nil
	}
	names := make([]string, 0, len(targets))
	for scope := range targets {
		names = append(names, scope)
	}
	slices.Sort(names)
	for _, scope := range names {
		if request == "all" && scope == "." {
			continue
		}
		if err := recoverRoot(targets[scope]); err != nil {
			return err
		}
	}
	return nil
}

// applyInitWrites publishes one preflighted, owner-locked write set. Before/after
// assets and the original plan are journal-bound before any public file changes.
func applyInitWrites(ctx context.Context, store *safeio.Store, id string, writes []initWrite, fence func(map[string]string) error, beforeFile func(int) error, beforeCommit ...func() error) (state string, returned error) {
	return applyInitWritesReferenced(ctx, store, id, writes, nil, fence, beforeFile, beforeCommit...)
}
func applyInitWritesReferenced(ctx context.Context, store *safeio.Store, id string, writes []initWrite, references []string, fence func(map[string]string) error, beforeFile func(int) error, beforeCommit ...func() error) (state string, returned error) {
	return applyInitWritesMode(ctx, store, id, writes, references, nil, fence, beforeFile, beforeCommit...)
}

// Machine-owned writes remain in the applying state until the outer
// coordinator publishes its terminal. Ordinary initialization continues to
// publish and settle its own terminal inside this function.
func applyInitWritesMode(ctx context.Context, store *safeio.Store, id string, writes []initWrite, references []string, machineBefore *safeio.PublicationProof, fence func(map[string]string) error, beforeFile func(int) error, beforeCommit ...func() error) (state string, returned error) {
	return applyInitWritesWithMachine(ctx, store, id, writes, references, machineBefore, false, fence, beforeFile, beforeCommit...)
}

func applyInitWritesWithMachine(ctx context.Context, store *safeio.Store, id string, writes []initWrite, references []string, machineBefore *safeio.PublicationProof, machineLegacy bool, fence func(map[string]string) error, beforeFile func(int) error, beforeCommit ...func() error) (state string, returned error) {
	if !initIDPattern.MatchString(id) || len(writes) > 512 {
		return "not-applied", errors.New("invalid initialization write set")
	}
	var pointerInput initPointerVersion
	_, _, previous, err := loadInitTransaction(ctx, store, &pointerInput)
	defer pointerInput.close()
	if err != nil {
		return "not-applied", err
	}
	plan := initTransaction{Format: "tenetora-go-init-transaction-v1", ID: id, Root: store.Fingerprint(), CreatedAt: time.Now().UTC(), Operations: []initOperation{}, CandidateRefs: slices.Clone(references), MachineBefore: machineBefore, MachineLegacy: machineLegacy}
	total := 0
	for n, write := range writes {
		if len(write.MigrationReport) > 0 {
			if write.Path != Canonical+"/manifest.json" {
				return "not-applied", errors.New("migration report must bind final manifest")
			}
			plan.MigrationReport = write.MigrationReport
		}
		if len(write.Before) > maxInitFileBytes || len(write.After) > maxInitFileBytes {
			return "not-applied", errors.New("initialization file exceeds recoverable per-file byte bound")
		}
		before := ""
		if write.BeforePresent {
			before = digest(write.Before)
		}
		plan.Operations = append(plan.Operations, initOperation{Path: write.Path, BeforePresent: write.BeforePresent, BeforeSHA: before, AfterSHA: digest(write.After), BeforeMode: uint32(write.BeforeMode), AfterMode: uint32(write.AfterMode), Index: n, Delete: write.Delete, BeforePublication: write.BeforePublication, ChangeOriginID: write.ChangeOriginID, Entrypoint: write.Entrypoint, LegacyAdapter: write.LegacyAdapter, LegacySkillMove: write.LegacySkillMove, PreservePrivate: write.PreservePrivate})
		total += len(write.Before)
		if !write.Delete {
			total += len(write.After)
		}
	}
	if total > 32*1024*1024 {
		return "not-applied", errors.New("initialization write set exceeds byte bound")
	}
	if err := verifyInitPlan(plan, store); err != nil {
		return "not-applied", err
	}
	if err := fence(map[string]string{}); err != nil {
		return "not-applied", err
	}
	privateTargets := []string{}
	for _, write := range writes {
		if privateInitPublication(write.Path, write.BeforePresent, digest(write.After)) {
			privateTargets = append(privateTargets, write.Path)
		}
	}
	if len(privateTargets) > 0 {
		if err := source.VerifyLifecyclePrivateFiles(ctx, store.Path(), privateTargets); err != nil {
			return "not-applied", err
		}
	}
	pinnedInputs := map[int]*safeio.InputVersion{}
	for n, write := range writes {
		if !write.BeforePresent {
			continue
		}
		var raw []byte
		var selected *safeio.InputVersion
		var err error
		purpose := safeio.InputAuthored
		if runtime.GOOS == "windows" && write.BeforeMode == 0600 {
			purpose = safeio.InputPrivateState
		}
		if write.BeforePublication != nil {
			raw, selected, err = store.SelectPublicationInput(ctx, *write.BeforePublication, write.Path, maxInitFileBytes)
		} else {
			raw, selected, err = store.SelectInput(ctx, write.Path, maxInitFileBytes, purpose)
		}
		if err != nil {
			return "not-applied", err
		}
		defer selected.Close()
		facts, err := selected.Facts()
		modeMatches := facts.Mode.Perm() == write.BeforeMode
		if purpose == safeio.InputPrivateState {
			modeMatches = facts.Mode.Perm()&0200 != 0
		}
		if err != nil || !bytes.Equal(raw, write.Before) || write.BeforePublication == nil && !modeMatches {
			return "not-applied", errors.Join(safeio.ErrChanged, err)
		}
		pinnedInputs[n] = selected
	}
	if err := stateformat.Ensure(store); err != nil {
		return "not-applied", err
	}
	for n, write := range writes {
		if write.BeforePresent {
			if err := store.PublishNewContext(ctx, initAssetPath(id, n, true), write.Before); err != nil {
				return "not-applied", err
			}
		}
		if !write.Delete {
			if err := store.PublishNewContext(ctx, initAssetPath(id, n, false), write.After); err != nil {
				return "not-applied", err
			}
		}
	}
	if slices.ContainsFunc(plan.Operations, func(op initOperation) bool { return op.LegacySkillMove }) {
		if err := verifyInitAssets(store, plan); err != nil {
			return "not-applied", err
		}
	}
	body := jsonDocument(plan)
	if len(body) > strictjson.MaxBytes {
		return "not-applied", errors.New("initialization plan exceeds state bound")
	}
	if err := store.PublishNewContext(ctx, initPlanPath(id), body); err != nil {
		return "not-applied", err
	}
	event, err := history.Append(ctx, store, initOwner, "", initPlanKind, jsonDocument(initEvent{id, digest(body), "applying"}))
	if err != nil {
		return "not-applied", err
	}
	pointer := initPointer{"tenetora-go-init-pointer-v1", id, store.Fingerprint(), digest(body), "applying", event.Body.EventID}
	if err := saveInitPointer(ctx, store, pointer, previous, &pointerInput); err != nil {
		return "not-applied", err
	}
	// From this point, every error inspects actual target versions and restores
	// only bytes attributable to this exact plan. Changed foreign data is retained.
	defer func() {
		if machineBefore == nil && returned != nil && state != "applied-private-cleanup-required" {
			if err := rollbackInitTransaction(ctx, store, pointer, plan); err != nil {
				state = "recovery-required"
				returned = errors.Join(returned, err)
				_ = finishInitTransaction(context.WithoutCancel(ctx), store, pointer, state)
			} else {
				state = "rolled-back"
			}
		}
	}()
	own := map[string]string{}
	prepared := map[int]safeio.PublicationProof{}
	for n, write := range writes {
		if beforeFile != nil {
			if err := beforeFile(n); err != nil {
				return "applying", err
			}
		}
		if err := ctx.Err(); err != nil {
			return "applying", err
		}
		if write.legacySkillSource != "" {
			if err := fence(own); err != nil {
				return "applying", err
			}
		}
		if write.Path == Canonical+"/manifest.json" {
			if err := fence(own); err != nil {
				return "applying", err
			}
		}
		authorize := func(proof safeio.PublicationProof) error {
			if write.PreservePrivate {
				if err := source.VerifyLifecyclePrivateFiles(ctx, store.Path(), []string{write.Path, proof.Anchor, proof.Temporary}); err != nil {
					return err
				}
			}
			if !write.Delete && initDerivedPath(write.Path) {
				private := []string{proof.Anchor, proof.Temporary}
				if write.Path == factCachePath {
					private = append(private, write.Path)
				}
				if err := source.VerifyLifecyclePrivateFiles(ctx, store.Path(), private); err != nil {
					return err
				}
			}
			if privateInitArtifact(write.Path) {
				private := []string{proof.Anchor, proof.Temporary}
				if privateInitPublication(write.Path, write.BeforePresent, digest(write.After)) {
					private = append(private, write.Path)
				}
				if err := source.VerifyLifecyclePrivateFiles(ctx, store.Path(), private); err != nil {
					return err
				}
			}
			_, err := history.Append(ctx, store, initOwner, "", initPublicationKind, jsonDocument(initPublicationEvent{id, pointer.SHA, n, proof}))
			if err == nil {
				prepared[n] = proof
			}
			if machineBefore != nil {
				if outcome, ok := history.AppendOutcomeFromError(err); ok && outcome.Committed {
					return safeio.RetainIssuedPublication(proof, err)
				}
			}
			return err
		}
		if input := pinnedInputs[n]; input != nil {
			err = store.ReplaceInput(ctx, write.Path, digest(write.Before), write.BeforeMode, input, write.After, write.AfterMode, maxInitFileBytes, authorize)
		} else if write.BeforePresent {
			err = safeio.ErrChanged
		} else {
			err = store.PublishModeContext(ctx, write.Path, write.After, write.AfterMode, authorize)
		}
		if err != nil {
			return "applying", err
		}
		if write.Delete {
			proof := prepared[n]
			if err := store.RemovePublishedWithProof(ctx, proof, maxInitFileBytes, func(removal safeio.RemovalProof) error {
				_, err := history.Append(ctx, store, initOwner, "", initRemovalKind, jsonDocument(initRemovalEvent{id, pointer.SHA, removal}))
				return err
			}); err != nil {
				return "applying", err
			}
			own[write.Path] = ""
			continue
		}
		own[write.Path] = digest(write.After)
	}
	finalCheck := func() error {
		private := []string{}
		for _, operation := range plan.Operations {
			proof, published := prepared[operation.Index]
			if operation.Delete {
				_, err := store.EntryKind(operation.Path)
				if !errors.Is(err, fs.ErrNotExist) || !published || store.CheckPublicationFile(ctx, proof, proof.Anchor) != nil {
					return errors.New("deleted module evidence changed before completion")
				}
				continue
			}
			// The proof verifies the selected bytes and the original platform
			// permission profile along with the publication identity.
			if !published || store.CheckPublication(ctx, proof) != nil {
				return errors.New("published initialization target no longer matches its prepared identity")
			}
			if initDerivedPath(operation.Path) {
				private = append(private, proof.Anchor)
				if operation.Path == factCachePath {
					private = append(private, operation.Path)
				}
			}
			if privateInitPublication(operation.Path, operation.BeforePresent, operation.AfterSHA) || operation.PreservePrivate {
				private = append(private, operation.Path)
			}
		}
		if len(private) > 0 {
			if err := source.VerifyLifecyclePrivateFiles(ctx, store.Path(), private); err != nil {
				return err
			}
		}
		return fence(own)
	}
	if err := finalCheck(); err != nil {
		return "applying", err
	}
	for _, hook := range beforeCommit {
		if err := hook(); err != nil {
			return "applying", err
		}
	}
	if machineBefore != nil {
		return "prepared-for-machine-terminal", nil
	}
	if err := finishInitTransaction(ctx, store, pointer, "applied", finalCheck); err != nil {
		if initAppliedAfterError(err) {
			return "applied-private-cleanup-required", err
		}
		return "applying", err
	}
	if err := finalCheck(); err != nil {
		return "applied-private-cleanup-required", err
	}
	if err := cleanupInitPublications(ctx, store, pointer, plan, true); err != nil {
		return "applied-private-cleanup-required", err
	}
	return "applied", nil
}
