package control

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"regexp"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/statepublication"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

const Format = "tenetora-go-control-v9"
const Path = stateformat.Directory + "/control.json"
const lockPath = stateformat.Directory + "/.control.lock"

type Record struct {
	RootFingerprint string        `json:"root_fingerprint"`
	Revision        uint64        `json:"revision"`
	Actor           Identity      `json:"actor"`
	UpdatedAt       time.Time     `json:"updated_at"`
	Operation       string        `json:"operation"`
	Loop            Loop          `json:"loop"`
	Dispatches      []Dispatch    `json:"dispatches"`
	Review          ReviewCycle   `json:"review_cycle"`
	Debts           []ReviewDebt  `json:"review_debts"`
	Reports         []OwnedReport `json:"reports"`
}

func defaultRecord(store *safeio.Store) Record {
	return Record{RootFingerprint: store.Fingerprint(), Loop: DefaultLoop(), Dispatches: []Dispatch{}, Review: defaultReview(), Debts: []ReviewDebt{}, Reports: []OwnedReport{}}
}

func decodeLoop(raw []byte) (Loop, error) {
	var value Loop
	if err := strictjson.DecodeFields(raw, &value, "identity", "status", "current_goal", "exit_criteria", "latest_step", "latest_verification", "next_loop_prompt", "last_blocker", "same_blocker_count", "updated_at", "policy", "notes", "alignment", "transitions"); err != nil {
		return value, err
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(raw, &fields)
	if err := strictjson.DecodeFields(fields["identity"], &value.Identity, "session_id", "owner_id", "conversation_id", "conversation_continuity_id", "tool"); err != nil {
		return value, err
	}
	if err := strictjson.DecodeFields(fields["policy"], &value.Policy, "auto_trigger", "background_execution", "approval_boundaries", "stop_conditions"); err != nil {
		return value, err
	}
	if err := strictjson.DecodeFields(fields["alignment"], &value.Alignment, "alignment_id", "goal_fingerprint", "handoff_sha256", "accepted_risks", "alignment_proof"); err != nil {
		return value, err
	}
	var transitions []json.RawMessage
	json.Unmarshal(fields["transitions"], &transitions)
	for i, raw := range transitions {
		if err := strictjson.DecodeFields(raw, &value.Transitions[i], "at", "from", "to", "goal_sha256"); err != nil {
			return value, err
		}
	}
	return value, ValidateLoop(value)
}

func validateRecord(value Record, store *safeio.Store) error {
	if value.RootFingerprint != store.Fingerprint() || value.Revision == 0 || value.Revision > 1_000_000 || value.UpdatedAt.IsZero() || !validIdentity(value.Actor, true) || !oneOf(value.Operation, "loop-update", "dispatch-start", "dispatch-finish", "review-start", "review-result", "fix-start", "review-rebind", "observe-start", "observe-stop", "report-maintenance") {
		return errors.New("control state root, revision or owner is invalid")
	}
	if err := ValidateLoop(value.Loop); err != nil {
		return err
	}
	if value.Loop.UpdatedAt.After(value.UpdatedAt) || value.Dispatches == nil || len(value.Dispatches) > 50 {
		return errors.New("invalid control time/dispatch collection")
	}
	seen := map[string]bool{}
	observations := map[string]bool{}
	for _, dispatch := range value.Dispatches {
		if err := validateDispatch(dispatch); err != nil {
			return err
		}
		if seen[dispatch.ID] || dispatch.StartedAt.After(value.UpdatedAt) || dispatch.CompletedAt.After(value.UpdatedAt) || dispatch.Observation.UpdatedAt.After(value.UpdatedAt) || (dispatch.Observation.ID != "" && observations[dispatch.Observation.ID]) {
			return errors.New("duplicate dispatch or future timestamp")
		}
		seen[dispatch.ID] = true
		if dispatch.Observation.ID != "" {
			observations[dispatch.Observation.ID] = true
		}
	}
	if err := validateDebts(value); err != nil {
		return err
	}
	if err := validateReports(value); err != nil {
		return err
	}
	return validateReview(value)
}

func load(ctx context.Context, store *safeio.Store) (Record, error) {
	return loadWithDigest(ctx, store, nil)
}

func loadWithDigest(ctx context.Context, store *safeio.Store, snapshotDigest *string) (Record, error) {
	return loadWithJournal(ctx, store, snapshotDigest, nil)
}

func loadWithJournal(ctx context.Context, store *safeio.Store, snapshotDigest *string, retained *history.Snapshot) (Record, error) {
	var snapshot *history.Snapshot
	if retained != nil && retained.Status != "" {
		snapshot = retained
	}
	loaded, err := statepublication.LoadLocked(ctx, store, controlPublicationConfig(), snapshot)
	if err != nil {
		return Record{}, err
	}
	return decodeLoadedControl(ctx, store, loaded, snapshotDigest, retained)
}
func loadControlQuery(ctx context.Context, store *safeio.Store, snapshotDigest *string, retained *history.Snapshot) (Record, error) {
	loaded, err := statepublication.Read(ctx, store, controlPublicationConfig())
	if err != nil {
		return Record{}, err
	}
	return decodeLoadedControl(ctx, store, loaded, snapshotDigest, retained)
}
func decodeLoadedControl(ctx context.Context, store *safeio.Store, loaded statepublication.Loaded, snapshotDigest *string, retained *history.Snapshot) (Record, error) {
	if retained != nil {
		*retained = loaded.Journal
	}
	if !loaded.Present {
		if marker, e := store.ReadFile(stateformat.Path, strictjson.MaxBytes); e == nil {
			if e = stateformat.Validate(marker, store); e != nil {
				return Record{}, e
			}
		} else if !errors.Is(e, fs.ErrNotExist) {
			return Record{}, e
		}
		return defaultRecord(store), nil
	}
	raw := loaded.Raw

	marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err != nil {
		return Record{}, err
	}
	if err := stateformat.Validate(marker, store); err != nil {
		return Record{}, err
	}
	var envelope struct {
		Format  string          `json:"format"`
		Body    json.RawMessage `json:"body"`
		SHA256  string          `json:"sha256"`
		EventID string          `json:"event_id"`
	}
	if err := strictjson.DecodeFields(raw, &envelope, "format", "body", "sha256", "event_id"); err != nil {
		return Record{}, err
	}
	if envelope.Format != Format || envelope.SHA256 != bytesDigest(envelope.Body) || !regexp.MustCompile(`^evtg-[0-9a-f]{32}$`).MatchString(envelope.EventID) {
		return Record{}, errors.New("Go control format, bytes or event binding is invalid; Python state/proofs are not adopted")
	}
	var value struct {
		RootFingerprint string            `json:"root_fingerprint"`
		Revision        uint64            `json:"revision"`
		Actor           json.RawMessage   `json:"actor"`
		UpdatedAt       time.Time         `json:"updated_at"`
		Operation       string            `json:"operation"`
		Loop            json.RawMessage   `json:"loop"`
		Dispatches      []json.RawMessage `json:"dispatches"`
		Review          json.RawMessage   `json:"review_cycle"`
		Debts           []json.RawMessage `json:"review_debts"`
		Reports         []json.RawMessage `json:"reports"`
	}
	if err := strictjson.DecodeFields(envelope.Body, &value, "root_fingerprint", "revision", "actor", "updated_at", "operation", "loop", "dispatches", "review_cycle", "review_debts", "reports"); err != nil {
		return Record{}, err
	}
	loop, err := decodeLoop(value.Loop)
	if err != nil {
		return Record{}, err
	}
	review, err := decodeReview(value.Review)
	if err != nil {
		return Record{}, err
	}
	var actor Identity
	if err := strictjson.DecodeFields(value.Actor, &actor, "session_id", "owner_id", "conversation_id", "conversation_continuity_id", "tool"); err != nil {
		return Record{}, err
	}
	record := Record{RootFingerprint: value.RootFingerprint, Revision: value.Revision, Actor: actor, UpdatedAt: value.UpdatedAt, Operation: value.Operation, Loop: loop, Dispatches: []Dispatch{}, Review: review, Debts: []ReviewDebt{}, Reports: []OwnedReport{}}
	for _, raw := range value.Reports {
		entry, err := decodeOwnedReport(raw)
		if err != nil {
			return Record{}, err
		}
		record.Reports = append(record.Reports, entry)
	}
	for _, raw := range value.Debts {
		debt, err := decodeDebt(raw)
		if err != nil {
			return Record{}, err
		}
		record.Debts = append(record.Debts, debt)
	}
	for _, raw := range value.Dispatches {
		dispatch, err := decodeDispatch(raw)
		if err != nil {
			return Record{}, err
		}
		record.Dispatches = append(record.Dispatches, dispatch)
	}
	if err := validateRecord(record, store); err != nil {
		return Record{}, err
	}
	journal := loaded.Journal
	for _, event := range journal.Events {
		if event.Body.EventID != envelope.EventID {
			continue
		}
		var data struct {
			StateSHA256 string            `json:"state_sha256"`
			Revision    uint64            `json:"revision"`
			Operation   string            `json:"operation"`
			Dispatches  []json.RawMessage `json:"dispatch_events"`
			Reports     []json.RawMessage `json:"report_events"`
			IntentSHA   string            `json:"publication_intent_sha256"`
		}
		if err := strictjson.DecodeFields(event.Body.Data, &data, "state_sha256", "revision", "operation", "dispatch_events", "report_events", "publication_intent_sha256"); err != nil {
			return Record{}, err
		}
		if event.Body.Kind != "control-state-candidate-v8" || event.Body.OwnerID != actor.OwnerID || event.Body.SessionID != actor.SessionID || data.StateSHA256 != envelope.SHA256 || data.Revision != record.Revision || data.Operation != record.Operation {
			return Record{}, errors.New("control state does not match its journal candidate")
		}
		if len(data.Dispatches) > 1 {
			return Record{}, errors.New("control candidate contains multiple dispatch transitions")
		}
		if len(data.Reports) > 1 {
			return Record{}, errors.New("control candidate contains multiple report transitions")
		}
		for _, raw := range data.Reports {
			entry, err := decodeOwnedReport(raw)
			if err != nil {
				return Record{}, err
			}
			index := reportIndex(record, entry.DispatchID)
			if index < 0 || string(mustJSON(record.Reports[index])) != string(mustJSON(entry)) {
				return Record{}, errors.New("report event differs from committed owner registry")
			}
		}
		for _, raw := range data.Dispatches {
			compact, err := decodeCompact(raw)
			if err != nil {
				return Record{}, err
			}
			index := dispatchIndex(record, compact.ID)
			if index < 0 || string(mustJSON(compactDispatch(record.Dispatches[index]))) != string(mustJSON(compact)) {
				return Record{}, errors.New("dispatch event does not match its committed control record")
			}
		}
		if snapshotDigest != nil {
			*snapshotDigest = bytesDigest(raw)
		}
		return record, nil
	}
	return Record{}, errors.New("control state has no matching retained Go journal candidate")
}

type View struct {
	Status                string       `json:"status"`
	Revision              uint64       `json:"revision"`
	IdentityMatch         string       `json:"identity_match"`
	SessionRebindRequired bool         `json:"session_rebind_required"`
	IgnoredTerminalState  bool         `json:"ignored_terminal_state"`
	LegacyStateIgnored    bool         `json:"legacy_state_ignored"`
	StopRequired          bool         `json:"stop_required"`
	Loop                  *Loop        `json:"loop,omitempty"`
	AlignmentBindingValid bool         `json:"alignment_binding_valid"`
	AlignmentProofValid   bool         `json:"alignment_proof_valid"`
	AuthorizationEligible bool         `json:"authorization_eligible"`
	Limitations           []string     `json:"limitations"`
	Review                *ReviewCycle `json:"review_cycle,omitempty"`
}

func Read(ctx context.Context, store *safeio.Store, actor Identity, now time.Time) (View, error) {
	return readView(ctx, store, actor, now, nil)
}

// ReadWithInputSHA returns the raw state digest from the SAME authoritative
// read that produced the view. The empty digest means the native control file
// is absent; it is not a proof or operation authorization.
func ReadWithInputSHA(ctx context.Context, store *safeio.Store, actor Identity, now time.Time) (View, string, error) {
	var inputSHA string
	view, err := readView(ctx, store, actor, now, &inputSHA)
	return view, inputSHA, err
}

func readView(ctx context.Context, store *safeio.Store, actor Identity, now time.Time, inputSHA *string) (View, error) {
	if err := ctx.Err(); err != nil {
		return View{}, err
	}
	if !validIdentity(actor, false) {
		return View{}, errors.New("loop query identity is malformed")
	}
	record, err := loadControlQuery(ctx, store, inputSHA, nil)
	if err != nil {
		return View{}, err
	}
	view := View{Status: record.Loop.Status, Revision: record.Revision, IdentityMatch: MatchKind(record.Loop.Identity, actor), AuthorizationEligible: false, Limitations: []string{"control-metadata-only; no execution or dispatch", "alignment-proof-does-not-authorize-operations"}}
	if record.Review.Status == "idle" || exactReviewActor(record.Review.Identity, actor) {
		view.Review = &record.Review
	}
	if _, err := store.EntryKind(".tenetora/state/loop-state.json"); !errors.Is(err, fs.ErrNotExist) {
		view.LegacyStateIgnored = true
	}
	if record.Revision == 0 || record.Loop.Identity.OwnerID == "" {
		value := DefaultLoop()
		view.Loop = &value
		return view, nil
	}
	if view.IdentityMatch == "" {
		if terminal(record.Loop.Status) {
			value := DefaultLoop()
			view.Status = "idle"
			view.IgnoredTerminalState = true
			view.Loop = &value
		} else {
			view.Status = "conflict"
		}
		return view, nil
	}
	view.SessionRebindRequired = view.IdentityMatch == "conversation-continuity"
	view.Loop = &record.Loop
	view.StopRequired = record.Loop.SameBlockerCount >= 2
	if record.Loop.Alignment.ID != "" {
		_, err := alignmentForLoop(ctx, store, record.Loop, record.Loop.Alignment.ID, record.Loop.Alignment.HandoffSHA256, now)
		view.AlignmentBindingValid = err == nil && !view.SessionRebindRequired && actor.Tool == record.Loop.Identity.Tool
		if view.AlignmentBindingValid && actor == record.Loop.Identity && record.Loop.Alignment.Proof != "" {
			view.AlignmentProofValid = validateLoopProof(ctx, store, record.Loop, record.Loop.Alignment.Proof, now) == nil
		}
	}
	return view, nil
}

func validateLoopProof(ctx context.Context, store *safeio.Store, loop Loop, proof string, now time.Time) error {
	binding, err := alignment.ValidateGuardProof(ctx, store, alignment.GuardRequest{ID: loop.Alignment.ID, Goal: loop.Goal, RiskLevel: "high", Actor: alignment.Identity{OwnerID: loop.Identity.OwnerID, HostSessionID: loop.Identity.SessionID, ConversationID: loop.Identity.ConversationID, ContinuityID: loop.Identity.ContinuityID, Tool: loop.Identity.Tool}, AcceptanceCriteria: loop.ExitCriteria}, proof, now)
	if err != nil {
		return err
	}
	if binding.GoalFingerprint != loop.Alignment.GoalFingerprint || binding.HandoffSHA256 != loop.Alignment.HandoffSHA256 {
		return errors.New("loop proof does not match its stored handoff binding")
	}
	return nil
}

func alignmentForLoop(ctx context.Context, store *safeio.Store, loop Loop, id, digest string, now time.Time) (AlignmentBinding, error) {
	if !textpolicy.Opaque(id, sessionPattern.Compiled()) || !digestPattern.MatchString(digest) {
		return AlignmentBinding{}, errors.New("both Go alignment ID and handoff SHA are required")
	}
	value, err := alignment.Load(ctx, store, id)
	if err != nil {
		return AlignmentBinding{}, err
	}
	alignmentContinuity := value.Identity.ContinuityID
	if alignmentContinuity == "" {
		alignmentContinuity = value.Identity.ConversationID
	}
	if value.Identity.OwnerID != loop.Identity.OwnerID || (loop.Identity.ConversationID != "" && value.Identity.ConversationID != loop.Identity.ConversationID) || (continuity(loop.Identity) != "" && continuity(loop.Identity) != alignmentContinuity) || (loop.Identity.Tool != "unknown" && value.Identity.Tool != loop.Identity.Tool) {
		return AlignmentBinding{}, errors.New("loop alignment owner, continuity or tool mismatch")
	}
	if alignment.EffectiveLifecycle(value, now) != "open" || value.HandoffSHA256 != digest || value.Goal != loop.Goal {
		return AlignmentBinding{}, errors.New("Go alignment is stale, closed or belongs to another loop goal")
	}
	if criteriaDigest(value.Fields["acceptance_criteria"]) != criteriaDigest(loop.ExitCriteria) {
		return AlignmentBinding{}, errors.New("loop exit criteria do not match the confirmed alignment")
	}
	handoff, err := alignment.HandoffForOwner(ctx, store, id, loop.Identity.OwnerID)
	if err != nil {
		return AlignmentBinding{}, err
	}
	risks := append([]string{}, value.Fields["accepted_risks"]...)
	if handoff.Confirmation.AcceptedRisk != "" {
		risks = append(risks, handoff.Confirmation.AcceptedRisk)
	}
	return AlignmentBinding{ID: id, GoalFingerprint: value.GoalFingerprint, HandoffSHA256: digest, AcceptedRisks: risks}, nil
}

func Write(ctx context.Context, store *safeio.Store, actor Identity, expectedRevision uint64, change LoopChange, now time.Time) (Record, error) {
	return write(ctx, store, actor, expectedRevision, change, now, nil)
}

func write(ctx context.Context, store *safeio.Store, actor Identity, expectedRevision uint64, change LoopChange, now time.Time, afterEvent func() error) (Record, error) {
	if !validIdentity(actor, true) {
		return Record{}, errors.New("loop writes require session and owner identities")
	}
	kind, err := store.EntryKind(".tenetora")
	if err != nil || !kind.IsDir() {
		return Record{}, errors.New("project governance is missing or unsafe")
	}
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return Record{}, err
	}
	defer release()
	if err := statepublication.Recover(ctx, store, controlPublicationConfig()); err != nil {
		return Record{}, err
	}
	var previousDigest string
	current, err := loadWithDigest(ctx, store, &previousDigest)
	if err != nil {
		return Record{}, err
	}
	if expectedRevision != 0 && expectedRevision != current.Revision {
		return Record{}, errors.New("control revision changed; reload current owner state")
	}
	reviewActive := oneOf(current.Review.Status, "reviewing", "fixing", "needs-fix", "awaiting-review")
	if reviewActive && !exactReviewActor(current.Review.Identity, actor) && MatchKind(current.Review.Identity, actor) != "conversation-continuity" {
		return Record{}, errors.New("active review belongs to another conversation")
	}
	// Only review results update the blocker budget within a live cycle. A
	// normal progress note must not clear or replace a review's stop condition.
	if reviewActive && !change.Reset && (change.ClearBlocker || change.Blocker != nil) {
		return Record{}, errors.New("active review owns the blocker budget; record a review result or explicitly reset the loop")
	}
	next, invalidated, err := Advance(current.Loop, actor, change, now)
	if err != nil {
		return Record{}, err
	}
	if change.AlignmentID != "" || change.HandoffSHA256 != "" || change.AlignmentProof != "" {
		id, sha := change.AlignmentID, change.HandoffSHA256
		if change.AlignmentProof != "" && id == "" {
			id = next.Alignment.ID
		}
		if len(next.ExitCriteria) == 0 {
			candidate, err := alignment.Load(ctx, store, id)
			if err != nil {
				return Record{}, err
			}
			next.ExitCriteria = append([]string{}, candidate.Fields["acceptance_criteria"]...)
		}
		if change.AlignmentProof != "" {
			approved, err := alignment.ValidateGuardProof(ctx, store, alignment.GuardRequest{ID: id, Goal: next.Goal, RiskLevel: "high", Actor: alignment.Identity{OwnerID: actor.OwnerID, HostSessionID: actor.SessionID, ConversationID: actor.ConversationID, ContinuityID: actor.ContinuityID, Tool: actor.Tool}, AcceptanceCriteria: next.ExitCriteria}, change.AlignmentProof, now)
			if err != nil {
				return Record{}, err
			}
			if sha != "" && sha != approved.HandoffSHA256 {
				return Record{}, errors.New("explicit loop handoff differs from the proof")
			}
			sha = approved.HandoffSHA256
		}
		binding, err := alignmentForLoop(ctx, store, next, id, sha, now)
		if err != nil {
			return Record{}, err
		}
		binding.Proof = change.AlignmentProof
		next.Alignment = binding
	}
	previousActive := current.Review.ActiveDispatchID
	previousLoop := current.Loop
	current.Loop = next
	events := []Dispatch{}
	if invalidated {
		requestLoopReportArchives(&current, previousLoop, actor, now)
		if err := invalidateReview(&current, now); err != nil {
			return Record{}, err
		}
		if index := dispatchIndex(current, previousActive); index >= 0 && current.Dispatches[index].Status == "unavailable" && current.Dispatches[index].CompletedAt == now {
			events = append(events, current.Dispatches[index])
		}
	}
	checkpoint := afterEvent
	if change.AlignmentProof != "" {
		checkpoint = func() error {
			if afterEvent != nil {
				if err := afterEvent(); err != nil {
					return err
				}
			}
			return validateLoopProof(ctx, store, current.Loop, current.Loop.Alignment.Proof, now)
		}
	}
	return commit(ctx, store, current, previousDigest, actor, "loop-update", now, checkpoint, events...)
}

func requireControlProject(store *safeio.Store) error {
	kind, err := store.EntryKind(".tenetora")
	if err != nil || !kind.IsDir() {
		return errors.New("project governance is missing or unsafe")
	}
	return nil
}

func commit(ctx context.Context, store *safeio.Store, current Record, previousDigest string, actor Identity, operation string, now time.Time, afterEvent func() error, dispatches ...Dispatch) (Record, error) {
	return commitControl(ctx, store, current, previousDigest, actor, operation, now, afterEvent, dispatches, nil, nil)
}

func commitControl(ctx context.Context, store *safeio.Store, current Record, previousDigest string, actor Identity, operation string, now time.Time, afterEvent func() error, dispatches []Dispatch, reportEvents []OwnedReport, publishedDigest *string) (Record, error) {
	if !validIdentity(actor, true) || now.IsZero() || (!current.UpdatedAt.IsZero() && now.Before(current.UpdatedAt)) {
		return Record{}, errors.New("control actor or update time is invalid")
	}
	priorRevision := current.Revision
	record := current
	record.RootFingerprint = store.Fingerprint()
	record.Revision++
	record.Actor = actor
	record.UpdatedAt = now
	record.Operation = operation
	if err := validateRecord(record, store); err != nil {
		return Record{}, err
	}
	body, err := json.Marshal(record)
	if err != nil || len(body) > strictjson.MaxBytes-1024 {
		return Record{}, errors.New("control state exceeds supported bound")
	}
	if err := stateformat.Ensure(store); err != nil {
		return Record{}, err
	}
	compact := []CompactDispatch{}
	for _, value := range dispatches {
		compact = append(compact, compactDispatch(value))
	}
	if reportEvents == nil {
		reportEvents = []OwnedReport{}
	}
	prior, err := statepublication.LoadLocked(ctx, store, controlPublicationConfig(), nil)
	if err != nil || prior.Revision != priorRevision || prior.Present != (priorRevision > 0) || prior.Present && bytesDigest(prior.Raw) != previousDigest {
		return Record{}, errors.Join(err, statepublication.ErrConflict)
	}
	result, err := statepublication.Commit(ctx, store, controlPublicationConfig(), prior, actor.OwnerID, actor.SessionID, func(uint64) (statepublication.Draft, error) {
		data, _ := json.Marshal(map[string]any{"state_sha256": bytesDigest(body), "revision": record.Revision, "operation": operation, "dispatch_events": compact, "report_events": reportEvents})
		return statepublication.Draft{Body: body, Metadata: data}, nil
	}, nil, afterEvent)
	if result.Publication.Committed {
		if publishedDigest != nil {
			*publishedDigest = bytesDigest(result.Raw)
		}
		return record, err
	}
	if err != nil {
		return Record{}, err
	}
	return Record{}, statepublication.ErrConflict
}

func controlPublicationConfig() statepublication.Config {
	value, _ := statepublication.ConfigForDomain("control")
	return value
}
func controlCommitted(err error) bool {
	result, ok := statepublication.ResultFromError(err)
	return ok && result.Publication.Committed
}
func lockControlMutation(ctx context.Context, store *safeio.Store) (func() error, error) {
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return nil, err
	}
	if err = statepublication.Recover(ctx, store, controlPublicationConfig()); err != nil {
		release()
		return nil, err
	}
	return release, nil
}
