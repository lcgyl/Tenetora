package claim

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/evidence"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
	"github.com/lcgyl/tenetora/internal/verification"
)

type CheckRequest struct {
	Actor               alignment.Identity
	ID, AlignmentID     string
	AttemptID           string
	ExpectedReceipt     string
	Kind, Command       string
	Provider, Model     string
	Scope, ExpectedArgv []string
}

var errUncommitted = errors.New("claim artifact has no exact committed journal event")

func open(root string) (*safeio.Store, string, error) {
	canonical, err := filepath.Abs(root)
	if err != nil {
		return nil, "", err
	}
	canonical, err = filepath.EvalSymlinks(canonical)
	if err != nil {
		return nil, "", err
	}
	store, err := safeio.Open(canonical)
	if err != nil {
		return nil, "", err
	}
	if kind, err := store.EntryKind(".tenetora"); err != nil || !kind.IsDir() {
		store.Close()
		return nil, "", errors.New("claim project governance is missing or unsafe")
	}
	return store, canonical, nil
}

func readRecord(store *safeio.Store, id string) (Body, string, error) {
	target, err := path(id, "claim.json")
	if err != nil {
		return Body{}, "", err
	}
	raw, err := store.ReadFile(target, strictjson.MaxBytes)
	if err != nil {
		return Body{}, "", err
	}
	body, digest, err := decode(raw)
	if err == nil && (body.ID != id || body.RootFingerprint != store.Fingerprint()) {
		err = errors.New("claim belongs to another root or record locator")
	}
	return body, digest, err
}

func readSnapshot(store *safeio.Store, body Body) (source.ContentSnapshot, error) {
	if !body.SourcePresent {
		return source.ContentSnapshot{}, errors.New("claim did not capture source content")
	}
	target, _ := path(body.ID, "source.json")
	raw, err := store.ReadFile(target, strictjson.MaxBytes)
	if err != nil {
		return source.ContentSnapshot{}, err
	}
	if hash(raw) != body.SourceSnapshotSHA256 {
		return source.ContentSnapshot{}, errors.New("claim source artifact bytes changed")
	}
	value, err := source.DecodeContent(raw)
	if err != nil {
		return source.ContentSnapshot{}, err
	}
	if value.ProjectSHA256 != store.Fingerprint() || value.Fingerprint != body.SourceFingerprint || string(marshal(value.Scope)) != string(marshal(body.Scope)) {
		return source.ContentSnapshot{}, errors.New("claim source artifact has a different root, digest or scope")
	}
	return value, nil
}

func committedEvent(journal history.Snapshot, body Body, bodyHash string) (history.Event, error) {
	var found history.Event
	for _, event := range journal.Events {
		if event.Body.Kind != eventKind {
			continue
		}
		meta, err := decodeMetadata(event.Body.Data)
		if err != nil {
			return history.Event{}, err
		}
		if meta.ID != body.ID {
			continue
		}
		if found.Body.Sequence != 0 || meta.SHA256 != bodyHash || event.Body.OwnerID != body.Actor.OwnerID || event.Body.SessionID != body.Actor.HostSessionID {
			return history.Event{}, errors.New("claim commit is conflicting or bound to another identity")
		}
		found = event
	}
	if found.Body.Sequence == 0 {
		return history.Event{}, errUncommitted
	}
	return found, nil
}

func decodeMetadata(raw []byte) (metadata, error) {
	var value metadata
	if err := strictjson.DecodeFields(raw, &value, "claim_id", "claim_sha256"); err != nil {
		return value, err
	}
	if !recordID.MatchString(value.ID) || !digest.MatchString(value.SHA256) {
		return value, errors.New("invalid claim journal metadata")
	}
	return value, nil
}

// Claim operations own their domain lock, then briefly acquire verification,
// alignment, or history locks. Never call them while holding the history lock.
func Publish(ctx context.Context, root string, request Request, now time.Time) (Result, error) {
	return publish(ctx, root, request, now, nil)
}

func publish(ctx context.Context, root string, request Request, now time.Time, afterArtifacts func() error) (Result, error) {
	return publishWithAppender(ctx, root, request, now, afterArtifacts, history.Append)
}

func publishWithAppender(ctx context.Context, root string, request Request, now time.Time, afterArtifacts func() error, appendEvent func(context.Context, *safeio.Store, string, string, string, json.RawMessage) (history.Event, error)) (Result, error) {
	return publishWithHooks(ctx, root, request, now, publicationHooks{AfterArtifacts: afterArtifacts, Append: appendEvent})
}

type publicationHooks struct {
	AfterArtifacts func() error
	Append         func(context.Context, *safeio.Store, string, string, string, json.RawMessage) (history.Event, error)
	AfterCandidate func() error
	BeforeCommit   func() error
	AfterReceipt   func() error
}

func publishWithHooks(ctx context.Context, root string, request Request, now time.Time, hooks publicationHooks) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if err := alignment.ValidateClaimIdentity(request.Actor); err != nil {
		return Result{}, err
	}
	for _, metadata := range []*string{&request.Provider, &request.Model} {
		if strings.TrimSpace(*metadata) == "" {
			*metadata = ""
			continue
		}
		clean, err := textpolicy.Safe(*metadata, 4096)
		if err != nil {
			return Result{}, errors.New("claim execution metadata is unsafe")
		}
		*metadata = clean
	}
	if request.Kind == "" {
		request.Kind = "partial-verification"
		if request.Resume {
			request.Kind = "completion"
		}
		if request.Status == "failed" {
			request.Kind = "failed"
		}
		if request.Status == "blocked" || request.Status == "skipped" {
			request.Kind = "blocked"
		}
	}
	if request.Resume && request.Status == "" {
		request.Status = "passed"
	}
	if request.ExecutionReceipt != "" && request.Status == "" {
		request.Status = "passed"
	}
	if !validKind(request.Kind, request.Status) || now.IsZero() {
		return Result{}, errors.New("claim kind/result mismatch")
	}
	scope, err := source.NormalizeContentScope(request.Scope)
	if err != nil {
		return Result{}, err
	}
	if request.Kind == "completion" && len(scope) != 0 {
		return Result{}, errors.New("completion must verify the entire project")
	}
	if !request.Resume && (request.ExecutionReceipt != "" && request.Command != "" || request.ExecutionReceipt == "" && request.ExpectedArgv != nil) {
		return Result{}, errors.New("observed commands use structured verification arguments; declarations use exact command text")
	}
	command := ""
	if request.ExecutionReceipt == "" && !request.Resume {
		command, err = commandIdentity(request.Command)
		if err != nil {
			return Result{}, err
		}
	}
	store, canonical, err := open(root)
	if err != nil {
		return Result{}, err
	}
	defer store.Close()
	// Verify namespace ownership before creating even a domain lock. Marker
	// publication itself is exclusive and supports concurrent first writers.
	if err := stateformat.Ensure(store); err != nil {
		return Result{}, err
	}
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return Result{}, err
	}
	defer release()
	if request.Resume {
		return resumeCompletionLocked(ctx, store, canonical, request, now, hooks)
	}
	task, attemptMetadata, err := alignment.BindClaimWithExecutionMetadata(ctx, store, request.AlignmentID, request.Actor, request.AttemptID, now)
	if err != nil {
		return Result{}, err
	}
	if request.Provider == "" {
		request.Provider = attemptMetadata.Provider
	}
	if request.Model == "" {
		request.Model = attemptMetadata.Model
	}
	journal, err := history.ReadRetained(ctx, store)
	if err != nil {
		return Result{}, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Result{}, err
	}
	body := Body{ID: "gclaim-" + hex.EncodeToString(nonce[:]), RootFingerprint: store.Fingerprint(), Actor: request.Actor, Kind: request.Kind, Status: request.Status,
		CommandKind: "text", CommandSHA256: command, CommandLength: len(request.Command), Scope: scope, Task: task, Assurance: "declaration", CreatedAt: now, Provider: request.Provider, Model: request.Model}
	var captured source.ContentSnapshot
	if request.ExecutionReceipt != "" {
		observed, err := verificationOrigin(ctx, store, canonical, request, journal)
		if err != nil {
			return Result{}, err
		}
		captured = observed.Source
		body.CommandKind, body.CommandSHA256, body.CommandLength = "argv", observed.Body.CommandSHA256, 0
		body.Assurance, body.RunID, body.ExecutionReceipt = "observed", observed.Body.RunID, request.ExecutionReceipt
		body.ReceiptSHA256, body.OriginEventID, body.OriginSequence = observed.ReceiptSHA256, observed.OriginEventID, observed.OriginSequence
		body.Scope = append([]string{}, captured.Scope...)
	} else {
		captured, err = source.CaptureWorktree(canonical, scope, nil)
		if err != nil && request.Status == "passed" {
			return Result{}, err
		}
	}
	var sourceRaw []byte
	if captured.Format != "" {
		sourceRaw, err = source.EncodeContent(captured)
		if err != nil {
			return Result{}, err
		}
		body.SourcePresent, body.SourceFingerprint, body.SourceSnapshotSHA256 = true, captured.Fingerprint, hash(sourceRaw)
	}
	raw, bodyHash, err := encode(body)
	if err != nil {
		return Result{}, err
	}
	if body.Kind == "completion" {
		if pending, event, sha, ok := matchingPending(ctx, store, journal, body); ok {
			return completePreparedLocked(ctx, store, canonical, pending, event, sha, now, hooks)
		}
	}
	result := resultFor(body, 0)
	result.ClaimProof, result.ArtifactCommitted, result.RecordCommitted, result.CommitState = "", false, false, "uncommitted"
	if body.SourcePresent {
		target, _ := path(body.ID, "source.json")
		if err := store.PublishNew(target, sourceRaw); err != nil {
			return result, err
		}
	}
	target, _ := path(body.ID, "claim.json")
	if err := store.PublishNew(target, raw); err != nil {
		return result, err
	}
	result.ArtifactCommitted = true
	if hooks.AfterArtifacts != nil {
		if err := hooks.AfterArtifacts(); err != nil {
			return result, err
		}
	}
	meta := marshal(metadata{ID: body.ID, SHA256: bodyHash})
	appendEvent := hooks.Append
	if appendEvent == nil {
		appendEvent = history.Append
	}
	event, appendErr := appendEvent(ctx, store, body.Actor.OwnerID, body.Actor.HostSessionID, eventKind, meta)
	if appendErr != nil {
		// Append may have committed authority before its derived-view write
		// failed. Preserve this exact ID and inspect the validated raw snapshot.
		retained, readErr := history.ReadRetained(ctx, store)
		if readErr == nil || errors.Is(readErr, history.ErrView) {
			if committed, err := committedEvent(retained, body, bodyHash); err == nil {
				result.RecordCommitted, result.CommitState, result.Sequence = true, "committed", committed.Body.Sequence
			} else if !errors.Is(err, errUncommitted) {
				result.CommitState = "unknown"
			}
		} else {
			result.CommitState = "unknown"
		}
		result.Status = "error"
		return result, appendErr
	}
	result = resultFor(body, event.Body.Sequence)
	if body.Kind == "completion" {
		return completePreparedLocked(ctx, store, canonical, body, event, bodyHash, now, hooks)
	}
	if body.Status == "passed" {
		if _, err := checkLocked(ctx, store, canonical, CheckRequest{Actor: body.Actor, ID: body.ID, AlignmentID: body.Task.ID, Kind: body.Kind}, now); err != nil {
			result.Status, result.ClaimProof = "error", ""
			return result, err
		}
	}
	return result, nil
}

func Check(ctx context.Context, root string, request CheckRequest, now time.Time) (Result, error) {
	if err := alignment.ValidateClaimIdentity(request.Actor); err != nil {
		return Result{}, err
	}
	if legacyRecordID.MatchString(request.ID) {
		return Result{}, evidence.ErrLegacy
	}
	if request.ID != "" {
		if _, err := path(request.ID, "claim.json"); err != nil {
			return Result{}, err
		}
	}
	store, canonical, err := open(root)
	if err != nil {
		return Result{}, err
	}
	defer store.Close()
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return Result{}, err
	}
	defer release()
	return checkLocked(ctx, store, canonical, request, now)
}

func checkLocked(ctx context.Context, store *safeio.Store, root string, request CheckRequest, now time.Time) (Result, error) {
	return checkLockedWithCheckpoint(ctx, store, root, request, now, nil)
}

func checkLockedWithCheckpoint(ctx context.Context, store *safeio.Store, root string, request CheckRequest, now time.Time, beforeFinalJournal func() error) (Result, error) {
	return checkLockedWithSource(ctx, store, root, request, now, beforeFinalJournal, nil)
}

func checkLockedWithSource(ctx context.Context, store *safeio.Store, root string, request CheckRequest, now time.Time, beforeFinalJournal func() error, verified *source.ContentSnapshot) (Result, error) {
	if request.Kind == "" {
		request.Kind = "partial-verification"
	}
	if now.IsZero() || request.Kind != "partial-verification" && request.Kind != "completion" {
		return Result{}, errors.New("only partial or completion claim proof lookup is supported")
	}
	if request.Kind == "completion" && request.Scope != nil {
		scopes, err := source.NormalizeContentScope(request.Scope)
		if err != nil || len(scopes) != 0 {
			return Result{}, errors.New("completion proof lookup must cover the whole project")
		}
	}
	marker, err := store.ReadFile(stateformat.Directory+"/format.json", strictjson.MaxBytes)
	if err != nil || stateformat.Validate(marker, store) != nil {
		return Result{}, errors.New("claim root marker is invalid")
	}
	journal, err := history.ReadRetained(ctx, store)
	if err != nil {
		return Result{}, err
	}
	var expected *verification.Observed
	if request.ExpectedReceipt != "" {
		observed, err := verificationOriginSnapshot(ctx, store, root, Request{Actor: request.Actor, ExecutionReceipt: request.ExpectedReceipt, Scope: request.Scope, ExpectedArgv: request.ExpectedArgv}, journal)
		if err != nil {
			return Result{}, err
		}
		if request.Kind == "completion" && len(observed.Source.Scope) != 0 {
			return Result{}, errors.New("completion proof lookup must cover the whole project")
		}
		// As in the original receipt-constrained lookup, an omitted scope is
		// the authenticated run's scope, never an unconstrained claim search.
		request.Scope = append([]string{}, observed.Source.Scope...)
		expected = &observed
	}
	id := request.ID
	if id == "" {
		id, err = latestID(store, journal, request)
		if err != nil {
			return Result{}, err
		}
	}
	body, bodyHash, err := readRecord(store, id)
	if err != nil {
		return Result{}, err
	}
	if body.Actor != request.Actor || body.Task.ID != request.AlignmentID || body.Kind != request.Kind || body.Status != "passed" || body.CreatedAt.After(now) {
		return Result{}, errors.New("claim kind, actor, task or clock does not match the requested proof")
	}
	if request.Provider != "" && request.Provider != body.Provider || request.Model != "" && request.Model != body.Model {
		return Result{}, errors.New("claim execution metadata does not match the requested record")
	}
	if request.AttemptID != "" && request.AttemptID != body.Task.AttemptID {
		return Result{}, errors.New("claim does not match the requested execution attempt")
	}
	if expected != nil && (body.Assurance != "observed" || body.ExecutionReceipt != request.ExpectedReceipt || body.RunID != expected.Body.RunID || body.ReceiptSHA256 != expected.ReceiptSHA256 || body.OriginEventID != expected.OriginEventID || body.OriginSequence != expected.OriginSequence) {
		return Result{}, errors.New("claim is bound to a different observed execution")
	}
	event, err := committedEvent(journal, body, bodyHash)
	if err != nil {
		return Result{}, err
	}
	if err := expectedCommand(body, request.Command, request.ExpectedArgv); err != nil {
		return Result{}, err
	}
	if request.Scope != nil {
		scopes, err := source.NormalizeContentScope(request.Scope)
		if err != nil || !scopeCovers(body.Scope, scopes) {
			return Result{}, errors.New("claim does not cover the requested verification scope")
		}
	}
	if body.Kind == "completion" {
		if _, err := validateCompletionAuthority(ctx, store, body, event, bodyHash, journal, now); err != nil {
			return Result{}, err
		}
	} else {
		currentTask, err := alignment.BindClaim(ctx, store, body.Task.ID, request.Actor, body.Task.AttemptID, now)
		if err != nil || !body.Task.SameAuthority(currentTask) {
			return Result{}, errors.New("claim task binding changed or is unavailable")
		}
	}
	captured, err := readSnapshot(store, body)
	if err != nil {
		return Result{}, err
	}
	current, err := source.CaptureWorktreeContext(ctx, root, body.Scope, captured.KnownPaths())
	if err != nil || current.Fingerprint != body.SourceFingerprint {
		return Result{}, errors.New("claim source content changed or is unavailable")
	}
	if body.Assurance == "observed" {
		observed, err := verificationOrigin(ctx, store, root, Request{Actor: body.Actor, ExecutionReceipt: body.ExecutionReceipt, Scope: body.Scope}, journal)
		if err != nil || observed.OriginSequence != body.OriginSequence || observed.OriginEventID != body.OriginEventID || observed.ReceiptSHA256 != body.ReceiptSHA256 || observed.Body.CommandSHA256 != body.CommandSHA256 {
			return Result{}, errors.New("observed claim origin changed or is superseded")
		}
	}
	if beforeFinalJournal != nil {
		if err := beforeFinalJournal(); err != nil {
			return Result{}, err
		}
	}
	// Source, task and observed reads can take time. Re-read authority at the
	// final boundary so a failure committed during those reads is not missed.
	if body.Kind != "completion" {
		currentTask, err := alignment.BindClaim(ctx, store, body.Task.ID, request.Actor, body.Task.AttemptID, now)
		if err != nil || !body.Task.SameAuthority(currentTask) {
			return Result{}, errors.New("claim task changed during proof lookup")
		}
	}
	finalJournal, err := history.ReadRetained(ctx, store)
	if err != nil {
		return Result{}, err
	}
	if _, err := committedEvent(finalJournal, body, bodyHash); err != nil {
		return Result{}, err
	}
	if body.Kind == "completion" {
		if _, err := validateCompletionAuthority(ctx, store, body, event, bodyHash, finalJournal, now); err != nil {
			return Result{}, err
		}
	}
	if err := laterFailures(ctx, store, finalJournal, body, event.Body.Sequence); err != nil {
		return Result{}, err
	}
	if err := validateSelectedExecutionLogs(ctx, store, body); err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if verified != nil {
		*verified = captured
	}
	if body.Kind == "completion" {
		return completedResult(body, event, nil), nil
	}
	return resultFor(body, event.Body.Sequence), nil
}

func expectedCommand(body Body, command string, argv []string) error {
	if command != "" {
		value, err := commandIdentity(command)
		if err != nil || body.CommandKind != "text" || body.CommandSHA256 != value {
			return errors.New("claim does not cover the exact expected command text")
		}
	}
	if argv != nil {
		value, err := evidence.CommandDigest(argv)
		if err != nil || body.CommandKind != "argv" || body.CommandSHA256 != value {
			return errors.New("claim does not cover the exact expected argument vector")
		}
	}
	return nil
}

// No implicit artifact enumeration: every selectable claim originates in an
// exact retained journal event. Uncommitted files are never candidates.
func latestID(store *safeio.Store, journal history.Snapshot, request CheckRequest) (string, error) {
	var scopes []string
	var err error
	if request.Scope != nil {
		scopes, err = source.NormalizeContentScope(request.Scope)
		if err != nil {
			return "", err
		}
	}
	for index := len(journal.Events) - 1; index >= 0; index-- {
		event := journal.Events[index]
		if event.Body.Kind != eventKind || event.Body.OwnerID != request.Actor.OwnerID || event.Body.SessionID != request.Actor.HostSessionID {
			continue
		}
		meta, err := decodeMetadata(event.Body.Data)
		if err != nil {
			return "", err
		}
		body, sha, err := readRecord(store, meta.ID)
		if err != nil || sha != meta.SHA256 {
			return "", errors.New("retained claim artifact is missing or changed")
		}
		if body.Actor != request.Actor || body.Task.ID != request.AlignmentID || request.AttemptID != "" && body.Task.AttemptID != request.AttemptID {
			continue
		}
		if request.Scope != nil && !scopeCovers(body.Scope, scopes) && (body.Status == "passed" || !scopeIntersects(body.Scope, scopes)) {
			continue
		}
		return body.ID, nil
	}
	return "", errors.New("no committed Go claim matches this actor, task and scope")
}
