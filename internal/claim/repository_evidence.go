package claim

import (
	"context"
	"errors"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/runlog"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

// RepositoryEvidence describes an existing, freshly checked Go record. It is
// neither a new proof nor a wider claim. All child consumers retain Scope;
// partial evidence must never be promoted to full child/project completion.
type RepositoryEvidence struct {
	CommandSHA256    string                 `json:"command_sha256"`
	RecordID         string                 `json:"claim_record_id"`
	Kind             string                 `json:"claim_kind"`
	Assurance        string                 `json:"execution_assurance"`
	RootSHA256       string                 `json:"project_sha256"`
	Scope            []string               `json:"verification_scope"`
	SourceSHA256     string                 `json:"source_fingerprint"`
	EvidenceSHA256   string                 `json:"claim_evidence_sha256"`
	Snapshot         source.ContentSnapshot `json:"-"`
	Fence            string                 `json:"-"`
	ExecutionLogs    runlog.Pair            `json:"-"`
	ExecutedAt       time.Time              `json:"-"`
	ClaimSequence    uint64                 `json:"-"`
	ExecutionReceipt string                 `json:"-"`
}

func ReadRepositoryEvidence(ctx context.Context, root, id, command string, requireObserved bool) (RepositoryEvidence, error) {
	return readRepositoryEvidence(ctx, root, id, command, requireObserved, false)
}

// ReadAggregateEvidence keeps aggregate's native confirmed-handoff precondition
// separate from ordinary registration and retains the original partial scope.
func ReadAggregateEvidence(ctx context.Context, root, id string) (RepositoryEvidence, error) {
	return readRepositoryEvidence(ctx, root, id, "", false, true)
}
func readRepositoryEvidence(ctx context.Context, root, id, command string, requireObserved, requireHandoff bool) (RepositoryEvidence, error) {
	value := RepositoryEvidence{}
	store, canonical, err := open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return value, err
	}
	defer release()
	body, bodySHA, err := readRecord(store, id)
	if err != nil {
		return value, err
	}
	if body.Status != "passed" || requireObserved && body.Assurance != "observed" {
		return value, errors.New("child evidence is not passed at the required execution assurance")
	}
	if requireHandoff && (body.Task.ID == "" || body.Task.HandoffSHA256 == "" || body.Task.Status != "confirmed" && body.Task.Status != "accepted-with-risks") {
		return value, errors.New("aggregate child requires a native confirmed or risk-accepted handoff")
	}
	request := CheckRequest{Actor: body.Actor, ID: body.ID, AlignmentID: body.Task.ID, Kind: body.Kind}
	if command != "" {
		if body.Assurance == "observed" {
			argv, err := verification.ParseCommand(command)
			if err != nil {
				return value, err
			}
			request.ExpectedArgv = argv
		} else {
			request.Command = command
		}
	}
	var captured source.ContentSnapshot
	result, err := checkLockedWithSource(ctx, store, canonical, request, time.Now().UTC(), nil, &captured)
	if err != nil || result.Status != "pass" || result.ClaimProof != id {
		return value, errors.New("child claim is unavailable, stale or superseded")
	}
	journal, err := history.ReadRetained(ctx, store)
	if err != nil {
		return value, err
	}
	event, err := committedEvent(journal, body, bodySHA)
	if err != nil {
		return value, err
	}
	if err := laterFailures(ctx, store, journal, body, event.Body.Sequence); err != nil {
		return value, err
	}
	if err := validateSelectedExecutionLogs(ctx, store, body); err != nil {
		return value, err
	}
	var logs runlog.Pair
	var executedAt time.Time
	if body.Assurance == "observed" {
		observed, err := verification.ReadObservedFactsSnapshot(ctx, store, canonical, body.Actor.OwnerID, body.ExecutionReceipt, journal)
		if err != nil {
			return value, err
		}
		logs, executedAt = observed.Body.Logs, observed.Body.FinishedAt
	}
	final, err := history.ReadRetained(ctx, store)
	if err != nil || GitHistoryFingerprint(final) != GitHistoryFingerprint(journal) {
		return value, errors.New("child claim history changed at final evidence boundary")
	}
	value = RepositoryEvidence{CommandSHA256: body.CommandSHA256, RecordID: id, Kind: body.Kind, Assurance: body.Assurance, RootSHA256: body.RootFingerprint, Scope: append([]string{}, body.Scope...), SourceSHA256: body.SourceFingerprint, EvidenceSHA256: hash(marshal([]string{bodySHA, body.SourceSnapshotSHA256, event.SHA256})), Snapshot: captured, Fence: GitHistoryFingerprint(final)}
	value.ExecutionLogs, value.ExecutedAt = logs, executedAt
	value.ClaimSequence, value.ExecutionReceipt = event.Body.Sequence, body.ExecutionReceipt
	return value, ctx.Err()
}

// ValidateRepositoryArtifacts is a terminal artifact/authority fence after a
// caller has checked fresh child source and the final Git subject. It performs
// no current-source/Git traversal, returns no proof, and must never replace
// ReadRepositoryEvidence in an authority-consuming caller.
func ValidateRepositoryArtifacts(ctx context.Context, root, id, expected string) error {
	if !digest.MatchString(expected) {
		return errors.New("child evidence fingerprint is invalid")
	}
	store, canonical, err := open(root)
	if err != nil {
		return err
	}
	defer store.Close()
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return err
	}
	defer release()
	validateMarker := func() error {
		raw, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
		if err != nil {
			return err
		}
		return stateformat.Validate(raw, store)
	}
	if err := validateMarker(); err != nil {
		return err
	}
	body, bodySHA, err := readRecord(store, id)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if body.Status != "passed" || body.CreatedAt.After(now) {
		return errors.New("child evidence is not a passed record")
	}
	journal, err := history.ReadRetained(ctx, store)
	if err != nil {
		return err
	}
	event, err := committedEvent(journal, body, bodySHA)
	if err != nil {
		return err
	}
	if hash(marshal([]string{bodySHA, body.SourceSnapshotSHA256, event.SHA256})) != expected {
		return errors.New("child immutable evidence identity changed")
	}
	if body.Kind == "completion" {
		if _, err := validateCompletionAuthority(ctx, store, body, event, bodySHA, journal, now); err != nil {
			return err
		}
	} else {
		current, err := alignment.BindClaim(ctx, store, body.Task.ID, body.Actor, body.Task.AttemptID, now)
		if err != nil || !body.Task.SameAuthority(current) {
			return errors.New("child task authority changed")
		}
	}
	if _, err := readSnapshot(store, body); err != nil {
		return err
	}
	if body.Assurance == "observed" {
		original, err := verification.ReadObservedFactsSnapshot(ctx, store, canonical, body.Actor.OwnerID, body.ExecutionReceipt, journal)
		if err != nil || original.ReceiptSHA256 != body.ReceiptSHA256 || original.OriginSequence != body.OriginSequence || original.OriginEventID != body.OriginEventID || original.Body.CommandSHA256 != body.CommandSHA256 || original.Source.Fingerprint != body.SourceFingerprint {
			return errors.New("child original execution artifacts changed")
		}
	}
	if err := laterFailures(ctx, store, journal, body, event.Body.Sequence); err != nil {
		return err
	}
	if err := validateSelectedExecutionLogs(ctx, store, body); err != nil {
		return err
	}
	final, err := history.ReadRetained(ctx, store)
	if err != nil || GitHistoryFingerprint(final) != GitHistoryFingerprint(journal) {
		return errors.New("child artifact history changed at terminal boundary")
	}
	if err := validateMarker(); err != nil {
		return err
	}
	return ctx.Err()
}
