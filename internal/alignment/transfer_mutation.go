package alignment

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io/fs"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/completion"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type transferInput struct {
	path    string
	raw     []byte
	version *safeio.InputVersion
}

func selectTransferInput(ctx context.Context, store *safeio.Store, path string) (transferInput, error) {
	raw, version, err := store.SelectInput(ctx, path, strictjson.MaxBytes, safeio.InputPrivateState)
	return transferInput{path, raw, version}, err
}
func (in transferInput) close() {
	if in.version != nil {
		in.version.Close()
	}
}
func (in transferInput) check(ctx context.Context, store *safeio.Store) error {
	return in.version.Check(ctx, store, in.path)
}
func (in transferInput) replace(ctx context.Context, store *safeio.Store, raw []byte, check func(context.Context) error) error {
	facts, err := in.version.Facts()
	if err != nil {
		return err
	}
	return store.ReplaceInputChecked(ctx, in.path, facts.SHA256, facts.Mode.Perm(), in.version, raw, 0600, strictjson.MaxBytes, check)
}

type transferSource struct {
	session Session
	handoff Handoff
	inputs  []transferInput
}

func (s transferSource) close() {
	for _, in := range s.inputs {
		in.close()
	}
}
func (s transferSource) check(ctx context.Context, store *safeio.Store) error {
	for _, in := range s.inputs {
		if err := in.check(ctx, store); err != nil {
			return err
		}
	}
	return ctx.Err()
}
func selectTransferMarker(ctx context.Context, store *safeio.Store) (transferInput, error) {
	input, err := selectTransferInput(ctx, store, stateformat.Path)
	if err != nil {
		return input, err
	}
	if err := stateformat.Validate(input.raw, store); err != nil {
		input.close()
		return transferInput{}, err
	}
	return input, nil
}
func selectTransferSource(ctx context.Context, store *safeio.Store, id string) (result transferSource, returned error) {
	defer func() {
		if returned != nil {
			result.close()
		}
	}()
	marker, err := selectTransferMarker(ctx, store)
	if err != nil {
		return result, err
	}
	result.inputs = append(result.inputs, marker)
	target, err := path(id)
	if err != nil {
		return result, err
	}
	input, err := selectTransferInput(ctx, store, target)
	if err != nil {
		return result, err
	}
	result.inputs = append(result.inputs, input)
	value, err := decode(input.raw, store.Fingerprint(), id)
	if err != nil {
		return result, err
	}
	value, err = projectCompletion(ctx, store, value)
	if err != nil {
		return result, err
	}
	if !confirmed(value.Status) {
		return result, errors.New("source task has no committed Go handoff")
	}
	target, err = handoffPath(value.HandoffSHA256)
	if err != nil {
		return result, err
	}
	input, err = selectTransferInput(ctx, store, target)
	if err != nil {
		return result, err
	}
	result.inputs = append(result.inputs, input)
	handoff, err := decodeHandoff(input.raw, store.Fingerprint(), id, value.HandoffSHA256)
	if err != nil {
		return result, err
	}
	if !bindingOf(handoff).matches(value) {
		return result, errors.New("selected source handoff differs from the current task binding")
	}
	result.session = value
	result.handoff = handoff
	return result, nil
}
func checkTransferSource(r transferRecord, s transferSource) error {
	if s.session.ID != r.SourceSessionID || s.session.Identity.OwnerID != r.SourceOwnerID || s.session.GoalFingerprint != r.GoalFingerprint || s.session.HandoffSHA256 != r.SourceHandoffSHA256 || s.handoff.Frozen.Revision != r.SourceHandoffRevision {
		return errors.New("source handoff owner, goal or immutable revision changed")
	}
	return nil
}
func transferMutationLock(ctx context.Context, store *safeio.Store, now time.Time) (func(), error) {
	if store == nil || now.IsZero() {
		return nil, errors.New("transfer requires a project and observed current time")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := requireProject(store); err != nil {
		return nil, err
	}
	if _, err := store.EntryKind(Directory); err != nil {
		return nil, err
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return nil, err
	}
	if err := transferMarker(store); err != nil {
		release()
		return nil, err
	}
	if err := recoverPublications(ctx, store); err != nil {
		release()
		return nil, err
	}
	return func() { release() }, nil
}
func RequestTransfer(ctx context.Context, store *safeio.Store, input TransferRequest, now time.Time) (TransferIssue, error) {
	return requestTransfer(ctx, store, input, now, nil)
}
func requestTransfer(ctx context.Context, store *safeio.Store, input TransferRequest, now time.Time, beforePublish func() error) (TransferIssue, error) {
	if !safeOpaque(input.SourceSessionID, idPattern.Compiled()) || !safeOpaque(input.SourceOwnerID, ownerPattern.Compiled()) || !safeOpaque(input.TargetOwnerID, ownerPattern.Compiled()) || !safeOpaque(input.TargetContinuityID, ownerPattern.Compiled()) || !digestPattern.MatchString(input.GoalFingerprint) || input.TTLDays < 1 || input.TTLDays > 30 {
		return TransferIssue{}, errors.New("valid source, target, goal and TTL between 1 and 30 days are required")
	}
	release, err := transferMutationLock(ctx, store, now)
	if err != nil {
		return TransferIssue{}, err
	}
	defer release()
	records, err := transferRecords(ctx, store)
	if err != nil {
		return TransferIssue{}, err
	}
	if len(records) >= transferLimit {
		return TransferIssue{}, errors.New("transfer storage bound reached; existing records preserved")
	}
	source, err := selectTransferSource(ctx, store, input.SourceSessionID)
	if err != nil {
		return TransferIssue{}, err
	}
	defer source.close()
	if source.session.Identity.OwnerID != input.SourceOwnerID || source.session.GoalFingerprint != input.GoalFingerprint {
		return TransferIssue{}, errors.New("source owner or goal fingerprint does not match the selected handoff")
	}
	if now.Before(source.session.UpdatedAt) {
		return TransferIssue{}, errors.New("transfer time precedes the selected source")
	}
	var idNonce [16]byte
	var tokenNonce [32]byte
	if _, err := rand.Read(idNonce[:]); err != nil {
		return TransferIssue{}, err
	}
	if _, err := rand.Read(tokenNonce[:]); err != nil {
		return TransferIssue{}, err
	}
	token := "gtr1_" + base64.RawURLEncoding.EncodeToString(tokenNonce[:])
	r := transferRecord{ID: "gtransfer-" + hex.EncodeToString(idNonce[:]), Root: store.Fingerprint(), SourceSessionID: input.SourceSessionID, SourceOwnerID: input.SourceOwnerID, TargetOwnerID: input.TargetOwnerID, TargetContinuityID: input.TargetContinuityID, GoalFingerprint: input.GoalFingerprint, SourceHandoffSHA256: source.session.HandoffSHA256, SourceHandoffRevision: source.handoff.Frozen.Revision, TokenDigest: transferTokenDigest(token), Status: "pending", CreatedAt: now, ExpiresAt: now.Add(time.Duration(input.TTLDays) * 24 * time.Hour)}
	raw, err := encodeTransfer(r)
	if err != nil {
		return TransferIssue{}, err
	}
	target, _ := transferPath(r.ID)
	if beforePublish != nil {
		if err := beforePublish(); err != nil {
			return TransferIssue{}, err
		}
	}
	result := TransferIssue{Summary: transferSummary(r, now), Token: token}
	err = store.PublishModeCheckedContext(ctx, target, raw, 0600, func(checkCtx context.Context) error { return source.check(checkCtx, store) })
	if err != nil {
		if publicationCommitted(err) {
			result.OperationCommitted = true
			return result, err
		}
		return TransferIssue{}, err
	}
	result.OperationCommitted = true
	return result, nil
}
func transferTargetAvailable(ctx context.Context, store *safeio.Store, records []transferRecord, r transferRecord, now time.Time, allowReserved bool) error {
	for _, other := range records {
		if other.ID != r.ID && other.Status == "accepting" && other.TargetOwnerID == r.TargetOwnerID && other.TargetContinuityID == r.TargetContinuityID {
			return errors.New("target conversation has an unfinished transfer decision")
		}
	}
	entries, err := store.ReadDir(Directory + "/sessions")
	if err != nil {
		return err
	}
	if len(entries) > 192 || (!allowReserved && len(entries) >= 192) {
		return errors.New("alignment storage bound reached; existing tasks preserved")
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if transientWrite.MatchString(entry.Name()) && entry.Type().IsRegular() {
			continue
		}
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") {
			return errors.New("unknown or redirected alignment resource")
		}
		value, err := readContext(ctx, store, strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			return err
		}
		if value.ID == transferTargetID(r.ID) {
			if allowReserved {
				continue
			}
			return errors.New("the reserved transfer target ID already exists")
		}
		status, actionable := value.EffectiveStatus(now)
		if value.Identity.OwnerID == r.TargetOwnerID && value.Identity.ContinuityID == r.TargetContinuityID && (active(status) || actionable) {
			return errors.New("target conversation already has an active or actionable alignment session")
		}
	}
	if _, exists, err := completion.Read(store, transferTargetID(r.ID)); err != nil {
		return err
	} else if exists {
		return errors.New("the reserved target task was already completed")
	}
	return nil
}
func transferCandidate(r transferRecord, source transferSource, base uint64) (Session, []byte, error) {
	identity := Identity{OwnerID: r.TargetOwnerID, ConversationID: r.TargetContinuityID, ContinuityID: r.TargetContinuityID, Tool: source.handoff.Frozen.Identity.Tool}
	value, err := newSession(transferTargetID(r.ID), r.Root, source.handoff.Frozen.Goal, source.handoff.Frozen.RiskLevel, identity, source.handoff.Frozen.Fields, r.AcceptedAt)
	if err != nil {
		return Session{}, nil, err
	}
	value.BaseCurrentRevision = base
	value, err = Advance(value, identity, Mutation{Action: "await-confirmation"}, r.AcceptedAt)
	if err != nil {
		return Session{}, nil, err
	}
	if value.GoalFingerprint != r.GoalFingerprint {
		return Session{}, nil, errors.New("source goal fingerprint differs from copied target context")
	}
	raw, err := encode(value)
	return value, raw, err
}

type transferAcceptHooks struct{ beforeDecision, afterDecision, afterSession, beforeFinal func() error }

func AcceptTransfer(ctx context.Context, store *safeio.Store, input TransferAccept, now time.Time) (TransferOutcome, error) {
	return acceptTransfer(ctx, store, input, now, transferAcceptHooks{})
}
func acceptTransfer(ctx context.Context, store *safeio.Store, input TransferAccept, now time.Time, hooks transferAcceptHooks) (TransferOutcome, error) {
	target, err := transferPath(input.RequestID)
	if err != nil {
		return TransferOutcome{}, err
	}
	if !safeOpaque(input.TargetOwnerID, ownerPattern.Compiled()) || !safeOpaque(input.TargetContinuityID, ownerPattern.Compiled()) || (input.GoalFingerprint != "" && !digestPattern.MatchString(input.GoalFingerprint)) || !transferTokenPattern.MatchString(input.Token) {
		return TransferOutcome{}, errors.New("valid Go transfer token and explicit target identity are required")
	}
	release, err := transferMutationLock(ctx, store, now)
	if err != nil {
		return transferKnownDecision(ctx, store, input.RequestID, now), err
	}
	defer release()
	selected, err := selectTransferInput(ctx, store, target)
	if err != nil {
		return TransferOutcome{}, err
	}
	defer selected.close()
	r, err := decodeTransfer(selected.raw, store.Fingerprint(), input.RequestID)
	if err != nil {
		return TransferOutcome{}, err
	}
	result := TransferOutcome{Summary: transferSummary(r, now)}
	if r.TargetOwnerID != input.TargetOwnerID || r.TargetContinuityID != input.TargetContinuityID || (input.GoalFingerprint != "" && input.GoalFingerprint != r.GoalFingerprint) || subtle.ConstantTimeCompare([]byte(transferTokenDigest(input.Token)), []byte(r.TokenDigest)) != 1 {
		return result, errors.New("transfer target, goal or token does not match")
	}
	if r.Status != "pending" {
		result.OperationCommitted = r.Status == "accepting" || r.Status == "accepted"
		result.RecoveryRequired = r.Status == "accepting"
		return result, errors.New("transfer is no longer pending; inspect its existing decision")
	}
	if now.Before(r.CreatedAt) || !now.Before(r.ExpiresAt) {
		return result, errors.New("transfer expired or current time precedes its creation")
	}
	source, err := selectTransferSource(ctx, store, r.SourceSessionID)
	if err != nil {
		return result, err
	}
	defer source.close()
	if err := checkTransferSource(r, source); err != nil {
		return result, err
	}
	records, err := transferRecords(ctx, store)
	if err != nil {
		return result, err
	}
	if err := transferTargetAvailable(ctx, store, records, r, now, false); err != nil {
		return result, err
	}
	current, err := readCurrentContext(ctx, store)
	if err != nil {
		return result, err
	}
	r.AcceptedAt = now
	r.AcceptedSessionID = transferTargetID(r.ID)
	r.Status = "accepting"
	_, candidate, err := transferCandidate(r, source, current.Revision)
	if err != nil {
		return result, err
	}
	r.Candidate = candidate
	raw, err := encodeTransfer(r)
	if err != nil {
		return result, err
	}
	if hooks.beforeDecision != nil {
		if err := hooks.beforeDecision(); err != nil {
			return result, err
		}
	}
	authorize := func(checkCtx context.Context) error {
		if err := source.check(checkCtx, store); err != nil {
			return err
		}
		return transferTargetAvailable(checkCtx, store, records, r, now, false)
	}
	err = selected.replace(ctx, store, raw, authorize)
	if err != nil && !publicationCommitted(err) {
		return result, err
	}
	result = TransferOutcome{Summary: transferSummary(r, now), OperationCommitted: true, RecoveryRequired: true}
	if err != nil {
		return result, err
	}
	if hooks.afterDecision != nil {
		if err := hooks.afterDecision(); err != nil {
			return result, err
		}
	}
	return finishTransferAccept(ctx, store, r, now, hooks)
}
func RevokeTransfer(ctx context.Context, store *safeio.Store, input TransferRevoke, now time.Time) (TransferOutcome, error) {
	return revokeTransfer(ctx, store, input, now, nil)
}
func revokeTransfer(ctx context.Context, store *safeio.Store, input TransferRevoke, now time.Time, beforePublish func() error) (TransferOutcome, error) {
	target, err := transferPath(input.RequestID)
	if err != nil {
		return TransferOutcome{}, err
	}
	if !safeOpaque(input.SourceOwnerID, ownerPattern.Compiled()) {
		return TransferOutcome{}, errors.New("valid revoking owner identity is required")
	}
	release, err := transferMutationLock(ctx, store, now)
	if err != nil {
		return TransferOutcome{}, err
	}
	defer release()
	marker, err := selectTransferMarker(ctx, store)
	if err != nil {
		return TransferOutcome{}, err
	}
	defer marker.close()
	selected, err := selectTransferInput(ctx, store, target)
	if err != nil {
		return TransferOutcome{}, err
	}
	defer selected.close()
	r, err := decodeTransfer(selected.raw, store.Fingerprint(), input.RequestID)
	if err != nil {
		return TransferOutcome{}, err
	}
	result := TransferOutcome{Summary: transferSummary(r, now)}
	if input.SourceOwnerID != r.SourceOwnerID && input.SourceOwnerID != r.TargetOwnerID {
		return result, errors.New("revoking owner is not an endpoint of this transfer")
	}
	if r.Status != "pending" {
		return result, errors.New("only a pending transfer can be revoked")
	}
	if now.Before(r.CreatedAt) {
		return result, errors.New("revocation time precedes transfer creation")
	}
	r.Status = "revoked"
	r.RevokedAt = now
	raw, err := encodeTransfer(r)
	if err != nil {
		return result, err
	}
	if beforePublish != nil {
		if err := beforePublish(); err != nil {
			return result, err
		}
	}
	err = selected.replace(ctx, store, raw, func(checkCtx context.Context) error { return marker.check(checkCtx, store) })
	if err != nil && !publicationCommitted(err) {
		return result, err
	}
	return TransferOutcome{Summary: transferSummary(r, now), OperationCommitted: true}, err
}

// finishTransferAccept uses one deterministic target name. An interrupted
// committed decision can only finish that same projection, never create a new
// task or replace a target that somebody else changed.
func finishTransferAccept(ctx context.Context, store *safeio.Store, r transferRecord, now time.Time, hooks transferAcceptHooks) (TransferOutcome, error) {
	result := TransferOutcome{Summary: transferSummary(r, now), OperationCommitted: true, RecoveryRequired: true}
	// Retain the actual accepting decision before deriving or projecting anything.
	// Recovery must not manufacture a target from a stale directory-list copy.
	requestPath, _ := transferPath(r.ID)
	selected, err := selectTransferInput(ctx, store, requestPath)
	if err != nil {
		return result, err
	}
	defer selected.close()
	encoded, err := encodeTransfer(r)
	if err != nil || !bytes.Equal(selected.raw, encoded) || r.Status != "accepting" {
		return result, errors.New("committed transfer decision changed; existing data preserved")
	}
	source, err := selectTransferSource(ctx, store, r.SourceSessionID)
	if err != nil {
		return result, err
	}
	defer source.close()
	if err := checkTransferSource(r, source); err != nil {
		return result, err
	}
	saved, err := decode(r.Candidate, store.Fingerprint(), r.AcceptedSessionID)
	if err != nil {
		return result, err
	}
	value, expected, err := transferCandidate(r, source, saved.BaseCurrentRevision)
	if err != nil || !bytes.Equal(expected, r.Candidate) {
		return result, errors.New("frozen transfer candidate does not match its selected source")
	}
	checkInputs := func(checkCtx context.Context) error {
		if err := selected.check(checkCtx, store); err != nil {
			return err
		}
		return source.check(checkCtx, store)
	}
	target, _ := path(r.AcceptedSessionID)
	existing, readErr := selectTransferInput(ctx, store, target)
	records, recordsErr := transferRecords(ctx, store)
	if recordsErr != nil {
		existing.close()
		return result, recordsErr
	}
	if err := transferTargetAvailable(ctx, store, records, r, now, readErr == nil); err != nil {
		existing.close()
		return result, err
	}
	if readErr == nil {
		if !bytes.Equal(existing.raw, r.Candidate) {
			existing.close()
			return result, errors.New("reserved transfer target was changed; existing data preserved")
		}
	} else if errors.Is(readErr, fs.ErrNotExist) {
		if _, exists, err := completion.Read(store, r.AcceptedSessionID); err != nil {
			return result, err
		} else if exists {
			return result, errors.New("reserved target task has a completed authority projection")
		}
		err = store.PublishModeCheckedContext(ctx, target, r.Candidate, 0600, checkInputs)
		if err != nil {
			if publicationCommitted(err) {
				result.Session = &value
			}
			return result, err
		}
		existing, err = selectTransferInput(ctx, store, target)
		if err != nil {
			result.Session = &value
			return result, err
		}
		if !bytes.Equal(existing.raw, r.Candidate) {
			existing.close()
			result.Session = &value
			return result, errors.New("reserved target changed after its committed publication")
		}
	} else {
		return result, readErr
	}
	defer existing.close()
	result.Session = &value
	if hooks.afterSession != nil {
		if err := hooks.afterSession(); err != nil {
			return result, err
		}
	}
	if hooks.beforeFinal != nil {
		if err := hooks.beforeFinal(); err != nil {
			return result, err
		}
	}
	r.Status = "accepted"
	r.Candidate = nil
	raw, err := encodeTransfer(r)
	if err != nil {
		return result, err
	}
	err = selected.replace(ctx, store, raw, func(checkCtx context.Context) error {
		if err := source.check(checkCtx, store); err != nil {
			return err
		}
		return existing.check(checkCtx, store)
	})
	if err != nil && !publicationCommitted(err) {
		return result, err
	}
	result.Summary = transferSummary(r, now)
	result.RecoveryRequired = false
	return result, err
}

func transferKnownDecision(ctx context.Context, store *safeio.Store, id string, now time.Time) TransferOutcome {
	// A failed recovery can follow an already durable accept decision. Diagnose
	// only an actually selected private record. Cancellation never grants an
	// unbounded background read merely to turn an unknown result into a boolean.
	target, err := transferPath(id)
	if err != nil || store == nil {
		return TransferOutcome{CommitmentUnknown: true, RecoveryRequired: true}
	}
	selected, err := selectTransferInput(ctx, store, target)
	if err != nil {
		return TransferOutcome{CommitmentUnknown: true, RecoveryRequired: true}
	}
	defer selected.close()
	r, err := decodeTransfer(selected.raw, store.Fingerprint(), id)
	if err != nil {
		return TransferOutcome{CommitmentUnknown: true, RecoveryRequired: true}
	}
	if err := selected.check(ctx, store); err != nil {
		return TransferOutcome{CommitmentUnknown: true, RecoveryRequired: true}
	}
	summary := transferSummary(r, now)
	return TransferOutcome{Summary: summary, OperationCommitted: summary.Status == "accepted" || summary.Status == "accepting", RecoveryRequired: true}
}
