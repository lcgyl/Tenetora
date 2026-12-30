package claim

import (
	"context"
	"errors"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

// ValidateRepositoryImmutableSnapshot is only a terminal immutable-artifact
// fence inside a caller-owned locked journal transaction. The caller MUST
// first use ReadRepositoryEvidence for fresh source/authority, then match its
// Fence to this exact journal and recheck current source before publication.
// This does not reacquire claim/alignment/history locks, returns no proof and
// must never substitute for the fresh authority consumer.
func ValidateRepositoryImmutableSnapshot(ctx context.Context, store *safeio.Store, root, id, expected string, journal history.Snapshot) error {
	if !digest.MatchString(expected) {
		return errors.New("terminal claim evidence identity is invalid")
	}
	marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err != nil {
		return err
	}
	if err := stateformat.Validate(marker, store); err != nil {
		return err
	}
	body, sha, err := readRecord(store, id)
	if err != nil {
		return err
	}
	if body.Status != "passed" || body.CreatedAt.After(time.Now().UTC()) {
		return errors.New("terminal claim is not passed")
	}
	event, err := committedEvent(journal, body, sha)
	if err != nil {
		return err
	}
	if hash(marshal([]string{sha, body.SourceSnapshotSHA256, event.SHA256})) != expected {
		return errors.New("terminal immutable claim identity changed")
	}
	if _, err := readSnapshot(store, body); err != nil {
		return err
	}
	if body.Kind == "completion" {
		if _, err := validateCompletionAuthority(ctx, store, body, event, sha, journal, time.Now().UTC()); err != nil {
			return err
		}
	}
	if body.Assurance == "observed" {
		observed, err := verification.ReadObservedFactsSnapshot(ctx, store, root, body.Actor.OwnerID, body.ExecutionReceipt, journal)
		if err != nil || observed.ReceiptSHA256 != body.ReceiptSHA256 || observed.OriginSequence != body.OriginSequence || observed.OriginEventID != body.OriginEventID || observed.Body.CommandSHA256 != body.CommandSHA256 || observed.Source.Fingerprint != body.SourceFingerprint {
			return errors.New("terminal original claim execution changed")
		}
	}
	if err := laterFailures(ctx, store, journal, body, event.Body.Sequence); err != nil {
		return err
	}
	return validateSelectedExecutionLogs(ctx, store, body)
}
