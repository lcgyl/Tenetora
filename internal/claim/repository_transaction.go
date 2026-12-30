package claim

import (
	"context"
	"errors"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/history"
)

// WithRepositoryEvidenceAuthority is the shared claims->alignment->history
// transaction boundary for already freshly consumed repository evidence.
// callback must append through a checked journal transaction and invoke its
// validator at actual candidate time. It must not call public lock-acquiring
// claim/alignment readers while these outer locks are held.
func WithRepositoryEvidenceAuthority(ctx context.Context, root string, evidence []RepositoryEvidence, callback func(func(history.Snapshot, time.Time) error) error) error {
	if len(evidence) == 0 || len(evidence) > 128 || callback == nil {
		return errors.New("repository evidence transaction is invalid")
	}
	store, _, err := open(root)
	if err != nil {
		return err
	}
	defer store.Close()
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return err
	}
	defer release()
	requests := []alignment.ClaimBindingRequest{}
	seen := map[string]bool{}
	for _, value := range evidence {
		if seen[value.RecordID] {
			continue
		}
		seen[value.RecordID] = true
		if value.RootSHA256 != store.Fingerprint() || !digest.MatchString(value.EvidenceSHA256) || value.Fence == "" {
			return errors.New("repository evidence transaction has another root or invalid identity")
		}
		body, _, err := readRecord(store, value.RecordID)
		if err != nil {
			return err
		}
		if body.Kind != "completion" {
			requests = append(requests, alignment.ClaimBindingRequest{ID: body.Task.ID, Attempt: body.Task.AttemptID, Actor: body.Actor, Expected: body.Task})
		}
	}
	return alignment.WithClaimBindings(ctx, store, requests, func(validate alignment.ClaimBindingValidator) error {
		return callback(func(journal history.Snapshot, now time.Time) error {
			for _, value := range evidence {
				if GitHistoryFingerprint(journal) != value.Fence {
					return errors.New("repository evidence history changed at candidate time")
				}
			}
			return validate(journal, now)
		})
	})
}
