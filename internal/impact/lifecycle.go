package impact

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/statepublication"
)

// Each mutation captures an optimistic revision, then rechecks it under the
// domain lock. Long Git/content observations cannot overwrite another task.
func sameVersion(ctx context.Context, store *safeio.Store, revision uint64, digest string) error {
	current, raw, err := load(ctx, store)
	if err != nil {
		return err
	}
	if current.Revision != revision || raw != digest {
		return errors.New("impact state changed concurrently; reload status")
	}
	return nil
}
func sameVersionRead(ctx context.Context, store *safeio.Store, revision uint64, digest string) error {
	current, actual, err := readState(ctx, store)
	if err != nil {
		return err
	}
	if current.Revision != revision || actual != digest {
		return errors.New("impact state changed during operation")
	}
	return nil
}

func sameRepository(ctx context.Context, root, selected string, expected source.ImpactRepository) error {
	current, err := source.CaptureImpactRepository(ctx, root, selected)
	if err != nil {
		return err
	}
	if current.ProjectSHA256 != expected.ProjectSHA256 || current.TargetSHA256 != expected.TargetSHA256 || current.Repo != expected.Repo || current.Head != expected.Head || !slices.Equal(current.Dirty, expected.Dirty) {
		return errors.New("impact repository changed during observation")
	}
	return nil
}
func Start(ctx context.Context, root string, request StartRequest, now time.Time) (Result, error) {
	if err := validClock(now); err != nil {
		return result(), err
	}
	if request.ExpectedID != "" && !request.Replace {
		return fail("impact-replace-required", "Expected preflight requires explicit replace.", "conflict"), nil
	}
	store, err := open(root)
	if err != nil {
		return result(), err
	}
	defer store.Close()
	current, digest, loadErr := loadForMutation(ctx, store)
	if _, priorRecovery := statepublication.RecoveryResultFromError(loadErr); priorRecovery {
		return result(), loadErr
	}
	recovery := loadErr != nil
	if recovery && !request.Replace {
		return fail("impact-state-invalid", "Inspect or explicitly replace invalid native impact state.", "invalid"), nil
	}
	revision := current.Revision
	if recovery {
		release, lockErr := beginMutation(ctx, store)
		if lockErr != nil {
			return result(), lockErr
		}
		revision, digest, err = recoveryCursor(ctx, store)
		release()
		if err != nil {
			return result(), err
		}
	}
	if !recovery && current.Lifecycle == "active" {
		if !request.Replace {
			return fail("impact-active", "Complete, cancel or explicitly replace the active preflight.", "active"), nil
		}
		if request.ExpectedID == "" || request.ExpectedID != current.ID {
			return fail("impact-replace-conflict", "Reload status and match the active preflight ID.", "conflict"), nil
		}
	}
	record := Record{Root: store.Fingerprint(), Revision: revision + 1, Lifecycle: "active", Kind: request.Kind, ReferenceCount: request.ReferenceCount, BaselineStatus: request.BaselineStatus, StartedAt: now.UTC(), UpdatedAt: now.UTC(), Observed: []string{}}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return result(), err
	}
	record.ID = "gimpact-" + hex.EncodeToString(nonce[:])
	record.Summary, err = cleanText(request.Summary, true)
	if err != nil {
		return result(), err
	}
	record.Tools, err = cleanList(request.Tools)
	if err != nil {
		return result(), err
	}
	record.Symbols, err = cleanList(request.Symbols)
	if err != nil {
		return result(), err
	}
	record.Scopes, err = cleanList(request.Scopes)
	if err != nil {
		return result(), err
	}
	record.Affected, err = paths(request.Affected, 200)
	if err != nil {
		return result(), err
	}
	record.BaselineCommand, err = cleanText(request.BaselineCommand, false)
	if err != nil {
		return result(), err
	}
	record.BaselineReason, err = cleanText(request.BaselineReason, false)
	if err != nil {
		return result(), err
	}
	repo, err := source.CaptureImpactRepository(ctx, root, request.GitPath)
	if err != nil {
		return result(), err
	}
	record.Repo, record.Target, record.Head, record.BaselineDirty = repo.Repo, repo.TargetSHA256, repo.Head, repo.Dirty
	if err := validate(record, store.Fingerprint()); err != nil {
		return result(), err
	}
	release, err := beginMutation(ctx, store)
	if err != nil {
		return result(), err
	}
	defer release()
	if recovery {
		finalRevision, finalDigest, err := recoveryCursor(ctx, store)
		if err != nil {
			return result(), err
		}
		if finalRevision != revision || finalDigest != digest {
			return result(), errors.New("impact recovery changed concurrently")
		}
	} else if err := sameVersion(ctx, store, revision, digest); err != nil {
		return result(), err
	}
	if err := sameRepository(ctx, root, request.GitPath, repo); err != nil {
		return result(), err
	}
	if err := publish(ctx, store, record, digest, "start", recovery, func() error { return sameRepository(ctx, root, request.GitPath, repo) }, nil); err != nil {
		return publicationFailure(err), err
	}
	return output(record), nil
}
func Complete(ctx context.Context, root string, request CompleteRequest, now time.Time) (Result, error) {
	return complete(ctx, root, request, now, nil)
}
func complete(ctx context.Context, root string, request CompleteRequest, now time.Time, beforeFinal func()) (Result, error) {
	return completeWithHooks(ctx, root, request, now, beforeFinal, nil)
}
func completeWithHooks(ctx context.Context, root string, request CompleteRequest, now time.Time, beforeFinal, beforeJournal func()) (Result, error) {
	if err := validClock(now); err != nil {
		return result(), err
	}
	store, err := open(root)
	if err != nil {
		return result(), err
	}
	defer store.Close()
	current, digest, err := loadForMutation(ctx, store)
	if err != nil {
		if _, priorRecovery := statepublication.RecoveryResultFromError(err); priorRecovery {
			return result(), err
		}
		return fail("impact-state-invalid", "Invalid native impact state.", "invalid"), nil
	}
	if current.Lifecycle != "active" && current.Lifecycle != "failed" {
		return fail("impact-not-active", "No active or failed preflight is available.", current.Lifecycle), nil
	}
	record := current
	record.RescanCommand, err = cleanText(request.RescanCommand, true)
	if err != nil {
		return result(), err
	}
	record.VerificationCommand, err = cleanText(request.VerificationCommand, true)
	if err != nil {
		return result(), err
	}
	if !slices.Contains([]string{"passed", "failed"}, request.RescanStatus) || !slices.Contains([]string{"passed", "failed"}, request.VerificationStatus) {
		return result(), errors.New("rescan and verification statuses are required")
	}
	repo, err := source.CaptureImpactRepository(ctx, root, request.GitPath)
	if err != nil {
		return result(), err
	}
	if repo.TargetSHA256 != current.Target || repo.Repo != current.Repo {
		return fail("impact-repo-mismatch", "The preflight belongs to another Git worktree.", "stale"), nil
	}
	if repo.Head != current.Head {
		value := fail("impact-head-changed", "Git HEAD changed; start a new impact analysis.", "stale")
		transition := source.ImpactTransition(ctx, repo.Root, current.Head, repo.Head)
		value.HeadTransition = &transition
		return value, nil
	}
	record.Observed = []string{}
	for _, path := range repo.Dirty {
		if !slices.Contains(current.BaselineDirty, path) {
			record.Observed = append(record.Observed, path)
		}
	}
	combined := append(slices.Clone(current.Affected), record.Observed...)
	slices.Sort(combined)
	combined = slices.Compact(combined)
	record.Affected, err = paths(combined, 200)
	if err != nil {
		return result(), err
	}
	record.RescanStatus, record.VerificationStatus = request.RescanStatus, request.VerificationStatus
	record.FirstPass = request.RescanStatus == "passed" && request.VerificationStatus == "passed"
	record.Lifecycle = "failed"
	record.Snapshot = nil
	if record.FirstPass {
		snapshot, err := source.CaptureImpactScope(ctx, repo.Root, record.Affected)
		if err != nil {
			return result(), err
		}
		record.Snapshot = &snapshot
		record.Lifecycle = "completed"
	}
	record.Revision++
	record.UpdatedAt = now.UTC()
	if err := validate(record, store.Fingerprint()); err != nil {
		return result(), err
	}
	if beforeFinal != nil {
		beforeFinal()
	}
	release, err := beginMutation(ctx, store)
	if err != nil {
		return result(), err
	}
	defer release()
	if err := sameVersion(ctx, store, current.Revision, digest); err != nil {
		return result(), err
	}
	if err := sameRepository(ctx, root, request.GitPath, repo); err != nil {
		return result(), err
	}
	if record.Snapshot != nil {
		final, err := source.CaptureImpactScope(ctx, repo.Root, record.Affected)
		if err != nil || final.Fingerprint != record.Snapshot.Fingerprint {
			return result(), errors.New("impact affected content changed before publication")
		}
	}
	if err := publish(ctx, store, record, digest, "complete", false, func() error {
		if err := sameRepository(ctx, root, request.GitPath, repo); err != nil {
			return err
		}
		if record.Snapshot != nil {
			snapshot, err := source.CaptureImpactScope(ctx, repo.Root, record.Affected)
			if err != nil || snapshot.Fingerprint != record.Snapshot.Fingerprint {
				return errors.New("impact scope changed after journal wait")
			}
		}
		return sameRepository(ctx, root, request.GitPath, repo)
	}, beforeJournal); err != nil {
		return publicationFailure(err), err
	}
	value := output(record)
	if !record.FirstPass {
		value.Status = "fail"
	}
	return value, nil
}
func Cancel(ctx context.Context, root, reason string, now time.Time) (Result, error) {
	if err := validClock(now); err != nil {
		return result(), err
	}
	clean, err := cleanText(reason, true)
	if err != nil {
		return result(), err
	}
	store, err := open(root)
	if err != nil {
		return result(), err
	}
	defer store.Close()
	release, err := beginMutation(ctx, store)
	if err != nil {
		return result(), err
	}
	defer release()
	record, digest, err := load(ctx, store)
	if err != nil {
		return fail("impact-state-invalid", "Invalid native impact state.", "invalid"), nil
	}
	if record.Lifecycle != "active" && record.Lifecycle != "failed" {
		return fail("impact-not-active", "No active or failed preflight is available.", record.Lifecycle), nil
	}
	record.Lifecycle = "cancelled"
	record.CancelReason = clean
	record.Revision++
	record.UpdatedAt = now.UTC()
	if err := publish(ctx, store, record, digest, "cancel", false, nil, nil); err != nil {
		return publicationFailure(err), err
	}
	return output(record), nil
}
