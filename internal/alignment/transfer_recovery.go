package alignment

import (
	"bytes"
	"context"
	"errors"
	"sort"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// RecoverTransfersLocked is called only by an alignment mutator which owns the
// existing alignment lock, after fixed-publication recovery for transfers and
// sessions. Read-only status/list/inspect must not call this function.
func RecoverTransfersLocked(ctx context.Context, store *safeio.Store) error {
	records, err := transferRecords(ctx, store)
	if err != nil {
		return err
	}
	if len(records) > 0 {
		if err := transferMarker(store); err != nil {
			return err
		}
	}
	reservations := map[string]bool{}
	for _, r := range records {
		if r.Status == "accepting" {
			key := r.TargetOwnerID + "\x00" + r.TargetContinuityID
			if reservations[key] {
				return errors.New("multiple committed transfers reserve the same target conversation")
			}
			reservations[key] = true
		}
	}
	for _, r := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.Status != "accepting" {
			continue
		}
		if _, err := finishTransferAccept(ctx, store, r, time.Now().UTC(), transferAcceptHooks{}); err != nil {
			return err
		}
	}
	return nil
}

// TransferRetentionPins validates the transfer namespace under the caller's
// existing alignment lock. It never creates, repairs, expires or removes state.
// Pending requests protect their selected immutable source until TTL; a
// committed accepting decision protects source and reserved target until its
// same-ID projection finishes, even when recovery occurs after the TTL.
func TransferRetentionPins(ctx context.Context, store *safeio.Store, now time.Time) (TransferPins, error) {
	pins := TransferPins{Sessions: map[string]bool{}, Handoffs: map[string]bool{}}
	if store == nil || now.IsZero() {
		return pins, errors.New("transfer pins require a project and observed time")
	}
	records, err := transferRecords(ctx, store)
	if err != nil {
		return pins, err
	}
	reservations := map[string]bool{}
	for _, r := range records {
		if err := ctx.Err(); err != nil {
			return pins, err
		}
		if r.Status != "accepting" && (r.Status != "pending" || !now.Before(r.ExpiresAt)) {
			continue
		}
		source, err := selectTransferSource(ctx, store, r.SourceSessionID)
		if err != nil {
			return pins, err
		}
		err = checkTransferSource(r, source)
		if err == nil {
			err = source.check(ctx, store)
		}
		if err == nil && r.Status == "accepting" {
			saved, decodeErr := decode(r.Candidate, store.Fingerprint(), r.AcceptedSessionID)
			if decodeErr != nil {
				err = decodeErr
			} else {
				_, expected, deriveErr := transferCandidate(r, source, saved.BaseCurrentRevision)
				if deriveErr != nil || !bytes.Equal(expected, r.Candidate) {
					err = errors.New("accepting transfer has a changed target candidate")
				}
			}
			key := r.TargetOwnerID + "\x00" + r.TargetContinuityID
			if reservations[key] {
				err = errors.New("multiple committed transfers reserve the same target conversation")
			}
			reservations[key] = true
			pins.Sessions[r.AcceptedSessionID] = true
		}
		source.close()
		if err != nil {
			return pins, err
		}
		pins.Sessions[r.SourceSessionID] = true
		pins.Handoffs[r.SourceHandoffSHA256] = true
	}
	return pins, nil
}

// transferRetentionItems uses exactly the domain's existing terminal retention
// policy. Accepting decisions are never retired; expired pending requests lose
// only their expired token metadata, never an unfinished target projection.
func transferRetentionItems(ctx context.Context, store *safeio.Store, now time.Time) ([]retentionItem, error) {
	return transferRetentionItemsWithHook(ctx, store, now, nil)
}
func transferRetentionItemsWithHook(ctx context.Context, store *safeio.Store, now time.Time, afterRead func() error) ([]retentionItem, error) {
	records, err := transferRecords(ctx, store)
	if err != nil {
		return nil, err
	}
	if afterRead != nil {
		if err := afterRead(); err != nil {
			return nil, err
		}
	}
	terminal := []retentionItem{}
	for _, r := range records {
		var at time.Time
		switch r.Status {
		case "pending":
			if now.Before(r.ExpiresAt) {
				continue
			}
			at = r.ExpiresAt
		case "revoked":
			at = r.RevokedAt
		case "accepted":
			at = r.AcceptedAt
		case "accepting":
			continue
		}
		if at.IsZero() || at.After(now) {
			return nil, errors.New("terminal transfer time is inconsistent; records preserved")
		}
		target, _ := transferPath(r.ID)
		if !digestPattern.MatchString(r.rawSHA256) {
			return nil, errors.New("transfer retention lost its original wire input")
		}
		terminal = append(terminal, retentionItem{path: target, digest: r.rawSHA256, kind: "transfer", id: r.ID, at: at})
	}
	sort.Slice(terminal, func(i, j int) bool { return older(terminal[i], terminal[j]) })
	result := []retentionItem{}
	remaining := len(terminal)
	for _, item := range terminal {
		if !item.at.Before(now.Add(-HistoryLease)) && remaining <= HistoryLimit {
			continue
		}
		result = append(result, item)
		remaining--
	}
	return result, nil
}

// transferRetentionCheck is the last business check before the existing
// digest-bound removal. true means a now-live/changed item must be preserved.
func transferRetentionCheck(ctx context.Context, store *safeio.Store, item retentionItem, now time.Time) (bool, error) {
	if item.kind != "transfer" {
		return false, nil
	}
	raw, err := store.ReadFile(item.path, strictjson.MaxBytes)
	if err != nil {
		return true, err
	}
	r, err := decodeTransfer(raw, store.Fingerprint(), item.id)
	if err != nil {
		return true, err
	}
	if rawDigest(raw) != item.digest {
		return true, errors.New("transfer changed after retention planning; preserved")
	}
	if r.Status == "accepting" || (r.Status == "pending" && now.Before(r.ExpiresAt)) {
		return true, nil
	}
	return false, ctx.Err()
}
