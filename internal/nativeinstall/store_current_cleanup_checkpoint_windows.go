//go:build windows

package nativeinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func (o *windowsCurrentCleanupOwner) appendSnapshot(ctx context.Context, next windowsCurrentStoreState) (safeio.ControlJournalOutcome, error) {
	return o.appendSnapshotChecked(ctx, next, nil)
}

// afterAppend is a bounded same-package observation seam. It cannot be
// installed by a CLI argument, environment variable or serialized record.
func (o *windowsCurrentCleanupOwner) appendSnapshotChecked(ctx context.Context, next windowsCurrentStoreState, afterAppend func(safeio.ControlJournalOutcome) error) (out safeio.ControlJournalOutcome, returned error) {
	return o.appendSnapshotTransition(ctx, next, nil, afterAppend)
}

func (o *windowsCurrentCleanupOwner) appendSnapshotTransition(ctx context.Context, next windowsCurrentStoreState, authorizeCleanup func(windowsCurrentStoreState, windowsCurrentStoreState) error, afterAppend func(safeio.ControlJournalOutcome) error) (out safeio.ControlJournalOutcome, returned error) {
	return o.appendSnapshotCohortTransition(ctx, next, authorizeCleanup, afterAppend, false)
}

func (o *windowsCurrentCleanupOwner) appendSnapshotCohortTransition(ctx context.Context, next windowsCurrentStoreState, authorizeCleanup func(windowsCurrentStoreState, windowsCurrentStoreState) error, afterAppend func(safeio.ControlJournalOutcome) error, terminal bool) (out safeio.ControlJournalOutcome, returned error) {
	if o == nil || o.closed || !o.ready || len(o.stream.Entries) == 0 {
		return out, safeio.ErrChanged
	}
	previous := o.stream
	var baseline windowsCurrentStoreState
	if err := decodeWindowsCurrentSnapshot(previous.Entries[len(previous.Entries)-1].Payload, &baseline); err != nil {
		return out, err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return out, err
	}
	var isolated windowsCurrentStoreState
	if err := decodeWindowsCurrentSnapshot(raw, &isolated); err != nil {
		return out, err
	}
	// Neither the immutable baseline nor the accepted proposal may share
	// slice/pointer storage with a caller's shallow copy of the working state.
	unconfirmed := o.state.recordUnconfirmed
	o.state = baseline
	o.state.recordUnconfirmed = unconfirmed
	if err := o.Check(ctx); err != nil {
		return out, err
	}
	if isolated.Pending != nil || isolated.RootID != baseline.RootID || checkWindowsCurrentCommittedState(isolated) != nil ||
		!reflect.DeepEqual(isolated.Descriptor, baseline.Descriptor) || !reflect.DeepEqual(isolated.Receipt, baseline.Receipt) ||
		!reflect.DeepEqual(isolated.Current, baseline.Current) || !reflect.DeepEqual(isolated.Bin, baseline.Bin) || !reflect.DeepEqual(isolated.Source, baseline.Source) ||
		!reflect.DeepEqual(isolated.Origin, baseline.Origin) || !reflect.DeepEqual(isolated.OriginIssued, baseline.OriginIssued) || !reflect.DeepEqual(isolated.History, baseline.History) ||
		(!terminal && !reflect.DeepEqual(isolated.Releases, baseline.Releases)) {
		// Release retirement needs its separate original-object transition;
		// this checkpoint primitive alone grants no cohort-change authority.
		return out, safeio.ErrChanged
	}
	if authorizeCleanup == nil {
		if !reflect.DeepEqual(isolated.Cleanup, baseline.Cleanup) {
			return out, safeio.ErrChanged
		}
	} else if err := authorizeCleanup(baseline, isolated); err != nil {
		return out, err
	}
	out, appendErr := o.journal.Append(ctx, raw)
	if out.Appended {
		o.journalAppends++
	}
	if out.RecoveryRequired {
		o.journalUncertain++
	}
	if out.Appended {
		if o.beforeSnapshotObservation != nil {
			o.beforeSnapshotObservation()
		}
		// The caller's context may have expired after the actual append. Keep
		// that known write, but adopt only its exact complete original stream.
		observed, err := o.journal.Read(context.Background())
		if err != nil || len(observed.Entries) != len(previous.Entries)+1 || observed.Size <= previous.Size ||
			!bytes.Equal(observed.Header, previous.Header) ||
			!reflect.DeepEqual(observed.Entries[:len(previous.Entries)], previous.Entries) ||
			!bytes.Equal(observed.Entries[len(observed.Entries)-1].Payload, raw) {
			o.state.recordUnconfirmed = true
			o.journalUncertain++
			return out, errors.Join(appendErr, err, safeio.ErrChanged)
		}
		o.stream, o.state = observed, isolated
		o.state.recordUnconfirmed = !out.Durable
	}
	if appendErr != nil {
		return out, appendErr
	}
	if !out.Appended || !out.Durable {
		return out, safeio.ErrChanged
	}
	if afterAppend != nil {
		if err := afterAppend(out); err != nil {
			return out, err
		}
	}
	return out, o.Check(ctx)
}
