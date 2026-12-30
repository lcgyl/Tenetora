//go:build windows

package nativeinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type windowsCurrentCleanupRecordState struct {
	Version  safeio.WindowsImmutableReleaseProof      `json:"version"`
	Location safeio.WindowsReleaseRetirementLocation  `json:"location"`
	Record   *safeio.PublicationProof                 `json:"record,omitempty"`
	Proposal *safeio.PublicationProof                 `json:"proposal,omitempty"`
	Garbage  *safeio.PublicationProof                 `json:"garbage,omitempty"`
	Moved    bool                                     `json:"moved,omitempty"`
	Progress *safeio.WindowsReleaseRetirementProgress `json:"progress,omitempty"`
	Complete bool                                     `json:"complete"`
}

const windowsCurrentCleanupPath = installcoord.ReleaseCleanupPath

type windowsCurrentCleanupPendingError struct{}

func (windowsCurrentCleanupPendingError) Error() string {
	return "native release cleanup is pending; repeat explicit cleanup to recover"
}
func (windowsCurrentCleanupPendingError) Unwrap() error { return ErrStorePending }

var errWindowsCurrentCleanupPending error = windowsCurrentCleanupPendingError{}

func validateInitialCleanupRecord(raw []byte, version safeio.WindowsImmutableReleaseProof, home string) error {
	var record struct {
		Format, Home, ID, DirectoryID, BinID string
		Files                                []struct {
			ID          string                        `json:"id"`
			Digest      string                        `json:"sha256"`
			Publication *safeio.PublicationProof      `json:"publication,omitempty"`
			Native      *safeio.WindowsRetirementFile `json:"native,omitempty"`
			Captured    bool                          `json:"captured,omitempty"`
			Disposed    bool                          `json:"disposed,omitempty"`
		} `json:"files"`
		Settled bool `json:"settled"`
	}
	// Decode explicit wire names rather than accepting only matching bytes.
	var wire map[string]json.RawMessage
	if err := strictjson.DecodeFields(raw, &wire, "format", "home_sha256", "release_id", "directory_id", "bin_id", "files", "settled"); err != nil {
		return err
	}
	for name, target := range map[string]any{"format": &record.Format, "home_sha256": &record.Home, "release_id": &record.ID, "directory_id": &record.DirectoryID, "bin_id": &record.BinID, "files": &record.Files, "settled": &record.Settled} {
		if err := strictjson.Decode(wire[name], target); err != nil {
			return err
		}
	}
	if len(version.Nodes) != 4 || record.Format != installcoord.ReleaseCleanupFormat || record.Home != home || record.ID != version.ReleaseID || record.DirectoryID != version.Nodes[0].ID || record.BinID != version.Nodes[1].ID || len(record.Files) != 2 || record.Settled {
		return safeio.ErrChanged
	}
	for i, index := range []int{3, 2} {
		file := record.Files[i]
		if file.ID != version.Nodes[index].ID || file.Digest != version.Nodes[index].SHA256 || file.Publication != nil || file.Native != nil || file.Captured || file.Disposed {
			return safeio.ErrChanged
		}
	}
	return nil
}

func cloneWindowsCurrentState(state windowsCurrentStoreState) (next windowsCurrentStoreState, err error) {
	raw, err := json.Marshal(state)
	if err != nil {
		return next, err
	}
	err = decodeWindowsCurrentSnapshot(raw, &next)
	return next, err
}

func (o *windowsCurrentCleanupOwner) recordProofShape(proof safeio.PublicationProof) error {
	if len(o.descriptor.Skeleton.Nodes) != 5 || proof.Format != "tenetora-go-publication-v1" || proof.Root != o.store.Fingerprint() ||
		proof.Path != installcoord.ReleaseCleanupPath || proof.ParentID != o.descriptor.Skeleton.Nodes[3].ID || proof.Mode != 0600 ||
		proof.FileID == "" || proof.SHA == "" || proof.Anchor == "" || proof.Temporary == "" || proof.Anchor == proof.Temporary {
		return safeio.ErrChanged
	}
	return nil
}

func (o *windowsCurrentCleanupOwner) appendRecordState(ctx context.Context, next windowsCurrentStoreState) (safeio.ControlJournalOutcome, error) {
	wanted, err := cloneWindowsCurrentState(next)
	if err != nil {
		return safeio.ControlJournalOutcome{}, err
	}
	return o.appendSnapshotTransition(ctx, next, func(baseline windowsCurrentStoreState, actual windowsCurrentStoreState) error {
		if !reflect.DeepEqual(actual.Cleanup, wanted.Cleanup) || actual.Cleanup == nil {
			return safeio.ErrChanged
		}
		return o.validateRecordTransition(baseline, actual)
	}, nil)
}

func (o *windowsCurrentCleanupOwner) validateRecordTransition(before, after windowsCurrentStoreState) error {
	next, prior := after.Cleanup, before.Cleanup
	if next == nil || next.Complete || next.Version.ReleaseID == "" || next.Location.Source != "releases/"+next.Version.ReleaseID || next.Location.Captured != "state/go-v1/release-cleanup/retired" {
		return safeio.ErrChanged
	}
	known := false
	for _, proof := range before.Releases {
		if reflect.DeepEqual(proof, next.Version) {
			known = true
		}
	}
	if !known || before.Current == nil || before.Current.TargetRoot == next.Location.Source {
		return safeio.ErrChanged
	}
	for _, proof := range []*safeio.PublicationProof{next.Record, next.Proposal, next.Garbage} {
		if proof != nil {
			if err := o.recordProofShape(*proof); err != nil {
				return err
			}
		}
	}
	if prior == nil {
		if next.Record == nil && next.Garbage == nil && next.Proposal != nil && !next.Moved && next.Progress == nil {
			return nil
		}
		return safeio.ErrChanged
	}
	if prior.Complete {
		if next.Proposal != nil && next.Garbage == nil && reflect.DeepEqual(next.Record, prior.Record) && !next.Moved && next.Progress == nil {
			return nil
		}
		return safeio.ErrChanged
	}
	if !reflect.DeepEqual(prior.Version, next.Version) || !reflect.DeepEqual(prior.Location, next.Location) {
		return safeio.ErrChanged
	}
	if prior.Moved != next.Moved || !reflect.DeepEqual(prior.Progress, next.Progress) {
		return safeio.ErrChanged
	}
	if prior.Proposal == nil && prior.Garbage == nil && next.Proposal != nil && next.Garbage == nil && reflect.DeepEqual(prior.Record, next.Record) {
		if prior.Record != nil && prior.Record.FileID == next.Proposal.FileID {
			return safeio.ErrChanged
		}
		return nil
	}
	if prior.Proposal != nil && prior.Garbage == nil && next.Proposal == nil && reflect.DeepEqual(next.Record, prior.Proposal) && reflect.DeepEqual(next.Garbage, prior.Record) {
		return nil
	}
	if prior.Proposal == nil && prior.Record != nil && prior.Garbage != nil && next.Proposal == nil && next.Garbage == nil && reflect.DeepEqual(prior.Record, next.Record) {
		return nil
	}
	return safeio.ErrChanged
}

// bindRecord is the producer's authorization callback. Its exact candidate is
// still held by safeio; reopening its parent gate here would be reentrant.
func (o *windowsCurrentCleanupOwner) bindRecord(ctx context.Context, version safeio.WindowsImmutableReleaseProof, location safeio.WindowsReleaseRetirementLocation, raw []byte, proof safeio.PublicationProof) error {
	if err := o.Check(ctx); err != nil {
		return err
	}
	if err := o.recordProofShape(proof); err != nil || proof.SHA != digest(raw) {
		return errors.Join(safeio.ErrChanged, err)
	}
	known := false
	for _, original := range o.state.Releases {
		if reflect.DeepEqual(original, version) {
			known = true
		}
	}
	if !known || o.state.Current == nil || o.state.Current.TargetRoot == "releases/"+version.ReleaseID {
		return safeio.ErrChanged
	}
	terminal := o.state.Cleanup != nil && !o.state.Cleanup.Complete && o.state.Cleanup.Progress != nil && o.state.Cleanup.Progress.RootRemoved
	if terminal {
		if !reflect.DeepEqual(o.state.Cleanup.Version, version) || !reflect.DeepEqual(o.state.Cleanup.Location, location) {
			return safeio.ErrChanged
		}
		if err := o.validateFinalRecord(ctx, raw); err != nil {
			return err
		}
	} else {
		if err := validateInitialCleanupRecord(raw, version, o.store.Fingerprint()); err != nil {
			return err
		}
		if err := o.store.CheckWindowsReleaseRetirementImage(ctx, version, location, location.Source); err != nil {
			return err
		}
	}
	next, err := cloneWindowsCurrentState(o.state)
	if err != nil {
		return err
	}
	if next.Cleanup == nil {
		next.Cleanup = &windowsCurrentCleanupRecordState{Version: version, Location: location}
	} else if next.Cleanup.Complete {
		next.Cleanup = &windowsCurrentCleanupRecordState{Version: version, Location: location, Record: next.Cleanup.Record}
	} else if next.Cleanup.Proposal != nil || next.Cleanup.Garbage != nil ||
		!reflect.DeepEqual(next.Cleanup.Version, version) || !reflect.DeepEqual(next.Cleanup.Location, location) {
		return safeio.ErrChanged
	}
	p := proof
	next.Cleanup.Proposal = &p
	out, err := o.appendRecordState(ctx, next)
	return safeio.PublicationReferenceError(proof, out, err)
}

func (o *windowsCurrentCleanupOwner) confirmRecord(ctx context.Context, raw []byte) (returned error) {
	if err := o.Check(ctx); err != nil {
		return err
	}
	state := o.state.Cleanup
	if state == nil || state.Proposal == nil || state.Garbage != nil || state.Proposal.SHA != digest(raw) {
		return safeio.ErrChanged
	}
	proposal := *state.Proposal
	visible, selected, err := o.store.SelectPublicationInput(ctx, proposal, proposal.Path, strictjson.MaxBytes)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, selected.Close()) }()
	if !bytes.Equal(raw, visible) {
		return safeio.ErrChanged
	}
	if err := o.store.ConfirmPublicationDurable(ctx, proposal, strictjson.MaxBytes); err != nil {
		return err
	}
	next, err := cloneWindowsCurrentState(o.state)
	if err != nil {
		return err
	}
	next.Cleanup.Garbage, next.Cleanup.Record, next.Cleanup.Proposal = next.Cleanup.Record, next.Cleanup.Proposal, nil
	if _, err := o.appendRecordState(ctx, next); err != nil {
		return err
	}
	if err := selected.Check(ctx, o.store, proposal.Path); err != nil {
		return err
	}
	return o.cleanupRecordGarbage(ctx)
}

func (o *windowsCurrentCleanupOwner) cleanupRecordGarbage(ctx context.Context) error {
	if err := o.Check(ctx); err != nil {
		return err
	}
	state := o.state.Cleanup
	if state == nil || state.Record == nil || state.Proposal != nil {
		return safeio.ErrChanged
	}
	// A complete readable confirmation tail is not its persistence proof.
	// Reconfirm this exact original journal before dropping any old anchor.
	if err := o.journal.ConfirmDurable(ctx); err != nil {
		return err
	}
	if err := o.Check(ctx); err != nil {
		return err
	}
	o.state.recordUnconfirmed = false
	if err := o.store.ConfirmPublicationDurable(ctx, *state.Record, strictjson.MaxBytes); err != nil {
		return err
	}
	if state.Garbage == nil {
		return nil
	}
	if err := o.store.CleanupPublication(ctx, *state.Garbage); err != nil {
		return err
	}
	next, err := cloneWindowsCurrentState(o.state)
	if err != nil {
		return err
	}
	next.Cleanup.Garbage = nil
	_, err = o.appendRecordState(ctx, next)
	return err
}
