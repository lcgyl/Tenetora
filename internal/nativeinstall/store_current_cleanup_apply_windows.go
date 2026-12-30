//go:build windows

package nativeinstall

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type windowsCleanupWireFile struct {
	ID       string                        `json:"id"`
	Digest   string                        `json:"sha256"`
	Native   *safeio.WindowsRetirementFile `json:"native,omitempty"`
	Captured bool                          `json:"captured,omitempty"`
	Disposed bool                          `json:"disposed,omitempty"`
}
type windowsCleanupWire struct {
	Format      string                   `json:"format"`
	Home        string                   `json:"home_sha256"`
	ID          string                   `json:"release_id"`
	DirectoryID string                   `json:"directory_id"`
	BinID       string                   `json:"bin_id"`
	Files       []windowsCleanupWireFile `json:"files"`
	Settled     bool                     `json:"settled"`
}

func windowsCleanupBody(version safeio.WindowsImmutableReleaseProof, location safeio.WindowsReleaseRetirementLocation, progress *safeio.WindowsReleaseRetirementProgress) ([]byte, error) {
	if len(version.Nodes) != 4 {
		return nil, safeio.ErrChanged
	}
	w := windowsCleanupWire{Format: installcoord.ReleaseCleanupFormat, Home: location.Home, ID: version.ReleaseID, DirectoryID: version.Nodes[0].ID, BinID: version.Nodes[1].ID}
	if progress != nil && (!progress.RootRemoved || len(progress.Files) != 2) {
		return nil, safeio.ErrChanged
	}
	for i, index := range []int{3, 2} {
		file := windowsCleanupWireFile{ID: version.Nodes[index].ID, Digest: version.Nodes[index].SHA256}
		if progress != nil {
			p := progress.Files[i]
			file.Native, file.Captured, file.Disposed = &p, true, true
		}
		w.Files = append(w.Files, file)
	}
	w.Settled = progress != nil
	return json.Marshal(w)
}

func (o *windowsCurrentCleanupOwner) validateFinalRecord(ctx context.Context, raw []byte) error {
	c := o.state.Cleanup
	if c == nil || !c.Moved || c.Progress == nil || !c.Progress.RootRemoved {
		return safeio.ErrChanged
	}
	var actual, wanted windowsCleanupWire
	expected, err := windowsCleanupBody(c.Version, c.Location, c.Progress)
	if err != nil {
		return err
	}
	if err := errors.Join(strictjson.Decode(raw, &actual), strictjson.Decode(expected, &wanted)); err != nil {
		return err
	}
	if !reflect.DeepEqual(actual, wanted) {
		return safeio.ErrChanged
	}
	return o.store.CheckWindowsReleaseRetirementProgress(ctx, c.Version, c.Location, *c.Progress)
}

func (o *windowsCurrentCleanupOwner) saveRecord(ctx context.Context, version safeio.WindowsImmutableReleaseProof, location safeio.WindowsReleaseRetirementLocation, raw []byte) (returned error) {
	bind := func(p safeio.PublicationProof) error { return o.bindRecord(ctx, version, location, raw, p) }
	if o.state.Cleanup == nil || o.state.Cleanup.Record == nil {
		if err := o.store.PublishModeContext(ctx, windowsCurrentCleanupPath, raw, 0600, bind); err != nil {
			return err
		}
	} else {
		prior := *o.state.Cleanup.Record
		_, selected, err := o.store.SelectPublicationInput(ctx, prior, prior.Path, strictjson.MaxBytes)
		if err != nil {
			return err
		}
		err = o.store.ReplaceInput(ctx, prior.Path, prior.SHA, 0600, selected, raw, 0600, strictjson.MaxBytes, bind)
		if err := errors.Join(err, selected.Close()); err != nil {
			return err
		}
	}
	return o.confirmRecord(ctx, raw)
}

func (o *windowsCurrentCleanupOwner) finishCleanup(ctx context.Context) error {
	if _, err := o.applyPhysicalCleanup(ctx); err != nil {
		return err
	}
	c := o.state.Cleanup
	raw, err := windowsCleanupBody(c.Version, c.Location, c.Progress)
	if err != nil {
		return err
	}
	if c.Record.SHA != digest(raw) {
		if err := o.saveRecord(ctx, c.Version, c.Location, raw); err != nil {
			return err
		}
	}
	return o.completeCleanup(ctx)
}

func (o *windowsCurrentCleanupOwner) completeCleanup(ctx context.Context) error {
	if err := o.checkPhysicalCleanup(ctx); err != nil {
		return err
	}
	c := o.state.Cleanup
	raw, err := windowsCleanupBody(c.Version, c.Location, c.Progress)
	if err != nil || c.Record.SHA != digest(raw) {
		return errors.Join(safeio.ErrChanged, err)
	}
	for _, parent := range []struct {
		name  string
		chain []safeio.WindowsRetirementParent
	}{{c.Location.Source, c.Location.SourceParents}, {c.Location.Captured, c.Location.CapturedParents}} {
		if err := o.store.ConfirmWindowsRetirementParentsDurable(ctx, parent.name, parent.chain); err != nil {
			return err
		}
	}
	if err := o.checkPhysicalCleanup(ctx); err != nil {
		return err
	}
	next, err := cloneWindowsCurrentState(o.state)
	if err != nil {
		return err
	}
	kept := next.Releases[:0]
	found := 0
	for _, p := range next.Releases {
		if reflect.DeepEqual(p, c.Version) {
			found++
			continue
		}
		kept = append(kept, p)
	}
	if found != 1 {
		return safeio.ErrChanged
	}
	next.Releases, next.Cleanup.Complete = kept, true
	_, err = o.appendSnapshotCohortTransition(ctx, next, func(before, after windowsCurrentStoreState) error {
		if before.Cleanup == nil || before.Cleanup.Complete || before.Current.TargetRoot == before.Cleanup.Location.Source {
			return safeio.ErrChanged
		}
		// The retained stream, never the mutable working slice, defines the
		// sole authorized cohort change and every field that must stay fixed.
		expected, err := cloneWindowsCurrentState(before)
		if err != nil {
			return err
		}
		kept := expected.Releases[:0]
		found := 0
		for _, p := range expected.Releases {
			if reflect.DeepEqual(p, before.Cleanup.Version) {
				found++
				continue
			}
			kept = append(kept, p)
		}
		if found != 1 {
			return safeio.ErrChanged
		}
		expected.Releases, expected.Cleanup.Complete = kept, true
		if !reflect.DeepEqual(after, expected) {
			return safeio.ErrChanged
		}
		return o.checkPhysicalCleanup(ctx)
	}, nil, true)
	return err
}

// CleanupWindowsCurrentRelease runs under the enclosing maintenance lease.
// An empty id resumes the original pending operation before ordinary Inspect.
func CleanupWindowsCurrentRelease(ctx context.Context, home, id string) (out WindowsCurrentCleanupOutcome, returned error) {
	return cleanupWindowsCurrentRelease(ctx, home, id, nil)
}

// Same-package observation seams, never serialized or exposed to the CLI.
type windowsCurrentCleanupHooks struct {
	beforeClose         func(*windowsCurrentCleanupOwner)
	beforeLocation      func(*windowsCurrentCleanupOwner) error
	beforeLiveSelection func() error
}

func cleanupWindowsCurrentRelease(ctx context.Context, home, id string, hooks *windowsCurrentCleanupHooks) (out WindowsCurrentCleanupOutcome, returned error) {
	current, err := windowsCurrentHome(ctx, home)
	if err != nil || !current {
		return out, err
	}
	out.Handled = true
	o, err := openWindowsCurrentCleanupControls(ctx, home)
	if err != nil {
		return out, err
	}
	observe := func() {
		if o == nil {
			return
		}
		out.JournalAppended = out.JournalAppended || o.journalAppends != 0
		out.JournalRecoveryRequired = out.JournalRecoveryRequired || o.journalUncertain != 0
		out.TargetWrites = out.TargetWrites || o.targetWrites || out.JournalAppended || out.JournalRecoveryRequired
	}
	defer func() {
		observe()
		if o != nil {
			if hooks != nil && hooks.beforeClose != nil {
				hooks.beforeClose(o)
			}
			returned = errors.Join(returned, o.Close())
			out.RecoveryRequired = out.RecoveryRequired || o.state.Cleanup != nil && !o.state.Cleanup.Complete
		}
		var changed interface{ NamespaceApplied() bool }
		var uncertain interface{ TargetWritesUncertain() bool }
		out.TargetWrites = out.TargetWrites || errors.As(returned, &changed) && changed.NamespaceApplied()
		out.MaybeCreated = out.MaybeCreated || errors.As(returned, &uncertain) && uncertain.TargetWritesUncertain()
		if returned != nil {
			out.Durable = false
			out.RecoveryRequired = out.RecoveryRequired || out.TargetWrites || out.MaybeCreated || len(out.Removed) != 0
		}
	}()
	if c := o.state.Cleanup; c != nil && !c.Complete {
		out.RecoveryRequired = true
		if c.Proposal != nil {
			observe()
			if err := errors.Join(o.Close()); err != nil {
				return out, err
			}
			o, err = openWindowsCurrentCleanupRecordRecoveryOwner(ctx, home)
			if err != nil {
				return out, err
			}
			effects, err := o.recoverRecordProposal(ctx)
			out.TargetWrites = out.TargetWrites || effects.TargetWrites
			out.JournalAppended = out.JournalAppended || effects.JournalAppended
			out.JournalRecoveryRequired = out.JournalRecoveryRequired || effects.JournalRecoveryRequired
			if err != nil {
				return out, err
			}
		} else if err := o.checkCleanupRecovery(ctx); err != nil {
			return out, err
		}
		old := o.state.Cleanup.Version.ReleaseID
		if err := o.finishCleanup(ctx); err != nil {
			return out, err
		}
		out.Removed = append(out.Removed, old)
		out.RecoveryRequired = false
	}
	if id == "" {
		out.Durable = true
		return out, nil
	}
	// A complete live selection must authenticate the handoff before release
	// data handles close; opening only controls is insufficient for a new task.
	observe()
	if err := o.Close(); err != nil {
		return out, err
	}
	if hooks != nil && hooks.beforeLiveSelection != nil {
		if err := hooks.beforeLiveSelection(); err != nil {
			return out, err
		}
	}
	o, err = openWindowsCurrentCleanupOwner(ctx, home)
	if err != nil {
		return out, err
	}
	var version safeio.WindowsImmutableReleaseProof
	for _, p := range o.state.Releases {
		if p.ReleaseID == id && o.state.Current.TargetRoot != "releases/"+id {
			version = p
		}
	}
	if version.ReleaseID == "" {
		return out, safeio.ErrChanged
	}
	made, err := o.store.EnsureDirectoryCreation(ctx, "state/go-v1/release-cleanup")
	out.TargetWrites = out.TargetWrites || made
	if err != nil {
		return out, err
	}
	if hooks != nil && hooks.beforeLocation != nil {
		if err := hooks.beforeLocation(o); err != nil {
			return out, err
		}
	}
	location, err := o.store.PrepareWindowsReleaseRetirementLocation(ctx, version)
	if err != nil {
		return out, err
	}
	raw, err := windowsCleanupBody(version, location, nil)
	if err != nil {
		return out, err
	}
	out.RecoveryRequired = true
	if err := o.saveRecord(ctx, version, location, raw); err != nil {
		return out, err
	}
	if err := o.finishCleanup(ctx); err != nil {
		return out, err
	}
	out.Removed = append(out.Removed, id)
	out.RecoveryRequired, out.Durable = false, true
	return out, nil
}
