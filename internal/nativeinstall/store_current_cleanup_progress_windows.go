//go:build windows

package nativeinstall

import (
	"context"
	"errors"
	"io/fs"
	"reflect"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// A record publication transition cannot authorize a physical step. Each
// physical checkpoint retains the exact confirmed record and creator proof.
func (o *windowsCurrentCleanupOwner) appendProgress(ctx context.Context, next windowsCurrentStoreState) (safeio.ControlJournalOutcome, error) {
	wanted, err := cloneWindowsCurrentState(next)
	if err != nil {
		return safeio.ControlJournalOutcome{}, err
	}
	return o.appendSnapshotTransition(ctx, next, func(before, after windowsCurrentStoreState) error {
		p, n := before.Cleanup, after.Cleanup
		if p == nil || n == nil || p.Complete || n.Complete || p.Record == nil || p.Proposal != nil || p.Garbage != nil ||
			!reflect.DeepEqual(n, wanted.Cleanup) || !reflect.DeepEqual(p.Version, n.Version) || !reflect.DeepEqual(p.Location, n.Location) ||
			!reflect.DeepEqual(p.Record, n.Record) || n.Proposal != nil || n.Garbage != nil {
			return safeio.ErrChanged
		}
		if !p.Moved {
			if p.Progress != nil || !n.Moved || n.Progress != nil {
				return safeio.ErrChanged
			}
			if err := o.store.CheckWindowsReleaseRetirementImage(ctx, n.Version, n.Location, n.Location.Captured); err != nil {
				return err
			}
			return o.checkCleanupSnapshotInventory(ctx, after)
		}
		if !n.Moved || n.Progress == nil {
			return safeio.ErrChanged
		}
		if p.Progress == nil {
			original, err := o.store.SelectWindowsReleaseRetirementFiles(ctx, p.Version, p.Location)
			if err != nil || n.Progress.BinRemoved || n.Progress.RootRemoved || !reflect.DeepEqual(original, n.Progress.Files) {
				return errors.Join(safeio.ErrChanged, err)
			}
		} else if !validWindowsCleanupProgressStep(*p.Progress, *n.Progress) {
			return safeio.ErrChanged
		}
		if err := o.store.CheckWindowsReleaseRetirementProgress(ctx, n.Version, n.Location, *n.Progress); err != nil {
			return err
		}
		return o.checkCleanupSnapshotInventory(ctx, after)
	}, nil)
}

func validWindowsCleanupProgressStep(before, after safeio.WindowsReleaseRetirementProgress) bool {
	if len(before.Files) != 2 || len(after.Files) != 2 || before.RootRemoved {
		return false
	}
	if reflect.DeepEqual(before.Files, after.Files) {
		if !before.BinRemoved && after.BinRemoved && !after.RootRemoved {
			return before.Files[0].Links == 0 && before.Files[1].Links == 0
		}
		return before.BinRemoved && after.BinRemoved && !before.RootRemoved && after.RootRemoved
	}
	if before.BinRemoved || before.RootRemoved || after.BinRemoved || after.RootRemoved {
		return false
	}
	changed := 0
	for i, prior := range before.Files {
		next := after.Files[i]
		if reflect.DeepEqual(prior, next) {
			continue
		}
		if prior.Links != 1 || prior.NativeStep != 0 || next.Links != 0 || next.NativeStep != 1 || next.Change <= 0 {
			return false
		}
		// Only the actual native step's Change, Links and counter may change.
		// Creation, bytes, DACL, parents and all original facts stay frozen.
		prior.Change, prior.Links, prior.NativeStep = next.Change, next.Links, next.NativeStep
		if !reflect.DeepEqual(prior, next) {
			return false
		}
		changed++
	}
	return changed == 1
}

func (o *windowsCurrentCleanupOwner) checkPhysicalCleanup(ctx context.Context) error {
	if err := o.Check(ctx); err != nil {
		return err
	}
	c := o.state.Cleanup
	if c == nil || c.Complete || c.Record == nil || c.Proposal != nil || c.Garbage != nil {
		return safeio.ErrChanged
	}
	if err := o.store.CheckPublication(ctx, *c.Record); err != nil {
		return err
	}
	if err := o.checkCleanupImage(ctx); err != nil {
		return err
	}
	return o.checkRecordRecoveryInventory(ctx)
}

func (o *windowsCurrentCleanupOwner) checkCleanupImage(ctx context.Context) error {
	c := o.state.Cleanup
	if c == nil {
		return safeio.ErrChanged
	}
	if !c.Moved {
		if c.Progress != nil {
			return safeio.ErrChanged
		}
		return o.store.CheckWindowsReleaseRetirementImage(ctx, c.Version, c.Location, c.Location.Source)
	}
	if c.Progress == nil {
		return o.store.CheckWindowsReleaseRetirementImage(ctx, c.Version, c.Location, c.Location.Captured)
	}
	return o.store.CheckWindowsReleaseRetirementProgress(ctx, c.Version, c.Location, *c.Progress)
}

// Only the exact original journal's partial tree is added to the full control
// inventory. Unrelated cleanup children never gain a prefix exemption.
func addWindowsCurrentCleanupInventory(ctx context.Context, s *safeio.Store, state windowsCurrentStoreState, allowed map[string]string) error {
	c := state.Cleanup
	if c == nil {
		return nil
	}
	if len(c.Version.Nodes) != 4 || len(c.Version.Security) != 4 {
		return safeio.ErrChanged
	}
	if c.Moved {
		if c.Progress == nil {
			if err := s.CheckWindowsReleaseRetirementImage(ctx, c.Version, c.Location, c.Location.Captured); err != nil {
				return err
			}
			for i, node := range c.Version.Nodes {
				name := c.Location.Captured
				if node.Path != "" {
					name += "/" + node.Path
				}
				allowed[name] = "file"
				if i < 2 {
					allowed[name] = "directory"
				}
			}
		} else {
			if err := s.CheckWindowsReleaseRetirementProgress(ctx, c.Version, c.Location, *c.Progress); err != nil {
				return err
			}
			if !c.Progress.RootRemoved {
				allowed[c.Location.Captured] = "directory"
			}
			if !c.Progress.BinRemoved {
				allowed[c.Location.Captured+"/bin"] = "directory"
			}
			for _, p := range c.Progress.Files {
				if p.Links != 0 {
					allowed[p.Path] = "file"
				}
			}
		}
	} else if c.Progress != nil {
		return safeio.ErrChanged
	}
	allowed["state/go-v1/release-cleanup"] = "directory"
	for _, proof := range []*safeio.PublicationProof{c.Record, c.Proposal, c.Garbage} {
		if proof == nil {
			continue
		}
		if proof.Path != windowsCurrentCleanupPath || proof.Root != s.Fingerprint() || proof.Mode != 0600 {
			return safeio.ErrChanged
		}
		if err := s.CheckPublicationFile(ctx, *proof, proof.Anchor); err != nil {
			return err
		}
		allowed[proof.Anchor] = "file"
		if _, err := s.EntryKind(proof.Temporary); err == nil {
			if err := s.CheckPublicationFile(ctx, *proof, proof.Temporary); err != nil {
				return err
			}
			allowed[proof.Temporary] = "file"
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (o *windowsCurrentCleanupOwner) applyPhysicalCleanup(ctx context.Context) (effects windowsCurrentCleanupRecoveryEffects, returned error) {
	beforeAppends, beforeUncertain := o.journalAppends, o.journalUncertain
	defer func() {
		effects.JournalAppended = o.journalAppends != beforeAppends
		effects.JournalRecoveryRequired = o.journalUncertain != beforeUncertain
		effects.TargetWrites = effects.TargetWrites || effects.JournalAppended || effects.JournalRecoveryRequired
		var applied interface{ NamespaceApplied() bool }
		effects.TargetWrites = effects.TargetWrites || errors.As(returned, &applied) && applied.NamespaceApplied()
		o.targetWrites = o.targetWrites || effects.TargetWrites
	}()
	if err := o.checkPhysicalCleanup(ctx); err != nil {
		return effects, err
	}
	c := o.state.Cleanup
	if !c.Moved {
		dir, err := o.store.OpenDirectory(c.Location.Source)
		if err != nil {
			return effects, err
		}
		id, err := safeio.DirectoryIdentity(dir)
		if err != nil || id != c.Version.Nodes[0].ID {
			return effects, errors.Join(safeio.ErrChanged, err, dir.Close())
		}
		if err := o.checkPhysicalCleanup(ctx); err != nil {
			return effects, errors.Join(err, dir.Close())
		}
		moveErr := o.store.MoveDirectory(ctx, c.Location.Source, c.Location.Captured, dir)
		var applied interface{ NamespaceApplied() bool }
		effects.TargetWrites = moveErr == nil || errors.As(moveErr, &applied) && applied.NamespaceApplied()
		if err := errors.Join(moveErr, dir.Close()); err != nil {
			return effects, err
		}
		next, err := cloneWindowsCurrentState(o.state)
		if err != nil {
			return effects, err
		}
		next.Cleanup.Moved = true
		if _, err := o.appendProgress(ctx, next); err != nil {
			return effects, err
		}
	}
	if o.state.Cleanup.Progress == nil {
		c = o.state.Cleanup
		files, err := o.store.SelectWindowsReleaseRetirementFiles(ctx, c.Version, c.Location)
		if err != nil {
			return effects, err
		}
		next, err := cloneWindowsCurrentState(o.state)
		if err != nil {
			return effects, err
		}
		next.Cleanup.Progress = &safeio.WindowsReleaseRetirementProgress{Files: files}
		if _, err := o.appendProgress(ctx, next); err != nil {
			return effects, err
		}
	}
	for i := 0; i < 2; i++ {
		if err := o.checkPhysicalCleanup(ctx); err != nil {
			return effects, err
		}
		p := o.state.Cleanup.Progress.Files[i]
		if p.Links == 0 {
			continue
		}
		err := o.store.DiscardWindowsRetirementFile(ctx, p, []string{p.Path}, func(actual safeio.WindowsRetirementFile) error {
			next, err := cloneWindowsCurrentState(o.state)
			if err != nil {
				return err
			}
			next.Cleanup.Progress.Files[i] = actual
			_, err = o.appendProgress(ctx, next)
			return err
		})
		var applied interface{ NamespaceApplied() bool }
		effects.TargetWrites = effects.TargetWrites || err == nil || errors.As(err, &applied) && applied.NamespaceApplied()
		if err != nil {
			return effects, err
		}
	}
	for _, root := range []bool{false, true} {
		if err := o.checkPhysicalCleanup(ctx); err != nil {
			return effects, err
		}
		c = o.state.Cleanup
		if root && c.Progress.RootRemoved || !root && c.Progress.BinRemoved {
			continue
		}
		name, index := c.Location.Captured+"/bin", 1
		if root {
			name, index = c.Location.Captured, 0
		}
		dir, err := o.store.OpenDirectory(name)
		if err != nil {
			return effects, err
		}
		id, err := safeio.DirectoryIdentity(dir)
		if err != nil || id != c.Version.Nodes[index].ID {
			return effects, errors.Join(safeio.ErrChanged, err, dir.Close())
		}
		if err := o.checkPhysicalCleanup(ctx); err != nil {
			return effects, errors.Join(err, dir.Close())
		}
		removeErr := o.store.RemoveEmptyDirectory(ctx, name, dir)
		var applied interface{ NamespaceApplied() bool }
		effects.TargetWrites = effects.TargetWrites || removeErr == nil || errors.As(removeErr, &applied) && applied.NamespaceApplied()
		if err := errors.Join(removeErr, dir.Close()); err != nil {
			return effects, err
		}
		next, err := cloneWindowsCurrentState(o.state)
		if err != nil {
			return effects, err
		}
		if root {
			next.Cleanup.Progress.RootRemoved = true
		} else {
			next.Cleanup.Progress.BinRemoved = true
		}
		if _, err := o.appendProgress(ctx, next); err != nil {
			return effects, err
		}
	}
	return effects, o.checkPhysicalCleanup(ctx)
}
