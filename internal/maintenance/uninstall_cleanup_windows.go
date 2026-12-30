//go:build windows

package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"reflect"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func finishWindowsUninstallCleanup(ctx context.Context, opts UninstallOptions, result *UninstallResult) error {
	ref, ok := ctx.Value(uninstallCleanupKey{}).(UninstallHandoffRef)
	if !ok || (result.Status != "applied" && result.Status != "already-absent") {
		return nil
	}
	result.HelperCleanup = "pending"
	completed := false
	verifiedRunningWorker := false
	names := []string{runtimeUninstallControl(opts.Homes.RuntimeHome), runtimePurgeControl(opts.Homes.RuntimeHome), runtimePurgeControl(opts.Homes.RuntimeHome) + ".progress"}
	err := installmachine.WithStandaloneLeaseForRemoval(ctx, opts.Homes, names, func(lease *installcoord.Lease) (returned error) {
		parent := lease.ControlStore()
		refRaw, err := json.Marshal(ref)
		if err != nil {
			return err
		}
		owner, err := openUninstallOwner(ctx, parent, refRaw)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, owner.close()) }()
		if err := owner.verifyRecovery(ctx); err != nil {
			return err
		}
		if uninstallPredecessorCreationUnknown(owner.header.Predecessors) {
			return errors.New("original uninstall producer exited before issuing helper identities; creation is unconfirmed and the retained scene requires review")
		}
		self, err := safeio.CurrentWindowsHandoffProcess()
		if err != nil {
			return err
		}
		var publication *safeio.WindowsUninstallPublication
		var terminal *uninstallOwnerEvent
		grants := 0
		for index, event := range owner.events {
			if event.Kind == "handoff-issued" {
				publication = event.Publication
			}
			if event.Kind == "child-granted" && event.Child != nil {
				grants++
				alive, err := safeio.WindowsHandoffProcessAlive(safeio.WindowsHandoffProcess{PID: event.Child.PID, Created: event.Child.Created})
				if err != nil {
					return err
				}
				if alive {
					worker, ok := ctx.Value(uninstallWorkerCleanupKey{}).(*uninstallWorkerCleanupCapability)
					verifiedRunningWorker = ok && worker != nil && reflect.DeepEqual(worker.reference, owner.ref) && worker.process == self &&
						self.PID == event.Child.PID && self.Created == event.Child.Created
					return nil
				}
			}
			if event.Kind == "terminal" || event.Kind == "recovery-terminal" {
				terminal = &owner.events[index]
			}
		}
		alive, err := safeio.WindowsHandoffProcessAlive(safeio.WindowsHandoffProcess{PID: owner.header.Parent.PID, Created: owner.header.Parent.Created})
		if err != nil {
			return err
		}
		if alive {
			return nil
		}
		// A missing grant is not evidence that an attempted process did not start.
		if publication == nil || grants != 1 {
			return nil
		}
		capability, _ := ctx.Value(uninstallRecoveryTerminalKey{}).(*uninstallRecoveryCapability)
		actor, err := capability.check(ctx, owner, *publication)
		if err != nil {
			return err
		}
		if terminal == nil || terminal.Failure != "" || terminal.Result == nil || terminal.Result.RecoveryRequired ||
			(terminal.Result.Status != "applied" && terminal.Result.Status != "already-absent") {
			if err := verifyUninstallCleanupCompletion(ctx, parent, owner); err != nil {
				return err
			}
			proof, err := owner.latestControl(owner.header.Uninstall.Path)
			if err != nil {
				return err
			}
			operationResult := *result
			operationResult.HelperCleanup = "pending"
			event := uninstallOwnerEvent{Kind: "recovery-terminal", Publication: publication, Control: &proof, Recovery: &actor, Result: &operationResult}
			if err := owner.append(ctx, event); err != nil {
				return err
			}
			if err := owner.verifyRecovery(ctx); err != nil {
				return err
			}
			terminal = &owner.events[len(owner.events)-1]
		}
		if terminal.Publication == nil || !reflect.DeepEqual(*terminal.Publication, *publication) || terminal.Result == nil || terminal.Failure != "" || terminal.Result.RecoveryRequired || (terminal.Result.Status != "applied" && terminal.Result.Status != "already-absent") {
			return nil
		}
		if err := verifyUninstallCleanupCompletion(ctx, parent, owner); err != nil {
			return err
		}
		image, err := safeio.AcquireWindowsImageSource(ctx, 64*1024*1024)
		if err != nil {
			return err
		}
		_, source, err := image.Snapshot(ctx)
		err = errors.Join(err, image.Close())
		if err != nil {
			return err
		}
		if source.ID == publication.Worker.ID {
			return nil
		}
		if err := checkUninstallPredecessors(ctx, parent, owner.header.Request, owner.header.Directory, owner.header.Source.SHA256, owner.header.Predecessors); err != nil {
			return err
		}
		type ownedArtifact struct {
			original    safeio.WindowsRetirementFile
			predecessor *UninstallHandoffRef
		}
		artifacts := []ownedArtifact{{original: publication.Packet}, {original: publication.Worker}}
		for i := range owner.header.Predecessors {
			previous := &owner.header.Predecessors[i]
			if previous.Unstarted {
				continue
			}
			artifacts = append(artifacts, ownedArtifact{previous.Publication.Packet, &previous.Reference}, ownedArtifact{previous.Publication.Worker, &previous.Reference})
		}
		for _, owned := range artifacts {
			artifact := owned.original
			if _, err := capability.check(ctx, owner, *publication); err != nil {
				return err
			}
			if err := checkUninstallPredecessors(ctx, parent, owner.header.Request, owner.header.Directory, owner.header.Source.SHA256, owner.header.Predecessors); err != nil {
				return err
			}
			if err := parent.CheckWindowsRetirementParents(ctx, artifact.Path, artifact.Parents); err != nil {
				return err
			}
			var prior *uninstallArtifactCleanup
			kind := "artifact-retired"
			if owned.predecessor != nil {
				kind = "predecessor-artifact-retired"
			}
			for _, event := range owner.events {
				if event.Kind == kind && reflect.DeepEqual(event.Predecessor, owned.predecessor) && event.Artifact != nil && event.Artifact.Original.Path == artifact.Path {
					if prior != nil {
						return safeio.ErrChanged
					}
					prior = event.Artifact
				}
			}
			_, entryErr := parent.EntryMode(ctx, artifact.Path)
			if prior != nil {
				if !reflect.DeepEqual(prior.Original, artifact) || !prior.Absent || !errors.Is(entryErr, fs.ErrNotExist) {
					return errors.Join(safeio.ErrChanged, entryErr)
				}
				continue
			}
			if errors.Is(entryErr, fs.ErrNotExist) {
				if err := owner.append(ctx, uninstallOwnerEvent{Kind: kind, Predecessor: owned.predecessor, Artifact: &uninstallArtifactCleanup{Original: artifact, Absent: true}}); err != nil {
					return err
				}
				continue
			}
			if entryErr != nil {
				return entryErr
			}
			if err := parent.DiscardWindowsRetirementFile(ctx, artifact, []string{artifact.Path}, func(after safeio.WindowsRetirementFile) error {
				return owner.append(ctx, uninstallOwnerEvent{Kind: kind, Predecessor: owned.predecessor, Artifact: &uninstallArtifactCleanup{Original: artifact, After: &after, Absent: true}})
			}); err != nil {
				return err
			}
		}
		for _, owned := range artifacts {
			artifact := owned.original
			if _, err := parent.EntryMode(ctx, artifact.Path); !errors.Is(err, fs.ErrNotExist) {
				return errors.Join(safeio.ErrChanged, err)
			}
		}
		complete := false
		for _, event := range owner.events {
			if event.Kind == "artifact-cleanup-complete" {
				complete = true
			}
		}
		if !complete {
			if err := owner.append(ctx, uninstallOwnerEvent{Kind: "artifact-cleanup-complete"}); err != nil {
				return err
			}
		}
		completed = true
		return lease.Check(ctx)
	})
	if err == nil && !completed && !verifiedRunningWorker {
		err = errors.New("original uninstall helper cleanup is still unconfirmed; retry with the verified independent CLI")
	}
	if err == nil && completed {
		result.HelperCleanup = "complete"
	}
	if err != nil {
		// Runtime retirement facts remain in Removed and the original ledger.
		// A cleanup/lease/Close failure still leaves an explicit obligation.
		result.Status = "partial"
		result.RecoveryRequired = true
		if result.RecoveryPath == "" {
			result.RecoveryPath = filepath.Join(filepath.Dir(opts.Homes.RuntimeHome), runtimeUninstallControl(opts.Homes.RuntimeHome))
		}
	}
	return err
}

func (c *uninstallRecoveryCapability) check(ctx context.Context, owner *uninstallOwner, publication safeio.WindowsUninstallPublication) (uninstallRecoveredTerminal, error) {
	var actor uninstallRecoveredTerminal
	if c == nil || c.image == nil || owner == nil || !reflect.DeepEqual(c.reference, owner.ref) {
		return actor, safeio.ErrChanged
	}
	self, err := safeio.CurrentWindowsHandoffProcess()
	if err != nil || self != c.process {
		return actor, errors.Join(safeio.ErrChanged, err)
	}
	_, facts, err := c.image.Snapshot(ctx)
	if err != nil || facts != c.source || facts.ID == publication.Worker.ID || facts.SHA256 != owner.header.Source.SHA256 || facts.Size != owner.header.Source.Size {
		return actor, errors.Join(safeio.ErrChanged, err)
	}
	for _, process := range []safeio.WindowsUninstallProcess{owner.header.Parent} {
		alive, err := safeio.WindowsHandoffProcessAlive(safeio.WindowsHandoffProcess{PID: process.PID, Created: process.Created})
		if err != nil || alive {
			return actor, errors.Join(safeio.ErrChanged, err)
		}
	}
	grants := 0
	for _, event := range owner.events {
		if event.Kind != "child-granted" || event.Child == nil {
			continue
		}
		grants++
		alive, err := safeio.WindowsHandoffProcessAlive(safeio.WindowsHandoffProcess{PID: event.Child.PID, Created: event.Child.Created})
		if err != nil || alive || (self.PID == event.Child.PID && self.Created == event.Child.Created) {
			return actor, errors.Join(safeio.ErrChanged, err)
		}
	}
	if grants != 1 || (self.PID == owner.header.Parent.PID && self.Created == owner.header.Parent.Created) {
		return actor, safeio.ErrChanged
	}
	return uninstallRecoveredTerminal{Scope: "runtime-retirement", Process: self, Source: facts}, nil
}

func verifyUninstallCleanupCompletion(ctx context.Context, parent *safeio.Store, owner *uninstallOwner) (returned error) {
	proof, err := owner.latestControl(owner.header.Uninstall.Path)
	if err != nil {
		return err
	}
	raw, input, err := parent.SelectPublicationAnchorInput(ctx, proof, strictjson.MaxBytes)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	var record runtimeUninstall
	if err := strictjson.Decode(raw, &record); err != nil {
		return err
	}
	if record.Format != uninstallFormat || record.Home != owner.ref.Home || record.Directory != owner.header.Directory || !record.Settled || record.Successor != nil || record.Worker == nil || !reflect.DeepEqual(*record.Worker, owner.ref) {
		return safeio.ErrChanged
	}
	if record.ParentOrigin != nil {
		if !record.ParentOrigin.Retired {
			return safeio.ErrChanged
		}
		if err := record.ParentOrigin.Validate(parent, owner.header.Request.Homes.RuntimeHome, record.Directory); err != nil {
			return err
		}
	}
	for _, item := range record.Items {
		if !item.Captured || !item.Disposed {
			return safeio.ErrChanged
		}
	}
	if owner.header.Request.Purge {
		proof, err := owner.latestControl(runtimePurgeControl(owner.header.Request.Homes.RuntimeHome))
		if err != nil {
			return err
		}
		raw, selected, err := parent.SelectPublicationAnchorInput(ctx, proof, purgeJournalLimit)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, selected.Close()) }()
		var purge purgeState
		if err := strictjson.DecodeBounded(raw, &purge, purgeJournalLimit); err != nil {
			return err
		}
		if err := purge.validate(owner.header.Request.Homes.RuntimeHome); err != nil || !purge.Ready || !purge.Settled || purge.Directory != owner.header.Directory {
			return errors.Join(safeio.ErrChanged, err)
		}
		leaf := filepath.Base(owner.header.Request.Homes.RuntimeHome)
		if _, err := parent.EntryMode(ctx, leaf); !errors.Is(err, fs.ErrNotExist) {
			id, idErr := releaseDirectoryID(ctx, parent, leaf)
			if idErr != nil || id == owner.header.Directory {
				return errors.Join(safeio.ErrChanged, err, idErr)
			}
		}
	}
	return owner.stream.Check(ctx)
}
