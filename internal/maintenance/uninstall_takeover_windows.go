//go:build windows

package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const maxUninstallPredecessors = 8

type uninstallTakeoverKey struct{}

// This capability is issued only after the original live control, mapped
// image and exited owner have been selected. JSON observations cannot issue it.
type uninstallTakeoverCapability struct {
	owner     *uninstallOwner
	control   safeio.PublicationProof
	input     *safeio.InputVersion
	image     *safeio.WindowsImageSource
	source    safeio.WindowsImageSourceFacts
	process   safeio.WindowsHandoffProcess
	record    runtimeUninstall
	unstarted bool
}

type uninstallOwnerPredecessor struct {
	Reference   UninstallHandoffRef                `json:"reference"`
	Publication safeio.WindowsUninstallPublication `json:"publication"`
	Control     safeio.PublicationProof            `json:"control"`
	// No Issue proves no process start, but helper creation before Issue is
	// unknown. This grants no file retirement and cannot prove cleanup complete.
	Unstarted bool `json:"unstarted,omitempty"`
}

func (o *uninstallOwner) issuedUninstallPublication() (safeio.WindowsUninstallPublication, error) {
	var publication safeio.WindowsUninstallPublication
	issued, grants := 0, 0
	for _, event := range o.events {
		if event.Kind == "handoff-issued" && event.Publication != nil {
			publication = *event.Publication
			issued++
		}
		if event.Kind == "child-granted" && event.Child != nil {
			grants++
		}
	}
	if issued != 1 || grants != 1 {
		return publication, safeio.ErrChanged
	}
	return publication, nil
}

func (o *uninstallOwner) checkUninstallWritersExited(ctx context.Context) error {
	_, err := o.checkUninstallProducerExited(ctx)
	return err
}

func (o *uninstallOwner) checkUninstallProducerExited(ctx context.Context) (bool, error) {
	if err := o.verifyRecovery(ctx); err != nil {
		return false, err
	}
	issues, grants := 0, 0
	for _, event := range o.events {
		if event.Kind == "handoff-issued" {
			issues++
		}
		if event.Kind == "child-granted" {
			grants++
		}
	}
	unstarted := issues == 0 && grants == 0
	if !unstarted && (issues != 1 || grants != 1) {
		return false, safeio.ErrChanged
	}
	processes := []safeio.WindowsUninstallProcess{o.header.Parent}
	for _, event := range o.events {
		if event.Kind == "child-granted" && event.Child != nil {
			processes = append(processes, *event.Child)
		}
	}
	for _, process := range processes {
		alive, err := safeio.WindowsHandoffProcessAlive(safeio.WindowsHandoffProcess{PID: process.PID, Created: process.Created})
		if err != nil || alive {
			return false, errors.Join(errors.New("original uninstall process still controls the operation"), err)
		}
	}
	// The native producer persists Issue before its first process-start
	// attempt. A valid complete stream with no Issue is stronger than a
	// missing grant: no process could have been started by this producer.
	return unstarted, o.stream.Check(ctx)
}

func checkUninstallTakeoverImage(ctx context.Context, store *safeio.Store, record runtimeUninstall, source safeio.WindowsImageSourceFacts) error {
	if record.Settled {
		return safeio.ErrChanged
	}
	if err := record.validate(store); err != nil {
		return err
	}
	id, err := releaseDirectoryID(ctx, store, ".")
	if err != nil || id != record.Directory {
		return errors.Join(safeio.ErrChanged, err)
	}
	for _, item := range record.Items {
		if item.NativeID != source.ID {
			continue
		}
		if item.Captured || item.Disposed || item.WindowsOriginal == nil || item.Digest != source.SHA256 {
			return safeio.ErrChanged
		}
		_, selected, err := store.SelectInput(ctx, item.Path, 64*1024*1024, safeio.InputPrivateState)
		if err != nil {
			return err
		}
		return errors.Join(store.CheckWindowsRetirementFile(ctx, *item.WindowsOriginal, item.Path, selected), selected.Close())
	}
	return safeio.ErrChanged
}

func (c *uninstallTakeoverCapability) check(ctx context.Context, store *safeio.Store, record runtimeUninstall) error {
	if c == nil || c.owner == nil || c.input == nil || c.image == nil || !uninstallRecordOwnerIs(record, c.owner.ref) || !reflect.DeepEqual(record, c.record) {
		return safeio.ErrChanged
	}
	self, err := safeio.CurrentWindowsHandoffProcess()
	if err != nil || self != c.process {
		return errors.Join(safeio.ErrChanged, err)
	}
	_, source, err := c.image.Snapshot(ctx)
	if err != nil || source != c.source || source.SHA256 != c.owner.header.Source.SHA256 {
		return errors.Join(safeio.ErrChanged, err)
	}
	if err := errors.Join(c.owner.checkUninstallWritersExited(ctx), checkUninstallControlInput(ctx, c.owner.parent, c.control, c.input)); err != nil {
		return err
	}
	if c.unstarted {
		if err := record.validate(store); err != nil {
			return err
		}
		id, err := releaseDirectoryID(ctx, store, ".")
		if err != nil || id != record.Directory {
			return errors.Join(safeio.ErrChanged, err)
		}
		return nil
	}
	return checkUninstallTakeoverImage(ctx, store, record, source)
}

func (c *uninstallTakeoverCapability) predecessors(ctx context.Context) ([]uninstallOwnerPredecessor, error) {
	publication, err := c.owner.issuedUninstallPublication()
	if err != nil && !c.unstarted {
		return nil, err
	}
	if c.unstarted {
		publication = safeio.WindowsUninstallPublication{}
	}
	values := []uninstallOwnerPredecessor{{Reference: c.owner.ref, Publication: publication, Control: c.control, Unstarted: c.unstarted}}
	values = append(values, c.owner.header.Predecessors...)
	if len(values) > maxUninstallPredecessors {
		if uninstallPredecessorCreationUnknown(values) {
			return nil, errors.New("original uninstall continuation reached its bound with unconfirmed helper creation; retain the scene for review")
		}
		return nil, errors.New("original uninstall continuation chain reached its bound; use verified standalone recovery")
	}
	if err := checkUninstallPredecessors(ctx, c.owner.parent, c.owner.header.Request, c.owner.header.Directory, c.owner.header.Source.SHA256, values); err != nil {
		return nil, err
	}
	return values, nil
}

func predecessorArtifactKey(reference UninstallHandoffRef, path string) string {
	return reference.Stream.HeaderProof.FileID + ":" + strings.ToLower(path)
}

func validateUninstallPredecessorShape(parent *safeio.Store, reference UninstallHandoffRef, header uninstallOwnerHeader) error {
	if len(header.Predecessors) > maxUninstallPredecessors {
		return safeio.ErrChanged
	}
	seenRefs := map[string]bool{reference.Stream.HeaderProof.FileID: true}
	seenPaths, seenIDs := map[string]bool{}, map[string]bool{}
	for _, value := range header.Predecessors {
		raw, err := json.Marshal(value.Reference)
		if err != nil || value.Reference.Format != uninstallOwnerFormat || value.Reference.Home != reference.Home || value.Reference.Directory != header.Directory ||
			value.Reference.Stream.HeaderProof.Root != parent.Fingerprint() || value.Reference.Stream.HeaderProof.FileID == "" || seenRefs[value.Reference.Stream.HeaderProof.FileID] ||
			value.Control.Root != parent.Fingerprint() || value.Control.Path != header.Uninstall.Path || value.Control.Mode != 0600 || value.Control.FileID == "" {
			return errors.Join(safeio.ErrChanged, err)
		}
		seenRefs[value.Reference.Stream.HeaderProof.FileID] = true
		if value.Unstarted {
			if !reflect.DeepEqual(value.Publication, safeio.WindowsUninstallPublication{}) {
				return safeio.ErrChanged
			}
			continue
		}
		if value.Publication.OwnerSHA256 != cleanupDigest(raw) || value.Publication.Home != reference.Home || value.Publication.ParentRoot != parent.Fingerprint() || value.Publication.Source.SHA256 != header.Source.SHA256 {
			return safeio.ErrChanged
		}
		for _, file := range []safeio.WindowsRetirementFile{value.Publication.Packet, value.Publication.Worker} {
			path := strings.ToLower(file.Path)
			if path == "" || file.ID == "" || seenPaths[path] || seenIDs[file.ID] {
				return safeio.ErrChanged
			}
			seenPaths[path], seenIDs[file.ID] = true, true
		}
	}
	return nil
}

func checkUninstallPredecessors(ctx context.Context, parent *safeio.Store, request uninstallHandoffRequest, directory, sourceSHA string, values []uninstallOwnerPredecessor) (returned error) {
	if len(values) > maxUninstallPredecessors {
		return safeio.ErrChanged
	}
	for i, value := range values {
		raw, err := json.Marshal(value.Reference)
		if err != nil {
			return err
		}
		owner, err := openUninstallOwner(ctx, parent, raw)
		if err != nil {
			return err
		}
		check := func() error {
			if !reflect.DeepEqual(owner.header.Request, request) || owner.header.Directory != directory || owner.header.Source.SHA256 != sourceSHA || !sameUninstallPredecessors(owner.header.Predecessors, values[i+1:]) {
				return safeio.ErrChanged
			}
			unstarted, err := owner.checkUninstallProducerExited(ctx)
			if err != nil || unstarted != value.Unstarted {
				return errors.Join(safeio.ErrChanged, err)
			}
			if !unstarted {
				publication, err := owner.issuedUninstallPublication()
				if err != nil || !reflect.DeepEqual(publication, value.Publication) {
					return errors.Join(safeio.ErrChanged, err)
				}
			}
			control, err := owner.latestControl(owner.header.Uninstall.Path)
			if err != nil || control != value.Control {
				return errors.Join(safeio.ErrChanged, err)
			}
			if err := owner.checkUninstallWritersExited(ctx); err != nil {
				return err
			}
			_, input, err := parent.SelectPublicationAnchorInput(ctx, value.Control, strictjson.MaxBytes)
			if err != nil {
				return fmt.Errorf("original predecessor control unavailable: %w", err)
			}
			return input.Close()
		}
		err = errors.Join(check(), owner.close())
		if err != nil {
			return err
		}
	}
	return nil
}

func uninstallPredecessorArtifactCount(values []uninstallOwnerPredecessor) int {
	count := 0
	for _, value := range values {
		if !value.Unstarted {
			count += 2
		}
	}
	return count
}

func uninstallPredecessorCreationUnknown(values []uninstallOwnerPredecessor) bool {
	for _, value := range values {
		if value.Unstarted {
			return true
		}
	}
	return false
}

func sameUninstallPredecessors(a, b []uninstallOwnerPredecessor) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !reflect.DeepEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

func uninstallRecordOwnerIs(record runtimeUninstall, reference UninstallHandoffRef) bool {
	if record.Successor != nil {
		return reflect.DeepEqual(*record.Successor, reference)
	}
	return record.Worker != nil && reflect.DeepEqual(*record.Worker, reference)
}

func adoptUninstallOwner(ctx context.Context, store *safeio.Store, journal uninstallJournal, record *runtimeUninstall, owner *uninstallOwner) (returned error) {
	if record.Worker == nil || record.Successor == nil || !reflect.DeepEqual(*record.Successor, owner.ref) || record.Directory != owner.header.Directory || record.Home != owner.ref.Home || len(owner.header.Predecessors) == 0 {
		return safeio.ErrChanged
	}
	found := false
	for _, previous := range owner.header.Predecessors {
		found = found || reflect.DeepEqual(previous.Reference, *record.Worker)
	}
	if !found {
		return safeio.ErrChanged
	}
	if err := checkUninstallPredecessors(ctx, journal.storage, owner.header.Request, owner.header.Directory, owner.header.Source.SHA256, owner.header.Predecessors); err != nil {
		return err
	}
	// The new parent issued this exact pre-transfer state. Only the pending
	// owner changes before the worker adopts it; item progress is immutable.
	raw, selected, err := journal.storage.SelectPublicationAnchorInput(ctx, owner.header.Uninstall, strictjson.MaxBytes)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, selected.Close()) }()
	var before runtimeUninstall
	if err := strictjson.Decode(raw, &before); err != nil {
		return err
	}
	actual := *record
	before.Successor, actual.Successor = nil, nil
	if !reflect.DeepEqual(before, actual) {
		return safeio.ErrChanged
	}
	proof, err := owner.latestControl(journal.name)
	if err != nil {
		return err
	}
	if err := journal.storage.CheckPublication(ctx, proof); err != nil {
		return err
	}
	record.Worker, record.Successor = &owner.ref, nil
	return journal.write(ctx, store, *record)
}
