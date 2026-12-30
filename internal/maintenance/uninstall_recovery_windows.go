//go:build windows

package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type uninstallRecoveryTerminalKey struct{}

// Only recovery selection creates this live capability. Serialized actor
// observations never recreate its retained original mapped image.
type uninstallRecoveryCapability struct {
	reference UninstallHandoffRef
	image     *safeio.WindowsImageSource
	process   safeio.WindowsHandoffProcess
	source    safeio.WindowsImageSourceFacts
}

func windowsUninstallRecoveryContext(ctx context.Context, opts UninstallOptions) (selected context.Context, close func() error, returned error) {
	close = func() error { return nil }
	parent, err := safeio.OpenInput(filepath.Dir(opts.Homes.RuntimeHome))
	if err != nil {
		return ctx, close, err
	}
	keep := false
	defer func() {
		if !keep {
			returned = errors.Join(returned, parent.Close())
		}
	}()
	raw, input, err := parent.SelectInput(ctx, runtimeUninstallControl(opts.Homes.RuntimeHome), strictjson.MaxBytes, safeio.InputPrivateState)
	if errors.Is(err, safeio.ErrFixedPending) {
		if err := recoverWindowsUninstallFixedControl(ctx, opts, parent); err != nil {
			return ctx, close, err
		}
		raw, input, err = parent.SelectInput(ctx, runtimeUninstallControl(opts.Homes.RuntimeHome), strictjson.MaxBytes, safeio.InputPrivateState)
	}
	if os.IsNotExist(err) {
		return ctx, close, nil
	}
	if err != nil {
		return ctx, close, err
	}
	retainInput := false
	defer func() {
		if !retainInput {
			returned = errors.Join(returned, input.Close())
		}
	}()
	var record runtimeUninstall
	if err := strictjson.Decode(raw, &record); err != nil {
		return ctx, close, err
	}
	if record.Worker == nil {
		return ctx, close, nil
	}
	image, err := safeio.AcquireWindowsImageSource(ctx, 64*1024*1024)
	if err != nil {
		return ctx, close, err
	}
	_, source, imageErr := image.Snapshot(ctx)
	defer func() {
		if !keep {
			returned = errors.Join(returned, image.Close())
		}
	}()
	if imageErr != nil {
		return ctx, close, imageErr
	}
	mappedRuntime := false
	for _, item := range record.Items {
		mappedRuntime = mappedRuntime || item.NativeID == source.ID
	}
	originalHomePresent := true
	replacementHomePresent := false
	if record.Settled {
		home, err := safeio.OpenInput(opts.Homes.RuntimeHome)
		if os.IsNotExist(err) {
			originalHomePresent = false
		} else if err != nil {
			return ctx, close, err
		} else {
			id, err := releaseDirectoryID(ctx, home, ".")
			err = errors.Join(err, home.Close())
			if err != nil {
				return ctx, close, err
			}
			originalHomePresent = id == record.Directory
			replacementHomePresent = !originalHomePresent
		}
	}
	selectedOwner := record.Worker
	if record.Successor != nil {
		selectedOwner = record.Successor
	}
	refRaw, err := json.Marshal(selectedOwner)
	if err != nil {
		return ctx, close, err
	}
	owner, err := openUninstallOwner(ctx, parent, refRaw)
	if err != nil {
		return ctx, close, err
	}
	defer func() {
		if !keep {
			returned = errors.Join(returned, owner.close())
		}
	}()
	if err := owner.verifyRecovery(ctx); err != nil {
		return ctx, close, err
	}
	producerUnstarted, err := owner.checkUninstallProducerExited(ctx)
	if err != nil {
		return ctx, close, err
	}
	request := owner.header.Request
	checkDead := func(ctx context.Context) error {
		alive, err := safeio.WindowsHandoffProcessAlive(safeio.WindowsHandoffProcess{PID: owner.header.Parent.PID, Created: owner.header.Parent.Created})
		if err != nil || alive {
			return errors.Join(errors.New("original uninstall parent still controls the operation"), err)
		}
		for _, event := range owner.events {
			if event.Kind == "child-granted" && event.Child != nil {
				alive, err := safeio.WindowsHandoffProcessAlive(safeio.WindowsHandoffProcess{PID: event.Child.PID, Created: event.Child.Created})
				if err != nil || alive {
					return errors.Join(errors.New("original uninstall child still controls the operation"), err)
				}
			}
		}
		return owner.stream.Check(ctx)
	}
	if err := checkDead(ctx); err != nil {
		return ctx, close, err
	}
	current, err := owner.latestControl(owner.header.Uninstall.Path)
	if err != nil {
		return ctx, close, err
	}
	if err := checkUninstallControlInput(ctx, parent, current, input); err != nil {
		return ctx, close, err
	}
	if record.Settled && replacementHomePresent {
		// A later installation at the same path has its own native root and
		// request. Authenticate the predecessor's completed cleanup before
		// allowing the normal journal selection to start a new transaction.
		// No recovery hooks or image capability from the predecessor survive.
		cleaned := false
		for _, event := range owner.events {
			cleaned = cleaned || event.Kind == "artifact-cleanup-complete"
		}
		if !cleaned {
			return ctx, close, errors.New("finish the original confirmed uninstall helper cleanup before uninstalling the new runtime")
		}
		if err := verifyUninstallCleanupCompletion(ctx, parent, owner); err != nil {
			return ctx, close, err
		}
		return ctx, close, nil
	}
	if !reflect.DeepEqual(request.Homes, opts.Homes) || request.Project != opts.Project || request.IncludeHost != opts.IncludeHostIntegrations || request.EnvironmentSHA256 != uninstallEnvironment(opts.Environment) {
		return ctx, close, safeio.ErrChanged
	}
	if record.Settled && opts.Purge && !request.Purge {
		// An ordinary self-uninstall may leave its authenticated, retired home
		// for a later purge. It is a new action only after the original worker
		// and cleanup have finished; none of the old recovery hooks are lent to
		// the new purge. Its ordinary inventory still validates every member.
		cleaned := false
		for _, event := range owner.events {
			cleaned = cleaned || event.Kind == "artifact-cleanup-complete"
		}
		if !cleaned {
			return ctx, close, errors.New("finish the original confirmed uninstall helper cleanup before starting purge")
		}
		if err := verifyUninstallCleanupCompletion(ctx, parent, owner); err != nil {
			return ctx, close, err
		}
		return ctx, close, nil
	}
	if request.Purge != opts.Purge {
		return ctx, close, safeio.ErrChanged
	}
	if err := safeio.CheckWindowsExecutingImageDigest(ctx, owner.header.Source.SHA256); err != nil {
		return ctx, close, err
	}
	self, err := safeio.CurrentWindowsHandoffProcess()
	if err != nil || source.SHA256 != owner.header.Source.SHA256 {
		return ctx, close, errors.Join(safeio.ErrChanged, err)
	}
	if mappedRuntime || producerUnstarted {
		if !originalHomePresent || record.Settled {
			return ctx, close, safeio.ErrChanged
		}
		home, err := safeio.OpenInput(opts.Homes.RuntimeHome)
		if err != nil {
			return ctx, close, err
		}
		if producerUnstarted {
			err = record.validate(home)
			if id, idErr := releaseDirectoryID(ctx, home, "."); idErr != nil || id != record.Directory {
				err = errors.Join(err, safeio.ErrChanged, idErr)
			}
		} else {
			err = checkUninstallTakeoverImage(ctx, home, record, source)
		}
		err = errors.Join(err, home.Close(), owner.checkUninstallWritersExited(ctx))
		if err != nil {
			return ctx, close, err
		}
		capability := &uninstallTakeoverCapability{owner: owner, control: current, input: input, image: image, source: source, process: self, record: record, unstarted: producerUnstarted}
		if _, err := capability.predecessors(ctx); err != nil {
			return ctx, close, err
		}
		keep, retainInput = true, true
		return context.WithValue(ctx, uninstallTakeoverKey{}, capability), func() error {
			return errors.Join(input.Close(), owner.close(), image.Close(), parent.Close())
		}, nil
	}
	capability := &uninstallRecoveryCapability{reference: owner.ref, image: image, process: self, source: source}
	hooks := uninstallHandoffHooks{}
	hooks.beforeControlWrite = func(ctx context.Context, store *safeio.Store, name string, input *safeio.InputVersion) error {
		if store.Fingerprint() != parent.Fingerprint() {
			return nil
		}
		p, err := owner.latestControl(name)
		if err != nil {
			if owner.header.Purge != nil && name == owner.header.Purge.Path {
				p = *owner.header.Purge
			} else if name == runtimePurgeControl(opts.Homes.RuntimeHome)+".progress" && input == nil {
				return nil
			} else {
				return err
			}
		}
		return checkUninstallControlInput(ctx, store, p, input)
	}
	hooks.publication = func(ctx context.Context, store *safeio.Store, name string, p safeio.PublicationProof) error {
		if store.Fingerprint() != parent.Fingerprint() {
			return nil
		}
		if name != owner.header.Uninstall.Path && (!request.Purge || name != owner.header.Purge.Path) && name != runtimePurgeControl(opts.Homes.RuntimeHome)+".progress" {
			return nil
		}
		if err := owner.append(ctx, uninstallOwnerEvent{Kind: "record-issued", Control: &p}); err != nil {
			return safeio.RetainIssuedPublication(p, err)
		}
		return nil
	}
	hooks.beforeRetire = func(ctx context.Context, store *safeio.Store, journal uninstallJournal, r *runtimeUninstall, _ UninstallOptions, _ *UninstallResult) error {
		if err := checkDead(ctx); err != nil {
			return err
		}
		if r.Successor != nil {
			if err := adoptUninstallOwner(ctx, store, journal, r, owner); err != nil {
				return err
			}
		}
		if r.Worker == nil || !reflect.DeepEqual(*r.Worker, owner.ref) || r.Directory != owner.header.Directory || r.Home != owner.ref.Home {
			return safeio.ErrChanged
		}
		if err := checkDead(ctx); err != nil {
			return err
		}
		p, err := owner.latestControl(journal.name)
		if err != nil {
			return err
		}
		return journal.storage.CheckPublication(ctx, p)
	}
	keep = true
	if err := input.Close(); err != nil {
		keep = false
		return ctx, close, err
	}
	selected = ctx
	if originalHomePresent {
		selected = context.WithValue(selected, uninstallHandoffKey{}, hooks)
	}
	selected = context.WithValue(selected, uninstallCleanupKey{}, owner.ref)
	selected = context.WithValue(selected, uninstallRecoveryTerminalKey{}, capability)
	return selected, func() error { return errors.Join(owner.close(), image.Close(), parent.Close()) }, nil
}
