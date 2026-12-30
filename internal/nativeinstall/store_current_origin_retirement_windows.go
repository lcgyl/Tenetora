//go:build windows

package nativeinstall

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func selectWindowsParentOriginRetirement(ctx context.Context, i *nativeInspection, current *windowsCurrentStoreInspection) (record *installcoord.ParentOriginRetirement, returned error) {
	parent, err := safeio.Open(filepath.Dir(i.store.Path()))
	if err != nil {
		return nil, err
	}
	retained := false
	var lease *windowsCurrentOriginLease
	defer func() {
		if !retained {
			if lease != nil {
				returned = errors.Join(returned, lease.Close())
			}
			returned = errors.Join(returned, parent.Close())
		}
	}()
	state := current.state
	if state.Origin == nil {
		if _, err := parent.EntryKind(windowsOriginNameForStore(i.store)); !errors.Is(err, fs.ErrNotExist) {
			return nil, errors.Join(safeio.ErrChanged, err)
		}
		return nil, nil
	}
	if !state.Origin.Confirmed || state.Origin.Native == nil {
		return nil, safeio.ErrChanged
	}
	lease, err = openWindowsCurrentOriginLease(ctx, parent, i.store.Path(), windowsOriginPublication(current.descriptor, state), *state.Origin)
	if err != nil {
		return nil, err
	}
	if changed, err := lease.Confirm(ctx, nil); err != nil || changed {
		return nil, errors.Join(safeio.ErrChanged, err)
	}
	ref := *state.Origin
	record = &installcoord.ParentOriginRetirement{Format: installcoord.ParentOriginRetirementFormat, Parent: parent.Fingerprint(), Home: i.store.Fingerprint(), Directory: state.RootID, Reference: ref, Current: *ref.Native}
	for _, name := range []string{ref.After.Anchor, ref.After.Temporary, ref.After.Path} {
		alias := installcoord.OriginRetirementAlias{Path: name}
		_, err := parent.EntryKind(name)
		if errors.Is(err, fs.ErrNotExist) && name == ref.After.Temporary {
			record.Aliases = append(record.Aliases, alias)
			continue
		}
		if err != nil {
			return nil, err
		}
		_, input, err := parent.SelectPublicationInput(ctx, ref.After, name, strictjson.MaxBytes)
		if err != nil {
			return nil, err
		}
		check := parent.CheckWindowsRetirementFile(ctx, *ref.Native, name, input)
		if err := errors.Join(check, input.Close()); err != nil {
			return nil, err
		}
		alias.Present = true
		record.Aliases = append(record.Aliases, alias)
	}
	if err := record.Validate(parent, i.store.Path(), state.RootID); err != nil {
		return nil, err
	}
	if err := lease.Check(ctx); err != nil {
		return nil, err
	}
	i.extraChecks = append(i.extraChecks, lease.Check)
	i.extraCloses = append(i.extraCloses, lease.Close, parent.Close)
	retained = true
	return record, nil
}
