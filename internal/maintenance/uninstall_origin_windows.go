//go:build windows

package maintenance

import (
	"context"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"io/fs"
	"path/filepath"
)

type windowsParentOriginRemoval struct {
	parent  *safeio.Store
	store   *safeio.Store
	journal uninstallJournal
	record  *runtimeUninstall
	held    *safeio.NativeLock
}

func validateUninstallParentOrigin(store *safeio.Store, record runtimeUninstall) (returned error) {
	if record.ParentOrigin == nil {
		return nil
	}
	parent, err := safeio.OpenInput(filepath.Dir(store.Path()))
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	return record.ParentOrigin.Validate(parent, store.Path(), record.Directory)
}

func selectParentOriginRemoval(ctx context.Context, parent, store *safeio.Store, journal uninstallJournal, record *runtimeUninstall) (parentOriginRetirementLease, error) {
	if record.ParentOrigin == nil {
		return nil, nil
	}
	if err := record.ParentOrigin.Validate(parent, store.Path(), record.Directory); err != nil {
		return nil, err
	}
	held, err := parent.LockExistingNative(ctx, record.ParentOrigin.Reference.Lock.Path)
	if err != nil {
		return nil, err
	}
	selected := &windowsParentOriginRemoval{parent: parent, store: store, journal: journal, record: record, held: held}
	if err := selected.Check(ctx); err != nil {
		return nil, errors.Join(err, held.Close())
	}
	return selected, nil
}

func (l *windowsParentOriginRemoval) Close() error { return l.held.Close() }

func (l *windowsParentOriginRemoval) Check(ctx context.Context) error {
	r := l.record.ParentOrigin
	if err := r.Validate(l.parent, l.store.Path(), l.record.Directory); err != nil {
		return err
	}
	if err := l.held.CheckWindowsFile(ctx, r.Reference.Lock); err != nil {
		return err
	}
	if err := l.parent.CheckWindowsRetirementParents(ctx, r.Reference.After.Path, r.Reference.Native.Parents); err != nil {
		return err
	}
	for _, alias := range r.Aliases {
		if !alias.Present || alias.Disposed {
			if _, err := l.parent.EntryKind(alias.Path); !errors.Is(err, fs.ErrNotExist) {
				return errors.Join(safeio.ErrChanged, err)
			}
			continue
		}
		// Once an alias has been retired, its original publication anchor may
		// itself be absent. The durable current native version remains the
		// authority; match its ID through metadata before reading any bytes.
		metadata, err := l.parent.SelectMetadata(ctx, alias.Path, safeio.MetadataPrivateOwned)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("%w: original origin alias is absent but its retirement step is unconfirmed; original evidence retained", safeio.ErrChanged)
			}
			return err
		}
		facts, err := metadata.Facts()
		if err != nil || facts.NativeID != r.Current.ID || facts.Kind != "file" {
			return errors.Join(safeio.ErrChanged, err, metadata.Close())
		}
		_, input, err := l.parent.SelectInputFromMetadata(ctx, alias.Path, strictjson.MaxBytes, metadata)
		err = errors.Join(err, metadata.Close())
		if err != nil {
			if input != nil {
				err = errors.Join(err, input.Close())
			}
			return err
		}
		check := l.parent.CheckWindowsRetirementFile(ctx, r.Current, alias.Path, input)
		if err := errors.Join(check, input.Close()); err != nil {
			return err
		}
	}
	return l.held.CheckWindowsFile(ctx, r.Reference.Lock)
}

func (l *windowsParentOriginRemoval) Retire(ctx context.Context) error {
	if err := l.Check(ctx); err != nil {
		return err
	}
	r := l.record.ParentOrigin
	if r.Retired {
		return nil
	}
	if !r.Started {
		r.Started = true
		if err := l.journal.write(ctx, l.store, *l.record); err != nil {
			return err
		}
	}
	for index := range r.Aliases {
		if err := l.Check(ctx); err != nil {
			return err
		}
		alias := &r.Aliases[index]
		if alias.Disposed {
			continue
		}
		if !alias.Present {
			alias.Disposed = true
			if err := l.journal.write(ctx, l.store, *l.record); err != nil {
				return err
			}
			continue
		}
		names := []string{}
		for _, pending := range r.Aliases {
			if pending.Present && !pending.Disposed {
				names = append(names, pending.Path)
			}
		}
		current := r.Current
		current.Path = alias.Path
		if err := l.parent.DiscardWindowsRetirementFile(ctx, current, names, func(next safeio.WindowsRetirementFile) error {
			alias.Disposed = true
			next.Path = r.Reference.Native.Path
			r.Current = next
			return l.journal.write(ctx, l.store, *l.record)
		}); err != nil {
			return err
		}
	}
	if err := l.Check(ctx); err != nil {
		return err
	}
	if r.Current.Links != 0 {
		return safeio.ErrChanged
	}
	if err := l.parent.ConfirmWindowsRetirementParentsDurable(ctx, r.Reference.After.Path, r.Reference.Native.Parents); err != nil {
		return err
	}
	if err := l.held.CheckWindowsFile(ctx, r.Reference.Lock); err != nil {
		return err
	}
	r.Retired = true
	if err := l.journal.write(ctx, l.store, *l.record); err != nil {
		return err
	}
	return l.Check(ctx)
}
