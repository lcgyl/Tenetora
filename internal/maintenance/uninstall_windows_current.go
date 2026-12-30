package maintenance

import (
	"context"
	"errors"
	"fmt"
	"path"
	"syscall"
	"time"

	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func prepareWindowsCurrentUninstall(ctx context.Context, store *safeio.Store, selected *nativeinstall.StoreSelection) (record runtimeUninstall, err error) {
	record = runtimeUninstall{Format: uninstallFormat, Home: store.Fingerprint(), Activation: nativeinstall.StoreActivationWindowsCurrent}
	original, err := selected.SelectWindowsCurrentRetirement(ctx)
	if err != nil {
		return record, err
	}
	record.ParentOrigin = original.ParentOrigin
	if record.ParentOrigin != nil {
		record.Directory = record.ParentOrigin.Directory
	}
	for _, entry := range original.Directories {
		entry := entry
		record.Items = append(record.Items, uninstallItem{Path: entry.Path, WindowsDirectory: &entry})
	}
	releases, err := selected.SelectedReleases(ctx)
	if err != nil {
		return record, err
	}
	current := selected.Receipt.ReleaseID
	for _, active := range []bool{false, true} {
		for _, release := range releases {
			if (release.ID == current) != active {
				continue
			}
			start := len(record.Items)
			if err := addUninstallRelease(ctx, store, &record, release.ID); err != nil {
				return record, err
			}
			for index := start; index < len(record.Items); index++ {
				if err := addWindowsUninstallOriginal(ctx, store, &record.Items[index]); err != nil {
					return record, err
				}
			}
		}
	}
	for _, p := range original.Publications {
		if err := addUninstallFile(ctx, store, &record, p.Path); err != nil {
			return record, err
		}
		item := &record.Items[len(record.Items)-1]
		p := p
		item.OriginalPublication = &p
		if err := addWindowsUninstallOriginal(ctx, store, item); err != nil {
			return record, err
		}
	}
	// State controls remain available for recovery/purge. Root anchors enter
	// this plan only through their exact original link/publication proof.
	for _, name := range selected.Regulars {
		item := uninstallItem{Path: name, Mode: 0600}
		for _, d := range original.Directories {
			if d.Proof.Anchor == name {
				item.DirectoryAnchor = d.Path
			}
		}
		for _, p := range original.Publications {
			if p.Anchor == name || p.Temporary == name {
				p := p
				item.OriginalPublication = &p
			}
		}
		if item.DirectoryAnchor == "" && item.OriginalPublication == nil {
			if path.Dir(name) != "." {
				continue
			}
			return record, safeio.ErrChanged
		}
		if err := addWindowsUninstallOriginal(ctx, store, &item); err != nil {
			return record, err
		}
		record.Items = append(record.Items, item)
	}
	if err := record.validate(store); err != nil {
		return record, err
	}
	for index, item := range record.Items {
		if item.WindowsOriginal == nil {
			continue
		}
		_, input, err := selectUninstallInput(ctx, store, item.Path, 64*1024*1024)
		if err != nil {
			return record, err
		}
		if err := errors.Join(checkWindowsUninstallInput(ctx, store, record, index, item.Path, input), input.Close()); err != nil {
			return record, err
		}
	}
	return record, selected.Check(ctx)
}

// checkWindowsUninstallDeletePreflight runs after the durable uninstall
// journal exists but before any runtime item is retired. A sharing violation
// therefore leaves a resumable record while preserving every public entry.
func checkWindowsUninstallDeletePreflight(ctx context.Context, store *safeio.Store, record runtimeUninstall, _ bool) error {
	if record.Activation != nativeinstall.StoreActivationWindowsCurrent {
		return nil
	}
	currentImageID, err := safeio.CurrentWindowsImageID(ctx)
	if err != nil {
		return err
	}
	for _, item := range record.Items {
		if item.Disposed || item.WindowsOriginal == nil {
			continue
		}
		// The running CLI can hold the release executable itself. Other
		// manifest/state reads belong to the controller's own inspection phase;
		// probing them here would collide with that read handle and reject a
		// clean transaction before the actual retirement boundary.
		if path.Base(item.Path) != "tenetora.exe" || path.Base(path.Dir(item.Path)) != "bin" {
			continue
		}
		if currentImageID != "" && currentImageID == item.WindowsOriginal.ID {
			continue
		}
		if err := store.CheckWindowsRetirementDelete(ctx, *item.WindowsOriginal, item.Path); err != nil {
			return err
		}
	}
	return nil
}

func addWindowsUninstallOriginal(ctx context.Context, store *safeio.Store, item *uninstallItem) error {
	facts, input, err := selectUninstallInput(ctx, store, item.Path, 64*1024*1024)
	if err != nil {
		return err
	}
	p, err := store.SelectWindowsRetirementFile(ctx, item.Path, input)
	err = errors.Join(err, input.Close())
	if err != nil {
		return err
	}
	if item.NativeID != "" && (item.NativeID != facts.NativeID || item.Digest != facts.SHA256) {
		return safeio.ErrChanged
	}
	item.NativeID, item.Digest, item.WindowsOriginal = facts.NativeID, facts.SHA256, &p
	return nil
}

func checkWindowsUninstallInput(ctx context.Context, store *safeio.Store, record runtimeUninstall, index int, name string, input *safeio.InputVersion) error {
	item := record.Items[index]
	if item.WindowsOriginal == nil {
		return nil
	}
	return store.CheckWindowsRetirementFile(ctx, *item.WindowsOriginal, name, input)
}

func advanceWindowsUninstallFile(ctx context.Context, store *safeio.Store, journal uninstallJournal, record *runtimeUninstall, p safeio.WindowsRetirementFile) error {
	found := false
	for index := range record.Items {
		item := &record.Items[index]
		if item.WindowsOriginal != nil && item.WindowsOriginal.ID == p.ID {
			item.WindowsOriginal.Change, item.WindowsOriginal.Links = p.Change, p.Links
			item.WindowsOriginal.NativeStep = p.NativeStep
			found = true
		}
	}
	if !found {
		return safeio.ErrChanged
	}
	return journal.write(ctx, store, *record)
}

func retireWindowsUninstallFile(ctx context.Context, store *safeio.Store, journal uninstallJournal, record *runtimeUninstall, index int) error {
	item := &record.Items[index]
	wasCaptured := item.Captured
	if !item.Captured {
		item.Captured = true
		if err := journal.write(ctx, store, *record); err != nil {
			return err
		}
	}
	names := []string{}
	for _, other := range record.Items {
		if other.WindowsOriginal != nil && other.NativeID == item.NativeID && !other.Disposed {
			names = append(names, other.Path)
		}
	}
	retirement := *item.WindowsOriginal
	if wasCaptured && item.Path == nativeinstall.ReceiptPath {
		if err := store.CheckWindowsRetirementRetry(ctx, retirement, names); err != nil {
			return err
		}
	}
	advance := func(next safeio.WindowsRetirementFile) error {
		item.Disposed = true
		return advanceWindowsUninstallFile(ctx, store, journal, record, next)
	}
	if item.Path != nativeinstall.ReceiptPath {
		return store.DiscardWindowsRetirementFile(ctx, retirement, names, advance)
	}
	var last error
	for attempt := 0; attempt < 30; attempt++ {
		last = store.DiscardWindowsRetirementFile(ctx, retirement, names, advance)
		if last == nil {
			return nil
		}
		last = fmt.Errorf("receipt retirement attempt %d: %w", attempt+1, last)
		var applied interface{ NamespaceApplied() bool }
		if errors.As(last, &applied) && applied.NamespaceApplied() {
			return last
		}
		if !errors.Is(last, syscall.Errno(32)) && !errors.Is(last, syscall.Errno(5)) {
			return last
		}
		select {
		case <-ctx.Done():
			return errors.Join(last, ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	return last
}
