package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/clipath"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/githooks"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const uninstallControl = installcoord.LegacyUninstallPath
const uninstallFormat = installcoord.UninstallFormat
const maxUninstallItems = 4*nativeinstall.StoreReleaseLimit + 24

type UninstallResult struct {
	UninstallPlan
	Removed          []string                `json:"removed"`
	RetiredHooks     []string                `json:"retired_hooks,omitempty"`
	RestoredHooks    []string                `json:"restored_hooks,omitempty"`
	DetachedTools    []string                `json:"detached_tools,omitempty"`
	RecoveryRequired bool                    `json:"recovery_required"`
	RecoveryPath     string                  `json:"recovery_path,omitempty"`
	Handoff          *UninstallHandoffResult `json:"handoff,omitempty"`
	HelperCleanup    string                  `json:"helper_cleanup,omitempty"`
}

type runtimeUninstall struct {
	Format       string                               `json:"format"`
	Home         string                               `json:"home_sha256"`
	Activation   string                               `json:"activation,omitempty"`
	Directory    string                               `json:"directory_id,omitempty"`
	Items        []uninstallItem                      `json:"items"`
	Settled      bool                                 `json:"settled"`
	Worker       *UninstallHandoffRef                 `json:"worker,omitempty"`
	Successor    *UninstallHandoffRef                 `json:"successor,omitempty"`
	ParentOrigin *installcoord.ParentOriginRetirement `json:"parent_origin,omitempty"`
}

type parentOriginRetirementLease interface {
	Check(context.Context) error
	Retire(context.Context) error
	Close() error
}

type uninstallItem struct {
	Path                string                             `json:"path"`
	NativeID            string                             `json:"native_id,omitempty"`
	Digest              string                             `json:"sha256,omitempty"`
	Mode                uint32                             `json:"mode,omitempty"`
	Link                *safeio.RuntimeLinkRetirement      `json:"link,omitempty"`
	Publication         *safeio.PublicationProof           `json:"publication,omitempty"`
	WindowsDirectory    *safeio.WindowsDirectoryRetirement `json:"windows_directory,omitempty"`
	WindowsOriginal     *safeio.WindowsRetirementFile      `json:"windows_original,omitempty"`
	OriginalPublication *safeio.PublicationProof           `json:"original_publication,omitempty"`
	DirectoryAnchor     string                             `json:"directory_anchor,omitempty"`
	Captured            bool                               `json:"captured"`
	Disposed            bool                               `json:"disposed"`
}

func uninstallRegular(name string) (int64, bool) {
	switch name {
	case nativeinstall.ReceiptPath, nativeinstall.StoreStatePath:
		return strictjson.MaxBytes, true
	case "source", "current":
		return strictjson.MaxBytes, runtime.GOOS == "windows"
	case "bin/tenetora.exe":
		return 64 * 1024 * 1024, runtime.GOOS == "windows"
	}
	parts := strings.Split(name, "/")
	if len(parts) < 3 || parts[0] != "releases" || safeio.ValidateComponent(parts[1]) != nil || len(parts[1]) < 67 || !cleanupHex(parts[1][len(parts[1])-64:]) {
		return 0, false
	}
	if len(parts) == 3 && parts[2] == "manifest.json" {
		return strictjson.MaxBytes, true
	}
	if len(parts) == 4 && parts[2] == "bin" {
		_, _, mode := cleanupFileLocation("", 1)
		return 64 * 1024 * 1024, (mode == 0700 && parts[3] == "tenetora") || (runtime.GOOS == "windows" && parts[3] == "tenetora.exe")
	}
	return 0, false
}

func uninstallLinkName(name string) bool {
	if name == "current" || name == "source" || name == "bin/tenetora" {
		return true
	}
	base, leaf := path.Dir(name), path.Base(name)
	if base != "." && base != "bin" {
		return false
	}
	for _, prefix := range []string{".tenetora-init-pub-", ".tenetora-write-"} {
		if raw, ok := strings.CutPrefix(leaf, prefix); ok {
			raw = strings.TrimSuffix(raw, "-before")
			return len(raw) == 32 && cleanupHex(raw+raw)
		}
	}
	return false
}

func (r runtimeUninstall) validate(store *safeio.Store) error {
	if r.Format != uninstallFormat || r.Home != store.Fingerprint() || len(r.Items) == 0 || len(r.Items) > maxUninstallItems {
		return safeio.ErrChanged
	}
	if r.Activation != "" && (runtime.GOOS != "windows" || r.Activation != nativeinstall.StoreActivationWindowsCurrent) {
		return safeio.ErrChanged
	}
	if r.ParentOrigin != nil {
		if runtime.GOOS != "windows" || r.Activation != nativeinstall.StoreActivationWindowsCurrent || r.ParentOrigin.Home != r.Home || r.ParentOrigin.Directory != r.Directory || r.Settled && !r.ParentOrigin.Retired {
			return safeio.ErrChanged
		}
		if err := validateUninstallParentOrigin(store, r); err != nil {
			return err
		}
	}
	if r.Worker != nil && (runtime.GOOS != "windows" || r.Worker.Format != "tenetora-windows-uninstall-owner-v1" || r.Worker.Home != r.Home || r.Worker.Directory != r.Directory || r.Worker.Stream.HeaderProof.Mode != 0600) {
		return safeio.ErrChanged
	}
	if r.Successor != nil && (r.Worker == nil || r.Settled || runtime.GOOS != "windows" || r.Successor.Format != "tenetora-windows-uninstall-owner-v1" || r.Successor.Home != r.Home || r.Successor.Directory != r.Directory || r.Successor.Stream.HeaderProof.Mode != 0600 || reflect.DeepEqual(r.Worker, r.Successor)) {
		return safeio.ErrChanged
	}
	seen := map[string]bool{}
	for _, item := range r.Items {
		if seen[item.Path] || r.Settled && !item.Disposed || item.Disposed && !item.Captured {
			return safeio.ErrChanged
		}
		seen[item.Path] = true
		if item.WindowsDirectory != nil {
			if runtime.GOOS != "windows" || r.Activation != nativeinstall.StoreActivationWindowsCurrent || item.WindowsDirectory.Path != item.Path || item.Link != nil || item.Publication != nil || item.WindowsOriginal != nil || item.OriginalPublication != nil || item.DirectoryAnchor != "" || store.ValidateWindowsDirectoryRetirement(*item.WindowsDirectory) != nil {
				return safeio.ErrChanged
			}
			continue
		}
		if item.Link != nil {
			if runtime.GOOS == "windows" || item.Link.Path != item.Path || item.Link.Root != r.Home || !uninstallLinkName(item.Path) || item.Publication != nil {
				return safeio.ErrChanged
			}
			continue
		}
		if _, valid := uninstallRegularItem(item); !valid || item.NativeID == "" || !cleanupHex(item.Digest) ||
			(item.Mode != 0600 && item.Mode != 0700) || (item.Captured && item.Publication == nil && item.WindowsOriginal == nil) {
			return safeio.ErrChanged
		}
		if p := item.Publication; p != nil && (p.Root != r.Home || p.Path != item.Path ||
			p.FileID != item.NativeID || p.SHA != item.Digest || p.Mode != item.Mode) {
			return safeio.ErrChanged
		}
		if r.Activation == nativeinstall.StoreActivationWindowsCurrent {
			p := item.WindowsOriginal
			if runtime.GOOS != "windows" || p == nil || p.Path != item.Path || p.ID != item.NativeID || p.SHA256 != item.Digest || !cleanupHex(p.Security) || len(p.Parents) == 0 || len(p.Parents) > 16 {
				return safeio.ErrChanged
			}
			if item.DirectoryAnchor != "" {
				found := false
				for _, other := range r.Items {
					if d := other.WindowsDirectory; d != nil && d.Path == item.DirectoryAnchor && d.Proof.Anchor == item.Path && d.Proof.AnchorFileID == item.NativeID {
						found = true
					}
				}
				if !found {
					return safeio.ErrChanged
				}
			}
			if origin := item.OriginalPublication; origin != nil {
				if store.ValidatePublicationProof(*origin) != nil || origin.Root != r.Home || origin.FileID != item.NativeID || origin.SHA != item.Digest || origin.Mode != item.Mode || (item.Path != origin.Path && item.Path != origin.Anchor && item.Path != origin.Temporary) {
					return safeio.ErrChanged
				}
			}
		} else if r.Activation != "" || item.WindowsOriginal != nil || item.OriginalPublication != nil || item.DirectoryAnchor != "" {
			return safeio.ErrChanged
		}
	}
	if r.Activation == nativeinstall.StoreActivationWindowsCurrent {
		for _, item := range r.Items {
			p := item.WindowsOriginal
			if p == nil {
				continue
			}
			if item.Publication != nil || p.OriginalChange <= 0 || p.Creation <= 0 || p.Write <= 0 || p.Change <= 0 || p.OriginalLinks == 0 || p.NativeStep > 32 {
				return safeio.ErrChanged
			}
			total, pending, disposed := 0, 0, 0
			for _, other := range r.Items {
				q := other.WindowsOriginal
				if q == nil || q.ID != p.ID {
					continue
				}
				copy := *q
				copy.Path = p.Path
				if !reflect.DeepEqual(copy, *p) {
					return safeio.ErrChanged
				}
				total++
				if other.Disposed {
					disposed++
				} else {
					pending++
				}
			}
			if total != int(p.OriginalLinks) || pending != int(p.Links) || disposed != int(p.NativeStep) {
				return safeio.ErrChanged
			}
		}
	}
	return nil
}

func uninstallRegularItem(item uninstallItem) (int64, bool) {
	if limit, ok := uninstallRegular(item.Path); ok {
		return limit, true
	}
	if runtime.GOOS == "windows" && item.WindowsOriginal != nil && (item.DirectoryAnchor != "" || item.OriginalPublication != nil) {
		return strictjson.MaxBytes, true
	}
	return 0, false
}

func runtimeUninstallControl(home string) string {
	return installcoord.RuntimeUninstallControl(home)
}

type uninstallJournal struct {
	storage   *safeio.Store
	name      string
	directory string
}

func selectUninstallJournal(ctx context.Context, store, parent *safeio.Store) (uninstallJournal, error) {
	id, err := releaseDirectoryID(ctx, store, ".")
	if err != nil {
		return uninstallJournal{}, err
	}
	namedID, err := releaseDirectoryID(ctx, parent, filepath.Base(store.Path()))
	if err != nil || namedID != id {
		return uninstallJournal{}, errors.Join(safeio.ErrChanged, err)
	}
	name := runtimeUninstallControl(store.Path())
	if _, err := store.EntryKind(uninstallControl); err == nil {
		if _, err := parent.EntryKind(name); !errors.Is(err, fs.ErrNotExist) {
			return uninstallJournal{}, errors.Join(safeio.ErrChanged, err)
		}
		return uninstallJournal{store, uninstallControl, id}, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return uninstallJournal{}, err
	}
	return uninstallJournal{parent, name, id}, nil
}

func pendingRuntimeRemoval(ctx context.Context, home string) (operation string, returned error) {
	parent, err := safeio.OpenInput(filepath.Dir(home))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	purge, _, pendingPurge, err := readPurge(ctx, parent, runtimePurgeControl(home), home)
	if pendingPurge != nil {
		err = errors.Join(err, pendingPurge.Close())
	}
	if err != nil {
		return "", err
	}
	if purge.Format != "" && !purge.Settled {
		return "purge", nil
	}
	store, err := safeio.OpenInput(home)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	journal, err := selectUninstallJournal(ctx, store, parent)
	if err != nil {
		return "", err
	}
	record, _, selected, err := journal.read(ctx, store)
	if selected != nil {
		err = errors.Join(err, selected.Close())
	}
	if err != nil {
		return "", err
	}
	if record.Format != "" && !record.Settled {
		return "uninstall", nil
	}
	return "", nil
}

func (j uninstallJournal) read(ctx context.Context, store *safeio.Store) (record runtimeUninstall, raw []byte, selected *safeio.InputVersion, err error) {
	raw, selected, err = j.storage.SelectInput(ctx, j.name, strictjson.MaxBytes, safeio.InputPrivateState)
	if errors.Is(err, fs.ErrNotExist) {
		return record, nil, nil, nil
	}
	if err != nil {
		return record, nil, nil, err
	}
	if err := strictjson.Decode(raw, &record); err != nil {
		return runtimeUninstall{}, nil, nil, errors.Join(err, selected.Close())
	}
	if err := record.validate(store); err != nil {
		return runtimeUninstall{}, nil, nil, errors.Join(err, selected.Close())
	}
	if record.Directory == "" && j.name == uninstallControl {
		return record, raw, selected, nil
	}
	if record.Directory == "" || record.Directory != j.directory && (!record.Settled || j.name == uninstallControl) {
		return runtimeUninstall{}, nil, nil, errors.Join(safeio.ErrChanged, selected.Close())
	}
	if record.Directory != j.directory {
		// Reinstallation can start a new transaction only after the older
		// one settled. Retain its exact input for the eventual replacement.
		record = runtimeUninstall{}
	}
	return record, raw, selected, nil
}

func (j uninstallJournal) write(ctx context.Context, store *safeio.Store, record runtimeUninstall) (returned error) {
	record.Directory = j.directory
	if err := record.validate(store); err != nil {
		return err
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	_, prior, selected, err := j.read(ctx, store)
	if err != nil {
		return err
	}
	if err := beforeUninstallControlWrite(ctx, j.storage, j.name, selected); err != nil {
		if selected != nil {
			return errors.Join(err, selected.Close())
		}
		return err
	}
	if selected == nil {
		err = j.storage.PublishModeContext(ctx, j.name, data, 0600, uninstallPublicationAuthorizers(ctx, j.storage, j.name)...)
	} else {
		defer func() { returned = errors.Join(returned, selected.Close()) }()
		err = j.storage.ReplaceInput(ctx, j.name, cleanupDigest(prior), 0600, selected, data, 0600, strictjson.MaxBytes, uninstallPublicationAuthorizers(ctx, j.storage, j.name)...)
	}
	if err != nil {
		return err
	}
	return j.storage.ConfirmFileDurable(ctx, j.name, cleanupDigest(data), strictjson.MaxBytes)
}

func checkRetiredRuntime(ctx context.Context, store *safeio.Store, record runtimeUninstall) error {
	if !record.Settled {
		return safeio.ErrChanged
	}
	if record.ParentOrigin != nil && !record.ParentOrigin.Retired {
		return safeio.ErrChanged
	}
	receipt := slices.IndexFunc(record.Items, func(item uninstallItem) bool {
		return item.Path == nativeinstall.ReceiptPath
	})
	if receipt < 0 || record.Items[receipt].Publication == nil && record.Items[receipt].WindowsOriginal == nil {
		return safeio.ErrChanged
	}
	// The retired receipt was a direct child of the original runtime home.
	// Its publication proof distinguishes that directory from a replacement.
	id, err := releaseDirectoryID(ctx, store, ".")
	parentID := ""
	if p := record.Items[receipt].Publication; p != nil {
		parentID = p.ParentID
	} else {
		parentID = record.Items[receipt].WindowsOriginal.Parents[0].ID
	}
	if err != nil || id != parentID {
		return errors.Join(safeio.ErrChanged, err)
	}
	for _, item := range record.Items {
		if err := checkUninstallItemAbsent(ctx, store, item); err != nil {
			return err
		}
	}
	return nil
}

func checkUninstallItemAbsent(ctx context.Context, store *safeio.Store, item uninstallItem) error {
	if p := item.WindowsOriginal; p != nil {
		if err := store.CheckWindowsRetirementParents(ctx, p.Path, p.Parents); err != nil {
			return err
		}
	}
	if p := item.WindowsDirectory; p != nil {
		if err := store.CheckWindowsRetirementParents(ctx, p.Path, p.Parents); err != nil {
			return err
		}
	}
	names := []string{item.Path}
	if d := item.WindowsDirectory; d != nil {
		names = append(names, d.Captured)
	}
	if p := item.Publication; p != nil {
		names = append(names, p.Anchor, p.Temporary)
	}
	if p := item.Link; p != nil {
		names = append(names, p.Captured)
	}
	for _, name := range names {
		if _, err := store.EntryMode(ctx, name); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	return nil
}

func selectUninstallInput(ctx context.Context, store *safeio.Store, name string, limit int64) (safeio.InputFacts, *safeio.InputVersion, error) {
	metadata, err := store.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
	if err != nil {
		return safeio.InputFacts{}, nil, err
	}
	defer metadata.Close()
	_, input, err := store.SelectInputFromMetadata(ctx, name, limit, metadata)
	if err != nil {
		return safeio.InputFacts{}, nil, err
	}
	facts, err := input.Facts()
	if err != nil {
		return facts, nil, errors.Join(err, input.Close())
	}
	return facts, input, nil
}

func prepareRuntimeUninstall(ctx context.Context, store *safeio.Store) (record runtimeUninstall, returned error) {
	return prepareRuntimeUninstallAuthorized(ctx, store, nil)
}

func prepareRuntimeUninstallAuthorized(ctx context.Context, store *safeio.Store, authorize func(runtimeUninstall) error) (record runtimeUninstall, returned error) {
	record = runtimeUninstall{Format: uninstallFormat, Home: store.Fingerprint()}
	selected, err := nativeinstall.SelectStore(ctx, store.Path())
	if err != nil {
		return record, err
	}
	defer func() { returned = errors.Join(returned, selected.Close()) }()
	if selected.Receipt.Activation == nativeinstall.StoreActivationWindowsCurrent {
		record, err = prepareWindowsCurrentUninstall(ctx, store, selected)
		if err != nil {
			return record, err
		}
		if err := selected.Check(ctx); err != nil {
			return record, err
		}
		if authorize != nil {
			if err := authorize(record); err != nil {
				return record, err
			}
		}
		return record, selected.Check(ctx)
	}
	links, err := selected.SelectRuntimeLinkRetirements(ctx)
	if err != nil {
		return record, err
	}
	current, releases, err := nativeinstall.ReadReleaseInventory(ctx, store.Path())
	if err != nil || current != selected.Receipt.ReleaseID {
		return record, errors.Join(safeio.ErrChanged, err)
	}
	if runtime.GOOS == "windows" {
		// Check the launcher before retiring other resources when it may
		// still be in use by the caller or another process.
		if err := addUninstallFile(ctx, store, &record, "bin/tenetora.exe"); err != nil {
			return record, err
		}
	}
	// Release manifests authenticate the native executable and locate the exact
	// path set. Verify each selected pair again before committing the journal.
	for _, release := range releases {
		if release.ID == current {
			continue
		}
		if err := addUninstallRelease(ctx, store, &record, release.ID); err != nil {
			return record, err
		}
	}
	// Retire inactive copies first. The normal launcher remains usable until
	// the transaction has a committed recovery record.
	for _, link := range links {
		if link.Path != "bin/tenetora" && link.Path != "source" && link.Path != "current" {
			record.Items = append(record.Items, uninstallItem{Path: link.Path, Link: &link})
		}
	}
	if runtime.GOOS == "windows" {
		for _, name := range []string{"source", "current"} {
			if err := addUninstallFile(ctx, store, &record, name); err != nil {
				return record, err
			}
		}
	}
	for _, name := range []string{"bin/tenetora", "source", "current"} {
		n := slices.IndexFunc(links, func(v safeio.RuntimeLinkRetirement) bool { return v.Path == name })
		if n >= 0 {
			record.Items = append(record.Items, uninstallItem{Path: name, Link: &links[n]})
		}
	}
	if err := addUninstallRelease(ctx, store, &record, current); err != nil {
		return record, err
	}
	if err := addUninstallFile(ctx, store, &record, nativeinstall.ReceiptPath); err != nil {
		return record, err
	}
	if _, err := store.EntryMode(ctx, nativeinstall.StoreStatePath); err == nil {
		if err := addUninstallFile(ctx, store, &record, nativeinstall.StoreStatePath); err != nil {
			return record, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return record, err
	}
	if err := errors.Join(record.validate(store), selected.Check(ctx)); err != nil {
		return record, err
	}
	if authorize != nil {
		if err := authorize(record); err != nil {
			return record, err
		}
	}
	return record, nil
}

func addUninstallRelease(ctx context.Context, store *safeio.Store, record *runtimeUninstall, id string) error {
	release, err := selectReleaseForCleanup(ctx, store, id)
	if err != nil {
		return err
	}
	if err := checkCleanupInventory(ctx, store, "releases/"+id, release); err != nil {
		return err
	}
	for index, file := range release.Files {
		name, _, mode := cleanupFileLocation("releases/"+id, index)
		record.Items = append(record.Items, uninstallItem{Path: name, NativeID: file.ID, Digest: file.Digest, Mode: uint32(mode)})
	}
	return nil
}

func addUninstallFile(ctx context.Context, store *safeio.Store, record *runtimeUninstall, name string) error {
	limit, valid := uninstallRegular(name)
	if !valid {
		return safeio.ErrChanged
	}
	facts, input, err := selectUninstallInput(ctx, store, name, limit)
	if err != nil {
		return err
	}
	mode := facts.Mode.Perm()
	if runtime.GOOS == "windows" {
		mode = 0600
	}
	if err := errors.Join(input.Check(ctx, store, name), input.Close()); err != nil {
		return err
	}
	record.Items = append(record.Items, uninstallItem{Path: name, NativeID: facts.NativeID, Digest: facts.SHA256, Mode: uint32(mode)})
	return nil
}

func retireUninstallItem(ctx context.Context, store *safeio.Store, journal uninstallJournal, record *runtimeUninstall, index int) (returned error) {
	item := &record.Items[index]
	defer func() {
		if returned != nil {
			returned = fmt.Errorf("uninstall item %s: %w", item.Path, returned)
		}
	}()
	if item.Disposed {
		return checkUninstallItemAbsent(ctx, store, *item)
	}
	if item.WindowsOriginal != nil {
		return retireWindowsUninstallFile(ctx, store, journal, record, index)
	}
	if !item.Captured {
		if item.WindowsDirectory != nil {
			if err := store.CaptureWindowsDirectoryRetirement(ctx, *item.WindowsDirectory); err != nil {
				return err
			}
		} else if item.Link != nil {
			if err := store.CaptureRuntimeLinkRetirement(ctx, *item.Link); err != nil {
				return err
			}
		} else {
			limit, _ := uninstallRegularItem(*item)
			if _, err := store.EntryMode(ctx, item.Path); err == nil {
				facts, input, err := selectUninstallInput(ctx, store, item.Path, limit)
				if err != nil {
					return err
				}
				if facts.NativeID != item.NativeID || facts.SHA256 != item.Digest {
					return errors.Join(safeio.ErrChanged, input.Close())
				}
				if err := checkWindowsUninstallInput(ctx, store, *record, index, item.Path, input); err != nil {
					return errors.Join(err, input.Close())
				}
				authorize := func(proof safeio.PublicationProof) error {
					item.Publication = &proof
					return journal.write(ctx, store, *record)
				}
				_, err = store.EnsureJournaledInputAnchor(ctx, item.Path, item.Digest, fs.FileMode(item.Mode), input, item.Publication, authorize)
				if err := errors.Join(err, input.Close()); err != nil {
					return err
				}
			} else if !errors.Is(err, fs.ErrNotExist) || item.Publication == nil {
				return errors.Join(safeio.ErrChanged, err)
			}
			if err := store.CaptureJournaledPublication(ctx, *item.Publication, limit); err != nil {
				return err
			}
		}
		item.Captured = true
		if err := journal.write(ctx, store, *record); err != nil {
			return err
		}
	}
	if item.Link != nil {
		if err := store.DiscardRuntimeLinkRetirement(ctx, *item.Link); err != nil {
			return err
		}
	} else if item.WindowsDirectory != nil {
		if err := store.DiscardWindowsDirectoryRetirement(ctx, *item.WindowsDirectory); err != nil {
			return err
		}
	} else {
		if _, err := store.EntryMode(ctx, item.Path); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(safeio.ErrChanged, err)
		}
		if err := store.CleanupPublication(ctx, *item.Publication); err != nil {
			return err
		}
	}
	item.Disposed = true
	return journal.write(ctx, store, *record)
}

func ApplyUninstall(ctx context.Context, opts UninstallOptions) (result UninstallResult, returned error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	defer func() {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			result.Status, result.RecoveryRequired = "partial", true
			returned = errors.Join(returned, err)
		}
	}()
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, finishWindowsUninstallCleanup(ctx, opts, &result)) }()
	result = UninstallResult{UninstallPlan: UninstallPlan{Status: "blocked", Operation: "uninstall", Home: opts.Homes.RuntimeHome, Purge: opts.Purge,
		IncludeHostIntegrations: opts.IncludeHostIntegrations}, Removed: []string{}}
	if opts.Purge {
		return applyPurge(ctx, opts)
	}
	started := false
	apply := func(lease *installcoord.Lease) (err error) {
		started = true
		home := opts.Homes.RuntimeHome
		parent := lease.ControlStore()
		purgeName := runtimePurgeControl(home)
		purge, _, purgeInput, err := readPurge(ctx, parent, purgeName, home)
		if purgeInput != nil {
			err = errors.Join(err, purgeInput.Close())
		}
		if err != nil {
			return err
		}
		if opts.purgeBefore == nil && purge.Format != "" && !purge.Settled {
			result.RecoveryRequired = true
			result.RecoveryPath = filepath.Join(parent.Path(), purgeName)
			return errors.New("purge recovery is pending; repeat the original confirmed purge command")
		}
		if opts.purgeBefore != nil && !reflect.DeepEqual(*opts.purgeBefore, purge) {
			return safeio.ErrChanged
		}
		store, err := safeio.Open(opts.Homes.RuntimeHome)
		if errors.Is(err, fs.ErrNotExist) {
			result.Status = "already-absent"
			return nil
		}
		if err != nil {
			return err
		}
		defer func() {
			if closeErr := store.Close(); closeErr != nil {
				err = errors.Join(err, fmt.Errorf("uninstall runtime store close: %w", closeErr))
			}
		}()
		if opts.expectedRuntimeDirectory != "" {
			id, err := releaseDirectoryID(ctx, store, ".")
			if err != nil || id != opts.expectedRuntimeDirectory {
				return errors.Join(safeio.ErrChanged, err)
			}
		}
		if _, err := store.RecoverFixed(ctx, uninstallControl); err != nil {
			return err
		}
		journal, err := selectUninstallJournal(ctx, store, lease.ControlStore())
		if err != nil {
			return err
		}
		record, _, selection, err := journal.read(ctx, store)
		if err != nil {
			return err
		}
		if record.Format != "" {
			result.RecoveryRequired = true
			result.RecoveryPath = journal.name
		}
		if selection != nil {
			if err := selection.Close(); err != nil {
				return err
			}
		}
		var parentOrigin parentOriginRetirementLease
		defer func() {
			if parentOrigin != nil {
				if closeErr := parentOrigin.Close(); closeErr != nil {
					err = errors.Join(err, closeErr)
					result.RecoveryRequired = true
					result.RecoveryPath = journal.name
					if result.Status == "applied" {
						result.Status = "partial"
					}
				}
			}
		}()
		if record.ParentOrigin != nil {
			parentOrigin, err = selectParentOriginRemoval(ctx, parent, store, journal, &record)
			if err != nil {
				return err
			}
		}
		if record.Settled {
			if err := checkRetiredRuntime(ctx, store, record); err != nil {
				return err
			}
			result.Status = "already-absent"
			result.RecoveryRequired = false
			result.RecoveryPath = ""
			return nil
		}
		if err := requireNoPendingReleaseCleanup(ctx, store); err != nil {
			return err
		}
		if opts.purgeBefore != nil && record.Format != "" {
			result.RecoveryRequired, result.RecoveryPath = true, journal.name
			if err := checkPurgeBeforeRuntimeResume(ctx, store, *opts.purgeBefore, record); err != nil {
				return err
			}
		}
		opts.runtimeRemovalRecovery = record.Format != ""
		plan, err := inspectUninstall(ctx, opts, false)
		if err != nil {
			return err
		}
		result.UninstallPlan = plan
		if record.Format != "" && len(plan.References) != 0 {
			result.RecoveryRequired, result.RecoveryPath = true, journal.name
			return errors.New("installation references appeared during uninstall recovery")
		}
		freshUninstall := false
		if record.Format == "" {
			if opts.IncludeHostIntegrations && plan.RuntimeVerified && len(plan.References) != 0 &&
				len(plan.Blockers) == 0 && canDetachUninstallReferences(plan.References) {
				for _, reference := range plan.References {
					if reference.Kind == "native-host" {
						now := time.Now().UTC()
						options := installunit.Options{Homes: opts.Homes, Root: plan.globalRoot, Environment: opts.Environment, Now: now}
						options.Scope = "global"
						if reference.Project != "" {
							options.Scope, options.Root = "project", reference.Project
						}
						if reference.Status != "registry-only" {
							status, needsRecovery, retireErr := detachNativeHost(ctx, reference.Tool, options, plan.projects)
							if retireErr != nil || status != "detached" {
								result.RecoveryRequired = needsRecovery
								return errors.Join(errors.New("native host detachment did not reach a verified terminal state: "+reference.Tool), retireErr)
							}
						}
						result.DetachedTools = append(result.DetachedTools, reference.Tool)
						registry := installregistry.Options{Homes: opts.Homes}
						var forgetErr error
						if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
							return err
						}
						if reference.Project == "" {
							_, forgetErr = installregistry.ForgetGlobals(ctx, registry, []string{reference.Tool}, now)
						} else {
							_, forgetErr = installregistry.ForgetProjectSurface(ctx, registry, reference.Project, reference.Tool, now)
						}
						if forgetErr != nil {
							result.RecoveryRequired = true
							return forgetErr
						}
						continue
					}
					outcome, retireErr := githooks.Retire(ctx, githooks.Options{Root: reference.Project, Homes: opts.Homes, Environment: opts.Environment})
					result.RetiredHooks = append(result.RetiredHooks, outcome.Retired...)
					result.RestoredHooks = append(result.RestoredHooks, outcome.Restored...)
					if retireErr != nil {
						result.RecoveryRequired = outcome.RecoveryRequired
						return retireErr
					}
				}
				plan, err = inspectUninstall(ctx, opts, false)
				if err != nil {
					return err
				}
				result.UninstallPlan = plan
			}
			if plan.Status != "planned" || !plan.RuntimeVerified || len(plan.Blockers) != 0 || len(plan.References) != 0 {
				return errors.New("uninstall requires a verified runtime and resolved host references")
			}
			if slices.ContainsFunc(plan.Profiles, func(profile clipath.ProfileRetirement) bool {
				return profile.Status == "planned" || profile.Status == "recovery-required"
			}) {
				result.Profiles, err = clipath.RetireProfiles(ctx, clipath.Options{
					Home: opts.Homes.RuntimeHome, UserHome: opts.Homes.UserHome,
				})
				if err != nil {
					if slices.ContainsFunc(result.Profiles, func(profile clipath.ProfileRetirement) bool { return profile.Status == "recovery-required" }) {
						result.RecoveryRequired, result.RecoveryPath = true, "state/go-v1/cli-path"
					}
					return err
				}
			}
			result.RecoveryRequired, result.RecoveryPath = true, journal.name
			record, err = prepareRuntimeUninstallAuthorized(ctx, store, func(prepared runtimeUninstall) error { return journal.write(ctx, store, prepared) })
			if err != nil {
				return err
			}
			freshUninstall = true
		}
		result.RecoveryRequired, result.RecoveryPath = true, journal.name
		if parentOrigin == nil && record.ParentOrigin != nil {
			parentOrigin, err = selectParentOriginRemoval(ctx, parent, store, journal, &record)
			if err != nil {
				return err
			}
		}
		if parentOrigin != nil {
			if err := parentOrigin.Check(ctx); err != nil {
				return err
			}
		}
		if err := beforeUninstallRetirement(ctx, store, journal, &record, opts, &result); err != nil {
			return err
		}
		if err := checkWindowsUninstallDeletePreflight(ctx, store, record, freshUninstall); err != nil {
			return err
		}
		for index := range record.Items {
			if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
				return err
			}
			if parentOrigin != nil {
				if err := parentOrigin.Check(ctx); err != nil {
					return err
				}
			}
			already := record.Items[index].Disposed
			if err := retireUninstallItem(ctx, store, journal, &record, index); err != nil {
				return err
			}
			if !already {
				result.Removed = append(result.Removed, filepath.Join(store.Path(), filepath.FromSlash(record.Items[index].Path)))
			}
		}
		for _, item := range record.Items {
			if err := checkUninstallItemAbsent(ctx, store, item); err != nil {
				return fmt.Errorf("uninstall postcondition %s: %w", item.Path, err)
			}
		}
		if parentOrigin != nil {
			if err := parentOrigin.Retire(ctx); err != nil {
				return err
			}
		}
		record.Settled = true
		if err := journal.write(ctx, store, record); err != nil {
			return fmt.Errorf("uninstall final journal: %w", err)
		}
		if parentOrigin != nil {
			if err := parentOrigin.Check(ctx); err != nil {
				return err
			}
		}
		result.Status = "applied"
		result.RecoveryRequired, result.RecoveryPath = false, ""
		return nil
	}
	control := runtimeUninstallControl(opts.Homes.RuntimeHome)
	run := func() error {
		return installmachine.WithStandaloneLeaseForRemoval(ctx, opts.Homes, []string{control}, apply)
	}
	returned = run()
	if !started && errors.Is(returned, safeio.ErrFixedPending) {
		recovered, err := recoverRuntimeParentProfiles(ctx, opts.Homes)
		if err != nil {
			returned = errors.Join(returned, err)
		} else if len(recovered) != 0 {
			returned = run()
		}
		for _, profile := range recovered {
			if profile.Status != "pending-removal" {
				result.Profiles = append(result.Profiles, profile)
			}
			if profile.Status == "recovery-required" {
				result.RecoveryRequired, result.RecoveryPath = true, "state/go-v1/cli-path"
			}
		}
	}
	if returned != nil {
		if UninstallHandoffReady(returned) {
			result.Status = "handoff-pending"
			result.RecoveryRequired = true
			return result, returned
		}
		result.Status = "blocked"
		if result.RecoveryRequired || len(result.Removed)+len(result.RetiredHooks)+len(result.RestoredHooks)+len(result.DetachedTools) != 0 ||
			slices.ContainsFunc(result.Profiles, func(profile clipath.ProfileRetirement) bool { return profile.Status == "removed" }) {
			result.Status = "partial"
		}
	}
	return result, returned
}

// A flat shell profile and the default runtime's machine control records
// share a parent. Its read fence can stop the general machine gate before it
// reaches the exact retirement recovery. Reuse the existing machine lease
// without creating any namespace and settle only the domain's recorded pair.
func recoverRuntimeParentProfiles(ctx context.Context, homes installregistry.Homes) (profiles []clipath.ProfileRetirement, returned error) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return nil, nil
	}
	target, err := installcoord.Capture(ctx, homes.RuntimeHome)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	lease, err := installcoord.OpenExisting(ctx, target, nil)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, lease.Close()) }()
	profiles, err = clipath.RecoverFlatProfileRetirements(ctx, clipath.Options{
		Home: homes.RuntimeHome, UserHome: homes.UserHome,
	})
	return profiles, errors.Join(err, lease.Check(ctx))
}

func detachNativeHost(ctx context.Context, tool string, options installunit.Options, projects []string) (string, bool, error) {
	switch tool {
	case "claude":
		result, err := installunit.ApplyClaudeRetirement(ctx, options, projects)
		return result.Status, result.RecoveryRequired, err
	case "codex":
		if options.Scope == "project" {
			result, err := installunit.ApplyCodexProjectRetirement(ctx, options)
			return result.Status, result.RecoveryRequired, err
		}
		result, err := installunit.ApplyCodexRetirement(ctx, options, projects)
		return result.Status, result.RecoveryRequired, err
	case "opencode":
		result, err := installunit.ApplyOpenCodeRetirement(ctx, options, projects)
		return result.Status, result.RecoveryRequired, err
	case "pi":
		result, err := installunit.ApplyPiRetirement(ctx, options, projects)
		return result.Status, result.RecoveryRequired, err
	case "cursor":
		result, err := installunit.ApplyCursorRetirement(ctx, options, projects)
		return result.Status, result.RecoveryRequired, err
	case "dsh":
		result, err := installunit.ApplyDSHRetirement(ctx, options)
		return result.Status, result.RecoveryRequired, err
	case "zcode":
		result, err := installunit.ApplyZCodeRetirement(ctx, options)
		return result.Status, result.RecoveryRequired, err
	default:
		return "", false, errors.New("unsupported native host detachment")
	}
}
