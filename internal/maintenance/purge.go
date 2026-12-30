package maintenance

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/clipath"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const purgeFormat = installcoord.PurgeFormat
const purgeItemLimit = 10000
const purgeJournalLimit = installcoord.PurgeJournalLimit

type purgeState struct {
	Format         string      `json:"format"`
	Home           string      `json:"home_sha256"`
	Directory      string      `json:"directory_id"`
	Items          []purgeItem `json:"items"`
	RuntimeRetired bool        `json:"runtime_retired,omitempty"`
	Ready          bool        `json:"ready"`
	Settled        bool        `json:"settled"`
}

type purgeItem struct {
	Path      string                   `json:"path"`
	ID        string                   `json:"id"`
	Directory bool                     `json:"directory"`
	SHA256    string                   `json:"sha256,omitempty"`
	Mode      uint32                   `json:"mode,omitempty"`
	Anchor    *safeio.PublicationProof `json:"anchor,omitempty"`
	Stream    *safeio.StreamRetirement `json:"stream,omitempty"`
	Captured  bool                     `json:"captured"`
	Disposed  bool                     `json:"disposed"`
}

// The initial inventory excludes runtime files. Older inventories recorded
// the retired phase by including the then in-home uninstall journal.
func (r purgeState) needsRuntimeUninstall() bool {
	return r.Format != "" && !r.Ready && !r.RuntimeRetired && !slices.ContainsFunc(r.Items, func(item purgeItem) bool {
		return item.Path == uninstallControl
	})
}

func runtimePurgeControl(home string) string {
	return installcoord.RuntimePurgeControl(home)
}

func preservePreparedPurgeData(before, after purgeState, runtimeRetired bool) error {
	if before.Directory != after.Directory {
		return safeio.ErrChanged
	}
	// Runtime uninstall may update its own journal, registry, host-unit
	// receipts and PATH records. Other retained data must still match.
	stable := func(item purgeItem) bool {
		if !runtimeRetired {
			return true
		}
		switch item.Path {
		case uninstallControl, installregistry.RegistryPath, "state", "state/go-v1":
			return false
		}
		return item.Path != "state/go-v1/install-units" && !strings.HasPrefix(item.Path, "state/go-v1/install-units/") &&
			item.Path != "state/go-v1/cli-path" && !strings.HasPrefix(item.Path, "state/go-v1/cli-path/")
	}
	original := make(map[string]purgeItem)
	for _, item := range before.Items {
		if stable(item) {
			original[item.Path] = item
		}
	}
	for _, item := range after.Items {
		if !stable(item) {
			continue
		}
		prior, exists := original[item.Path]
		if !exists {
			return safeio.ErrChanged
		}
		if item.Stream != nil && prior.Stream != nil {
			// A new observation selects a fresh private capture name. The
			// contents and identity must still match the original observation.
			stream := *item.Stream
			stream.Captured = prior.Stream.Captured
			item.Stream = &stream
		}
		if !purgeIdentityEqual(prior, item) {
			return safeio.ErrChanged
		}
		delete(original, item.Path)
	}
	if len(original) != 0 {
		return safeio.ErrChanged
	}
	return nil
}

func checkPurgeBeforeRuntimeResume(ctx context.Context, store *safeio.Store, before purgeState, uninstall runtimeUninstall) error {
	excluded := map[string]bool{uninstallControl: true}
	for _, item := range uninstall.Items {
		excluded[item.Path] = true
		if item.Link != nil {
			excluded[item.Link.Captured] = true
		}
		if item.WindowsDirectory != nil {
			excluded[item.WindowsDirectory.Captured] = true
		}
		if item.Publication != nil {
			excluded[item.Publication.Anchor] = true
			excluded[item.Publication.Temporary] = true
		}
	}
	current, err := preparePurge(ctx, store, excluded)
	if err != nil {
		return err
	}
	return preservePreparedPurgeData(before, current, true)
}

func purgeOwnedName(name string, directory bool) bool {
	// The observation writer may have died before issuing an ownership
	// record. Installation inspection can retain a private scratch entry,
	// but the name cannot authorize its deletion in a home-wide purge.
	if nativeinstall.IsObservationWriteTemporary(name) {
		return false
	}
	// The Windows private-runtime prepared control file is written by the
	// native publisher as part of the same fixed runtime image. It carries no
	// user data and is authenticated by the retired runtime journal.
	if runtime.GOOS == "windows" && name == safeio.PrivateRuntimePreparedPath {
		return true
	}
	top, rest, child := strings.Cut(name, "/")
	switch top {
	case "logs", "backups", "state":
		return child || directory
	case "bin", "releases":
		return directory && (!child || top == "releases" && rest != "")
	default:
		return false
	}
}

func (r purgeState) validate(home string) error {
	if r.Format != purgeFormat || r.Home != cleanupDigest([]byte(home)) || r.Directory == "" ||
		len(r.Items) > purgeItemLimit || r.Settled && !r.Ready {
		return safeio.ErrChanged
	}
	seen := map[string]bool{}
	for _, item := range r.Items {
		if len(item.Path) > 4096 || seen[item.Path] || !purgeOwnedName(item.Path, item.Directory) || item.ID == "" || r.Ready && !item.Disposed {
			return safeio.ErrChanged
		}
		seen[item.Path] = true
		for _, part := range strings.Split(item.Path, "/") {
			if safeio.ValidateComponent(part) != nil {
				return safeio.ErrChanged
			}
		}
		if item.Directory {
			if item.SHA256 != "" || item.Anchor != nil || item.Stream != nil || item.Captured {
				return safeio.ErrChanged
			}
			continue
		}
		if !cleanupHex(item.SHA256) || item.Mode > 0777 || item.Disposed && !item.Captured ||
			item.Captured && item.Anchor == nil && item.Stream == nil {
			return safeio.ErrChanged
		}
		if proof := item.Stream; proof != nil && (item.Anchor != nil || proof.Root != r.Home || proof.Path != item.Path ||
			proof.NativeID != item.ID || proof.SHA256 != item.SHA256 || proof.Mode.Perm() != fs.FileMode(item.Mode) || proof.Size <= 64*1024*1024) {
			return safeio.ErrChanged
		}
		if p := item.Anchor; p != nil && (p.Root != r.Home || p.Path != item.Path || p.FileID != item.ID || p.SHA != item.SHA256 || p.Mode != item.Mode) {
			return safeio.ErrChanged
		}
	}
	return nil
}

func readPurge(ctx context.Context, parent *safeio.Store, name, home string) (purgeState, []byte, *safeio.InputVersion, error) {
	var r purgeState
	raw, input, err := parent.SelectInput(ctx, name, purgeJournalLimit, safeio.InputPrivateState)
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil, nil, nil
	}
	if err != nil {
		return r, nil, nil, err
	}
	if err := strictjson.DecodeBounded(raw, &r, purgeJournalLimit); err != nil {
		return r, nil, nil, errors.Join(err, input.Close())
	}
	if err := r.validate(home); err != nil {
		return r, nil, nil, errors.Join(err, input.Close())
	}
	return r, raw, input, nil
}

func savePurge(ctx context.Context, parent *safeio.Store, name, home string, r purgeState) (returned error) {
	if err := r.validate(home); err != nil {
		return err
	}
	payload, err := json.Marshal(r)
	if err != nil || len(payload) > purgeJournalLimit {
		return errors.Join(errors.New("purge journal exceeds the supported evidence bound"), err)
	}
	_, old, input, err := readPurge(ctx, parent, name, home)
	if err != nil {
		return err
	}
	if err := beforeUninstallControlWrite(ctx, parent, name, input); err != nil {
		if input != nil {
			return errors.Join(err, input.Close())
		}
		return err
	}
	if input == nil {
		err = parent.PublishModeContext(ctx, name, payload, 0600, uninstallPublicationAuthorizers(ctx, parent, name)...)
	} else {
		defer func() { returned = errors.Join(returned, input.Close()) }()
		err = parent.ReplaceInput(ctx, name, cleanupDigest(old), 0600, input, payload, 0600, purgeJournalLimit, uninstallPublicationAuthorizers(ctx, parent, name)...)
	}
	if err != nil {
		return err
	}
	return parent.ConfirmFileDurable(ctx, name, cleanupDigest(payload), purgeJournalLimit)
}

func preparePurge(ctx context.Context, store *safeio.Store, runtimeFiles map[string]bool) (purgeState, error) {
	record := purgeState{Format: purgeFormat, Home: store.Fingerprint(), Items: []purgeItem{}}
	var err error
	record.Directory, err = releaseDirectoryID(ctx, store, ".")
	if err != nil {
		return record, err
	}
	var collect func(string, int) error
	collect = func(dir string, depth int) error {
		if depth > 64 {
			return errors.New("purge directory nesting exceeds its supported evidence bound")
		}
		remaining := purgeItemLimit - len(record.Items)
		var entries []fs.DirEntry
		var err error
		if dir == "." {
			entries, err = store.ReadRootDirBounded(ctx, remaining)
		} else {
			entries, err = store.ReadDirBounded(ctx, dir, remaining)
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if len(record.Items) >= purgeItemLimit {
				return errors.New("purge inventory exceeds its supported evidence bound")
			}
			name := path.Join(dir, entry.Name())
			if runtimeFiles[name] {
				continue
			}
			if !purgeOwnedName(name, entry.IsDir()) {
				return errors.New("unrecognized runtime-home entry must be preserved")
			}
			if entry.IsDir() {
				id, err := releaseDirectoryID(ctx, store, name)
				if err != nil {
					return err
				}
				if err := collect(name, depth+1); err != nil {
					return err
				}
				if len(record.Items) >= purgeItemLimit {
					return errors.New("purge inventory exceeds its supported evidence bound")
				}
				record.Items = append(record.Items, purgeItem{Path: name, ID: id, Directory: true})
				continue
			}
			metadata, err := store.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
			if err != nil {
				return err
			}
			factsAtSelection, err := metadata.Facts()
			if err := errors.Join(err, metadata.Close()); err != nil {
				return err
			}
			if factsAtSelection.Size > 64*1024*1024 {
				var nonce [16]byte
				if _, err := rand.Read(nonce[:]); err != nil {
					return err
				}
				proof, err := store.SelectStreamRetirement(ctx, name, ".tenetora-write-"+hex.EncodeToString(nonce[:]))
				if err != nil || proof.NativeID != factsAtSelection.NativeID {
					return errors.Join(safeio.ErrChanged, err)
				}
				record.Items = append(record.Items, purgeItem{
					Path: name, ID: proof.NativeID, SHA256: proof.SHA256, Mode: uint32(proof.Mode.Perm()), Stream: &proof,
				})
				continue
			}
			facts, input, err := selectUninstallInput(ctx, store, name, 64*1024*1024)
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
			record.Items = append(record.Items, purgeItem{Path: name, ID: facts.NativeID, SHA256: facts.SHA256, Mode: uint32(mode)})
		}
		return nil
	}
	if err := collect(".", 0); err != nil {
		return record, err
	}
	return record, record.validate(store.Path())
}

func preparePlannedPurge(ctx context.Context, store *safeio.Store, plan *UninstallPlan) (record purgeState, returned error) {
	defer func() {
		if returned != nil {
			plan.Status = "blocked"
			plan.Remove = plan.Remove[:0]
			plan.Blockers = append(plan.Blockers, "purge could not safely verify the runtime home inventory")
		}
	}()
	var files map[string]bool
	if plan.RuntimeVerified {
		selected, err := prepareRuntimeUninstall(ctx, store)
		if err != nil {
			return record, err
		}
		files = make(map[string]bool, len(selected.Items))
		for _, item := range selected.Items {
			files[item.Path] = true
		}
	} else if err := verifyRetiredPurge(ctx, store); err != nil {
		return record, err
	}
	record, err := preparePurge(ctx, store, files)
	if err == nil {
		plan.Preserved = []string{}
	}
	return record, err
}

func verifyRetiredPurge(ctx context.Context, store *safeio.Store) (returned error) {
	parent, err := safeio.OpenInput(filepath.Dir(store.Path()))
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	journal, err := selectUninstallJournal(ctx, store, parent)
	if err != nil {
		return err
	}
	record, _, selected, err := journal.read(ctx, store)
	if selected != nil {
		err = errors.Join(err, selected.Close())
	}
	if err != nil {
		return err
	}
	return checkRetiredRuntime(ctx, store, record)
}

func retirePurgeItem(ctx context.Context, store *safeio.Store, item *purgeItem, save func() error) (returned error) {
	defer func() {
		if returned != nil {
			returned = fmt.Errorf("purge item %s: %w", item.Path, returned)
		}
	}()
	if item.Disposed {
		return nil
	}
	if item.Directory {
		pinned, err := store.OpenDirectory(item.Path)
		if !errors.Is(err, fs.ErrNotExist) {
			if err != nil {
				return err
			}
			id, err := safeio.DirectoryIdentity(pinned)
			if err != nil || id != item.ID {
				return errors.Join(safeio.ErrChanged, err, pinned.Close())
			}
			if err := errors.Join(store.RemoveEmptyDirectoryForRemoval(ctx, item.Path, pinned), pinned.Close()); err != nil {
				return fmt.Errorf("purge directory %s: %w", item.Path, err)
			}
		}
	} else if item.Stream != nil {
		if !item.Captured {
			if err := store.CaptureStreamRetirement(ctx, *item.Stream); err != nil {
				return err
			}
			item.Captured = true
			if err := save(); err != nil {
				return err
			}
		}
		if err := store.DiscardStreamRetirement(ctx, *item.Stream); err != nil {
			return err
		}
	} else {
		const bound = 64 * 1024 * 1024
		if !item.Captured {
			if _, err := store.EntryMode(ctx, item.Path); err == nil {
				facts, input, err := selectUninstallInput(ctx, store, item.Path, bound)
				if err != nil {
					return err
				}
				if facts.NativeID != item.ID || facts.SHA256 != item.SHA256 {
					return errors.Join(safeio.ErrChanged, input.Close())
				}
				_, err = store.EnsureJournaledInputAnchor(ctx, item.Path, item.SHA256, fs.FileMode(item.Mode), input, item.Anchor, func(proof safeio.PublicationProof) error {
					item.Anchor = &proof
					return save()
				})
				if err := errors.Join(err, input.Close()); err != nil {
					return err
				}
			} else if !errors.Is(err, fs.ErrNotExist) || item.Anchor == nil {
				return errors.Join(safeio.ErrChanged, err)
			}
			if err := store.CaptureJournaledPublication(ctx, *item.Anchor, bound); err != nil {
				return err
			}
			item.Captured = true
			if err := save(); err != nil {
				return err
			}
		}
		if _, err := store.EntryMode(ctx, item.Path); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(safeio.ErrChanged, err)
		}
		if err := store.CleanupPublication(ctx, *item.Anchor); err != nil {
			return err
		}
	}
	item.Disposed = true
	return save()
}

func applyPurge(ctx context.Context, opts UninstallOptions) (result UninstallResult, returned error) {
	home := opts.Homes.RuntimeHome
	result = UninstallResult{UninstallPlan: UninstallPlan{Status: "blocked", Operation: "uninstall", Purge: true, Home: home,
		IncludeHostIntegrations: opts.IncludeHostIntegrations}, Removed: []string{}}
	parent, err := safeio.Open(filepath.Dir(home))
	if err != nil {
		return result, err
	}
	defer func() {
		if closeErr := parent.Close(); closeErr != nil {
			returned = errors.Join(returned, fmt.Errorf("purge parent close: %w", closeErr))
		}
	}()
	control := runtimePurgeControl(home)
	controlNames := []string{control, control + ".progress", runtimeUninstallControl(home)}
	recoverControl := func() error {
		return installmachine.RecoverStandalonePublications(ctx, opts.Homes, controlNames)
	}
	var recoveredProfiles []clipath.ProfileRetirement
	initialErr := recoverControl()
	if errors.Is(initialErr, safeio.ErrFixedPending) {
		recovered, err := recoverRuntimeParentProfiles(ctx, opts.Homes)
		if err != nil {
			initialErr = errors.Join(initialErr, err)
		} else if len(recovered) != 0 {
			initialErr = recoverControl()
		}
		for _, profile := range recovered {
			if profile.Status != "pending-removal" {
				recoveredProfiles = append(recoveredProfiles, profile)
			}
		}
	}
	if initialErr != nil {
		result.Profiles = recoveredProfiles
		result.RecoveryRequired = true
		result.RecoveryPath = filepath.Join(parent.Path(), control)
		return result, initialErr
	}
	prior, priorRaw, input, err := readPurge(ctx, parent, control, home)
	if err != nil {
		return result, err
	}
	if input != nil {
		if err := input.Close(); err != nil {
			return result, err
		}
	}
	newAction := prior.Format == ""
	if prior.Settled {
		if id, err := releaseDirectoryID(ctx, parent, filepath.Base(home)); err == nil {
			newAction = id != prior.Directory
		} else if !errors.Is(err, fs.ErrNotExist) {
			return result, err
		}
	}
	resumingUninstall := prior.needsRuntimeUninstall()
	if newAction || resumingUninstall {
		if resumingUninstall {
			result.RecoveryRequired, result.RecoveryPath = true, filepath.Join(parent.Path(), control)
			result.Status = "partial"
		}
		var runtimeDirectory string
		selectedPurge := prior
		prepareErr := installmachine.WithMaintenanceLease(ctx, opts.Homes, func() (returned error) {
			_, currentRaw, current, err := readPurge(ctx, parent, control, home)
			if current != nil {
				err = errors.Join(err, current.Close())
			}
			if err != nil || !bytes.Equal(currentRaw, priorRaw) {
				return errors.Join(safeio.ErrChanged, err)
			}
			store, err := safeio.Open(home)
			if err != nil {
				return err
			}
			defer func() { returned = errors.Join(returned, store.Close()) }()
			runtimeDirectory, err = releaseDirectoryID(ctx, store, ".")
			if err != nil || resumingUninstall && runtimeDirectory != prior.Directory || prior.Settled && runtimeDirectory == prior.Directory {
				return errors.Join(safeio.ErrChanged, err)
			}
			if err := requireNoPendingReleaseCleanup(ctx, store); err != nil {
				return err
			}
			if resumingUninstall {
				// The interrupted uninstall may have left its own control
				// publication pending. Settle it before selecting the phase.
				if _, err := store.RecoverFixed(ctx, uninstallControl); err != nil {
					return err
				}
			}
			journal, err := selectUninstallJournal(ctx, store, parent)
			if err != nil {
				return err
			}
			uninstall, _, previous, err := journal.read(ctx, store)
			if previous != nil {
				err = errors.Join(err, previous.Close())
			}
			if err != nil {
				return err
			}
			if uninstall.Format != "" && !uninstall.Settled {
				if !resumingUninstall {
					return errors.New("finish the pending runtime uninstall before starting a purge")
				}
				return nil
			}
			if uninstall.Settled && resumingUninstall {
				return checkRetiredRuntime(ctx, store, uninstall)
			}
			plan, err := inspectUninstall(ctx, opts, false)
			if err != nil {
				return err
			}
			result.UninstallPlan = plan
			if plan.Status != "planned" || !plan.RuntimeVerified && !uninstall.Settled {
				if resumingUninstall {
					result.Status = "partial"
				}
				return errors.New("purge requires a verified installation with no unrecognized entries or unresolved references")
			}
			prepared, err := preparePlannedPurge(ctx, store, &result.UninstallPlan)
			if err != nil {
				return err
			}
			if resumingUninstall {
				return preservePreparedPurgeData(prior, prepared, false)
			}
			if err := savePurge(ctx, parent, control, home, prepared); err != nil {
				return err
			}
			selectedPurge = prepared
			result.RecoveryRequired, result.RecoveryPath = true, filepath.Join(parent.Path(), control)
			return nil
		})
		if prepareErr != nil {
			if !resumingUninstall && runtimeDirectory == "" && errors.Is(prepareErr, fs.ErrNotExist) {
				result.Status = "already-absent"
				return result, nil
			}
			result.Status = "blocked"
			if result.RecoveryRequired {
				result.Status = "partial"
			}
			return result, prepareErr
		}
		regular := opts
		regular.Purge = false
		regular.expectedRuntimeDirectory = runtimeDirectory
		regular.purgeBefore = &selectedPurge
		retired, err := ApplyUninstall(ctx, regular)
		retired.Profiles = append(recoveredProfiles, retired.Profiles...)
		if err != nil {
			retired.Purge = true
			if result.RecoveryRequired && !retired.RecoveryRequired {
				retired.RecoveryRequired, retired.RecoveryPath, retired.Status = true, result.RecoveryPath, "partial"
			}
			return retired, err
		}
		result.Removed = retired.Removed
		result.Profiles = retired.Profiles
		result.RetiredHooks, result.RestoredHooks, result.DetachedTools = retired.RetiredHooks, retired.RestoredHooks, retired.DetachedTools
	}

	returned = installmachine.WithStandaloneLeaseForRemoval(ctx, opts.Homes, controlNames, func(lease *installcoord.Lease) (err error) {
		freshParent := lease.ControlStore()
		record, _, selected, err := readPurge(ctx, freshParent, control, home)
		if err != nil {
			return err
		}
		if selected != nil {
			if err := selected.Close(); err != nil {
				return err
			}
		}
		// The purge owns this home for removal, so its own readers must allow a
		// concurrent DELETE. OpenRemovalInputRoot keeps every ownership/content
		// fence while sharing DELETE, which is required to retire the empty root.
		store, err := safeio.OpenRemovalInputRoot(home)
		if errors.Is(err, fs.ErrNotExist) {
			if record.Settled {
				result.Status = "already-absent"
			} else if record.Ready {
				record.Settled = true
				if err := savePurge(ctx, freshParent, control, home, record); err != nil {
					return err
				}
				result.Status = "applied"
			} else if record.Format == "" {
				result.Status = "already-absent"
			} else {
				return safeio.ErrChanged
			}
			return nil
		}
		if err != nil {
			return err
		}
		defer func() {
			if store != nil {
				err = errors.Join(err, store.Close())
			}
		}()
		if record.Settled {
			id, checkErr := releaseDirectoryID(ctx, store, ".")
			if checkErr != nil || !newAction || id == record.Directory {
				return errors.Join(errors.New("a new home occupies the completed purge locator"), checkErr)
			}
			record = purgeState{}
		}
		if record.Format == "" || record.needsRuntimeUninstall() {
			journal, err := selectUninstallJournal(ctx, store, freshParent)
			if err != nil {
				return err
			}
			uninstalled, _, priorInput, err := journal.read(ctx, store)
			if priorInput != nil {
				err = errors.Join(err, priorInput.Close())
			}
			if err != nil {
				return err
			}
			if err := checkRetiredRuntime(ctx, store, uninstalled); err != nil {
				return err
			}
			prepared, err := preparePurge(ctx, store, nil)
			if err != nil {
				return err
			}
			if record.Format != "" {
				if err := preservePreparedPurgeData(record, prepared, true); err != nil {
					return err
				}
			}
			prepared.RuntimeRetired = true
			record = prepared
		}
		// The retained root handle must share DELETE so the final disposition
		// can retire the same directory that this selection pins.
		homeParent, parentErr := safeio.OpenInput(filepath.Dir(home))
		if parentErr != nil {
			return parentErr
		}
		defer func() {
			if homeParent != nil {
				err = errors.Join(err, homeParent.Close())
			}
		}()
		root, err := homeParent.OpenDirectory(filepath.Base(home))
		if err != nil {
			return err
		}
		defer func() {
			if root != nil {
				err = errors.Join(err, root.Close())
			}
		}()
		id, err := safeio.DirectoryIdentity(root)
		storeID, stateErr := releaseDirectoryID(ctx, store, ".")
		if err != nil || stateErr != nil || id != record.Directory || storeID != record.Directory {
			return errors.Join(safeio.ErrChanged, err, stateErr)
		}
		result.RecoveryRequired, result.RecoveryPath = true, filepath.Join(freshParent.Path(), control)
		save := func() error { return savePurge(ctx, freshParent, control, home, record) }
		if err := save(); err != nil {
			return err
		}
		if !record.Ready {
			if err := performPurgeInventory(ctx, store, freshParent, control+".progress", record); err != nil {
				return err
			}
		}
		record.Items = nil
		record.Ready = true
		if err := save(); err != nil {
			return err
		}
		// The home store still holds the directory open for metadata reads.
		// Release it before asking Windows to delete the same directory.
		closeErr := store.Close()
		store = nil
		if closeErr != nil {
			return closeErr
		}
		if err := freshParent.RemoveEmptyDirectoryForRemoval(ctx, filepath.Base(home), root); err != nil {
			return fmt.Errorf("purge runtime root: %w", err)
		}
		record.Settled = true
		if err := save(); err != nil {
			return fmt.Errorf("purge settled journal: %w", err)
		}
		result.Removed = append(result.Removed, home)
		result.Status = "applied"
		result.RecoveryRequired, result.RecoveryPath = false, ""
		return nil
	})
	if returned != nil {
		result.Status = "blocked"
		if result.RecoveryRequired || len(result.Removed) != 0 {
			result.Status = "partial"
		}
	}
	return result, returned
}
