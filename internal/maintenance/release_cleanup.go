package maintenance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const releaseCleanupPath = installcoord.ReleaseCleanupPath
const cleanupDirectory = "state/go-v1/release-cleanup"
const retiredRelease = cleanupDirectory + "/retired"
const releaseCleanupFormat = installcoord.ReleaseCleanupFormat

type ReleaseCleanupResult struct {
	ReleasePlan
	Removed          []string `json:"removed"`
	RecoveryRequired bool     `json:"recovery_required"`
	RecoveryPath     string   `json:"recovery_path,omitempty"`
}

type releaseCleanup struct {
	Format      string        `json:"format"`
	Home        string        `json:"home_sha256"`
	ID          string        `json:"release_id"`
	DirectoryID string        `json:"directory_id"`
	BinID       string        `json:"bin_id"`
	Files       []retiredFile `json:"files"`
	Settled     bool          `json:"settled"`
}

type retiredFile struct {
	ID          string                        `json:"id"`
	Digest      string                        `json:"sha256"`
	Publication *safeio.PublicationProof      `json:"publication,omitempty"`
	Native      *safeio.WindowsRetirementFile `json:"native,omitempty"`
	Captured    bool                          `json:"captured,omitempty"`
	Disposed    bool                          `json:"disposed,omitempty"`
}

func cleanupFileLocation(root string, index int) (name string, limit int64, mode fs.FileMode) {
	if index == 0 {
		return root + "/manifest.json", strictjson.MaxBytes, 0600
	}
	if runtime.GOOS == "windows" {
		return root + "/bin/tenetora.exe", 64 * 1024 * 1024, 0600
	}
	return root + "/bin/tenetora", 64 * 1024 * 1024, 0700
}

func cleanupDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func cleanupHex(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == 32 && strings.ToLower(value) == value
}

func (r releaseCleanup) validate(store *safeio.Store) error {
	if r.Format != releaseCleanupFormat || r.Home != store.Fingerprint() || !cleanupHex(r.Home) ||
		len(r.ID) < 67 || safeio.ValidateComponent(r.ID) != nil || len(r.Files) != 2 ||
		r.DirectoryID == "" || r.BinID == "" || r.DirectoryID == r.BinID ||
		!strings.HasSuffix(r.ID, "-"+r.Files[0].Digest) {
		return safeio.ErrChanged
	}
	for index, file := range r.Files {
		name, _, mode := cleanupFileLocation(retiredRelease, index)
		if file.ID == "" || !cleanupHex(file.Digest) || (r.Settled && !file.Disposed) || (file.Disposed && !file.Captured) {
			return safeio.ErrChanged
		}
		published := file.Publication
		if published != nil && (published.Path != name || published.Root != r.Home ||
			published.FileID != file.ID || published.SHA != file.Digest || published.Mode != uint32(mode)) {
			return safeio.ErrChanged
		}
		if file.Captured && published == nil && file.Native == nil {
			return safeio.ErrChanged
		}
		if native := file.Native; native != nil {
			if runtime.GOOS != "windows" || published != nil || !r.Settled || !file.Captured || !file.Disposed || native.ID != file.ID || native.SHA256 != file.Digest || native.Path != name || native.OriginalLinks != 1 || native.Links != 0 || native.NativeStep != 1 || native.Creation <= 0 || native.Change <= 0 || !cleanupHex(native.Security) || len(native.Parents) == 0 {
				return safeio.ErrChanged
			}
		}

	}
	return nil
}

func readCleanupRecord(ctx context.Context, store *safeio.Store) (releaseCleanup, []byte, *safeio.InputVersion, error) {
	var r releaseCleanup
	raw, selected, err := store.SelectInput(ctx, releaseCleanupPath, strictjson.MaxBytes, safeio.InputPrivateState)
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil, nil, nil
	}
	if err != nil {
		return r, nil, nil, err
	}
	if err := strictjson.Decode(raw, &r); err != nil {
		return r, nil, nil, errors.Join(err, selected.Close())
	}
	if err := r.validate(store); err != nil {
		return r, nil, nil, errors.Join(err, selected.Close())
	}
	return r, raw, selected, nil
}

var errPendingReleaseCleanup = errors.New("finish the pending release cleanup before uninstalling")

func requireNoPendingReleaseCleanup(ctx context.Context, store *safeio.Store) error {
	record, _, selected, err := readCleanupRecord(ctx, store)
	if selected != nil {
		err = errors.Join(err, selected.Close())
	}
	if err != nil {
		return err
	}
	if record.ID != "" && !record.Settled {
		return errPendingReleaseCleanup
	}
	return nil
}

func saveCleanupRecord(ctx context.Context, store *safeio.Store, r releaseCleanup) (returned error) {
	if err := r.validate(store); err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	previous, old, selection, err := readCleanupRecord(ctx, store)
	if err != nil {
		return err
	}
	if selection == nil {
		err = store.PublishModeContext(ctx, releaseCleanupPath, raw, 0600)
	} else {
		defer func() { returned = errors.Join(returned, selection.Close()) }()
		if !previous.Settled && (previous.ID != r.ID || previous.DirectoryID != r.DirectoryID) {
			return safeio.ErrChanged
		}
		err = store.ReplaceInput(ctx, releaseCleanupPath, cleanupDigest(old), 0600, selection, raw, 0600, strictjson.MaxBytes)
	}
	if err != nil {
		return err
	}
	return store.ConfirmFileDurable(ctx, releaseCleanupPath, cleanupDigest(raw), strictjson.MaxBytes)
}

func releaseDirectoryID(ctx context.Context, store *safeio.Store, name string) (string, error) {
	metadata, err := store.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
	if err != nil {
		return "", err
	}
	defer metadata.Close()
	facts, err := metadata.Facts()
	if err != nil || !facts.OwnerVerified || facts.Kind != "directory" {
		return "", errors.Join(safeio.ErrChanged, err)
	}
	return facts.NativeID, metadata.CheckDirectory(ctx, store, name)
}

func selectCleanupFile(ctx context.Context, store *safeio.Store, root string, index int) ([]byte, *safeio.InputVersion, error) {
	name, limit, mode := cleanupFileLocation(root, index)
	metadata, err := store.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, nil, err
	}
	defer metadata.Close()
	facts, err := metadata.Facts()
	if err != nil || !facts.OwnerVerified || facts.Kind != "file" ||
		(runtime.GOOS != "windows" && facts.Mode != mode) {
		return nil, nil, errors.Join(safeio.ErrChanged, err)
	}
	return store.SelectInputFromMetadata(ctx, name, limit, metadata)
}

func selectReleaseForCleanup(ctx context.Context, store *safeio.Store, id string) (releaseCleanup, error) {
	r := releaseCleanup{Format: releaseCleanupFormat, Home: store.Fingerprint(), ID: id, Files: make([]retiredFile, 2)}
	if safeio.ValidateComponent(id) != nil || len(id) < 67 {
		return r, safeio.ErrChanged
	}
	source := "releases/" + id
	var err error
	if r.DirectoryID, err = releaseDirectoryID(ctx, store, source); err != nil {
		return r, err
	}
	if r.BinID, err = releaseDirectoryID(ctx, store, source+"/bin"); err != nil {
		return r, err
	}
	var files [2][]byte
	for i := range r.Files {
		raw, selected, err := selectCleanupFile(ctx, store, source, i)
		if err != nil {
			return r, err
		}
		facts, factsErr := selected.Facts()
		name, _, _ := cleanupFileLocation(source, i)
		checkErr := selected.Check(ctx, store, name)
		if err := errors.Join(factsErr, checkErr, selected.Close()); err != nil {
			return r, err
		}
		r.Files[i] = retiredFile{ID: facts.NativeID, Digest: facts.SHA256}
		files[i] = raw
	}
	bundle, err := nativeinstall.VerifySealed(files[0], files[1], r.Files[0].Digest)
	if err != nil || bundle.Manifest.Version+"-"+bundle.ManifestSHA256 != id {
		return r, errors.Join(safeio.ErrChanged, err)
	}
	return r, r.validate(store)
}

func checkCleanupInventory(ctx context.Context, store *safeio.Store, root string, r releaseCleanup) error {
	for _, base := range []string{root, root + "/bin"} {
		expectedID := r.DirectoryID
		if base != root {
			expectedID = r.BinID
		}
		id, err := releaseDirectoryID(ctx, store, base)
		if errors.Is(err, fs.ErrNotExist) && base != root && r.Files[1].Disposed {
			continue
		}
		if err != nil || id != expectedID {
			return errors.Join(safeio.ErrChanged, err)
		}
		allowed := map[string]bool{}
		if base == root {
			allowed["bin"] = true
		}
		for i, f := range r.Files {
			name, _, _ := cleanupFileLocation(root, i)
			if path.Dir(name) == base {
				allowed[path.Base(name)] = true
			}
			for _, member := range cleanupProofEntries(f) {
				if path.Dir(member) == base {
					allowed[path.Base(member)] = true
				}
			}
		}
		entries, err := store.ReadDirBounded(ctx, base, len(allowed))
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !allowed[entry.Name()] {
				return safeio.ErrChanged
			}
		}
	}
	return nil
}

func cleanupProofEntries(f retiredFile) []string {
	var names []string
	if f.Publication != nil {
		names = append(names, f.Publication.Anchor, f.Publication.Temporary)
	}
	return names
}

func retireCleanupFile(ctx context.Context, store *safeio.Store, r *releaseCleanup, index int) error {
	f := &r.Files[index]
	name, limit, mode := cleanupFileLocation(retiredRelease, index)
	if err := checkCleanupInventory(ctx, store, retiredRelease, *r); err != nil {
		return err
	}
	if !f.Captured {
		_, err := store.EntryMode(ctx, name)
		if err == nil {
			_, selected, err := selectCleanupFile(ctx, store, retiredRelease, index)
			if err != nil {
				return err
			}
			facts, err := selected.Facts()
			if err != nil || facts.NativeID != f.ID || facts.SHA256 != f.Digest {
				return errors.Join(safeio.ErrChanged, err, selected.Close())
			}
			_, err = store.EnsureJournaledInputAnchor(ctx, name, f.Digest, mode, selected, f.Publication, func(proof safeio.PublicationProof) error {
				f.Publication = &proof
				return saveCleanupRecord(ctx, store, *r)
			})
			if err := errors.Join(err, selected.Close()); err != nil {
				return err
			}
		} else if !errors.Is(err, fs.ErrNotExist) || f.Publication == nil {
			return errors.Join(safeio.ErrChanged, err)
		}
		if err := store.CaptureJournaledPublication(ctx, *f.Publication, limit); err != nil {
			return err
		}
		f.Captured = true
		if err := saveCleanupRecord(ctx, store, *r); err != nil {
			return err
		}
	}
	if _, err := store.EntryMode(ctx, name); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(safeio.ErrChanged, err)
	}
	if err := store.CleanupPublication(ctx, *f.Publication); err != nil || f.Disposed {
		return err
	}
	f.Disposed = true
	return saveCleanupRecord(ctx, store, *r)
}

func finishReleaseCleanup(ctx context.Context, store *safeio.Store, r *releaseCleanup) error {
	source := "releases/" + r.ID
	if _, err := store.EntryMode(ctx, retiredRelease); errors.Is(err, fs.ErrNotExist) {
		_, sourceErr := store.EntryMode(ctx, source)
		if errors.Is(sourceErr, fs.ErrNotExist) && r.Files[0].Disposed && r.Files[1].Disposed {
			r.Settled = true
			return saveCleanupRecord(ctx, store, *r)
		}
		if sourceErr != nil {
			return sourceErr
		}
		candidate, err := selectReleaseForCleanup(ctx, store, r.ID)
		if err != nil || candidate.DirectoryID != r.DirectoryID || candidate.BinID != r.BinID ||
			candidate.Files[0].ID != r.Files[0].ID || candidate.Files[1].ID != r.Files[1].ID ||
			candidate.Files[0].Digest != r.Files[0].Digest || candidate.Files[1].Digest != r.Files[1].Digest {
			return errors.Join(safeio.ErrChanged, err)
		}
		if err := checkCleanupInventory(ctx, store, source, *r); err != nil {
			return err
		}
		original, err := store.OpenDirectory(source)
		if err != nil {
			return err
		}
		id, err := safeio.DirectoryIdentity(original)
		if err != nil || id != r.DirectoryID {
			return errors.Join(safeio.ErrChanged, err, original.Close())
		}
		err = store.MoveDirectory(ctx, source, retiredRelease, original)
		if err := errors.Join(err, original.Close()); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if _, err := store.EntryMode(ctx, source); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(safeio.ErrChanged, err)
	}
	for index := range r.Files {
		if err := retireCleanupFile(ctx, store, r, index); err != nil {
			return err
		}
	}
	for _, name := range []string{retiredRelease + "/bin", retiredRelease} {
		pinned, err := store.OpenDirectory(name)
		if errors.Is(err, fs.ErrNotExist) && name != retiredRelease && r.Files[1].Disposed {
			continue
		}
		if err != nil {
			return err
		}
		expected := r.DirectoryID
		if name != retiredRelease {
			expected = r.BinID
		}
		id, err := safeio.DirectoryIdentity(pinned)
		if err != nil || id != expected {
			return errors.Join(safeio.ErrChanged, err, pinned.Close())
		}
		if err := errors.Join(store.RemoveEmptyDirectory(ctx, name, pinned), pinned.Close()); err != nil {
			return err
		}
	}
	r.Settled = true
	return saveCleanupRecord(ctx, store, *r)
}

func ApplyReleases(ctx context.Context, homes installregistry.Homes) (result ReleaseCleanupResult, returned error) {
	return applyReleasesWithCurrentCleanup(ctx, homes, nativeinstall.CleanupWindowsCurrentRelease)
}

func applyReleasesWithCurrentCleanup(ctx context.Context, homes installregistry.Homes, currentCleanup func(context.Context, string, string) (nativeinstall.WindowsCurrentCleanupOutcome, error)) (result ReleaseCleanupResult, returned error) {
	result = ReleaseCleanupResult{ReleasePlan: ReleasePlan{Status: "blocked", Operation: "cleanup", Home: homes.RuntimeHome}, Removed: []string{}}
	returned = installmachine.WithMaintenanceLease(ctx, homes, func() (err error) {
		if err := requireNoPendingRuntimeRemoval(ctx, homes.RuntimeHome); err != nil {
			return err
		}
		resumed, err := currentCleanup(ctx, homes.RuntimeHome, "")
		for _, id := range resumed.Removed {
			result.Removed = append(result.Removed, filepath.Join(homes.RuntimeHome, "releases", id))
		}
		if err != nil {
			result.RecoveryRequired = resumed.RecoveryRequired
			if resumed.RecoveryRequired {
				result.RecoveryPath = releaseCleanupPath
			}
			return err
		}
		if resumed.Handled {
			plan, err := InspectReleases(ctx, homes.RuntimeHome)
			if err != nil {
				return err
			}
			result.ReleasePlan = plan
			for _, member := range plan.Remove {
				out, err := currentCleanup(ctx, homes.RuntimeHome, filepath.Base(member))
				result.RecoveryRequired = out.RecoveryRequired
				if out.RecoveryRequired {
					result.RecoveryPath = releaseCleanupPath
				} else {
					result.RecoveryPath = ""
				}
				for _, id := range out.Removed {
					result.Removed = append(result.Removed, filepath.Join(homes.RuntimeHome, "releases", id))
				}
				if err != nil {
					return err
				}
				if !out.Handled || !out.Durable {
					return safeio.ErrChanged
				}
			}
			result.Status = "applied"
			return nil
		}
		store, err := safeio.Open(homes.RuntimeHome)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, store.Close()) }()
		if _, err := store.RecoverFixed(ctx, releaseCleanupPath); err != nil {
			return err
		}
		pending, _, version, err := readCleanupRecord(ctx, store)
		if err != nil {
			return err
		}
		if version != nil {
			if err := version.Close(); err != nil {
				return err
			}
		}
		plan, err := InspectReleases(ctx, homes.RuntimeHome)
		if err != nil {
			return err
		}
		result.ReleasePlan = plan
		if pending.ID != "" && !pending.Settled {
			result.RecoveryRequired = true
			result.RecoveryPath = releaseCleanupPath
			original := filepath.Join(homes.RuntimeHome, "releases", pending.ID)
			if filepath.Base(plan.Current) == pending.ID || slices.Contains(plan.Keep, original) {
				return safeio.ErrChanged
			}
			if err := finishReleaseCleanup(ctx, store, &pending); err != nil {
				return err
			}
			result.Removed = append(result.Removed, filepath.Join(homes.RuntimeHome, "releases", pending.ID))
			plan, err = InspectReleases(ctx, homes.RuntimeHome)
			if err != nil {
				return err
			}
			result.ReleasePlan = plan
		}
		result.RecoveryRequired, result.RecoveryPath = false, ""
		for _, member := range plan.Remove {
			if err := store.EnsureDirectory(ctx, cleanupDirectory); err != nil {
				return err
			}
			if _, err := store.EntryMode(ctx, retiredRelease); !errors.Is(err, fs.ErrNotExist) {
				return errors.Join(safeio.ErrChanged, err)
			}
			record, err := selectReleaseForCleanup(ctx, store, filepath.Base(member))
			if err != nil {
				return err
			}
			result.RecoveryRequired, result.RecoveryPath = true, releaseCleanupPath
			if err := saveCleanupRecord(ctx, store, record); err != nil {
				return err
			}
			if err := finishReleaseCleanup(ctx, store, &record); err != nil {
				return err
			}
			result.Removed = append(result.Removed, member)
			result.RecoveryRequired, result.RecoveryPath = false, ""
		}
		result.Status = "applied"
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
