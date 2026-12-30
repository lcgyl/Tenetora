package installownership

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
)

const maxEntries = 4096

type inspection struct {
	ctx            context.Context
	store          *safeio.Store
	root           *os.Root
	report         Report
	resources      map[string]*Resource
	infos          map[string]fs.FileInfo
	release        string
	storeV3        bool
	storeSelection *nativeinstall.StoreSelection
	legacy         bool
	legacyBytes    int64
	witness        *nativeWitnesses
	smallBytes     map[string]observedBytes
}

// Inspect never executes a discovered program, follows a discovered link or
// writes a file. Only explicit execution/manifest candidates are read. User
// state, logs, recovery data, caches and unknown folders are metadata-only.
func Inspect(ctx context.Context, opts Options) (Report, error) {
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	if opts.Home == "" || !filepath.IsAbs(opts.Home) {
		return Report{}, errors.New("an explicit absolute installation home is required")
	}
	home, err := installregistry.NormalizePath(opts.Home, "")
	if err != nil {
		return Report{}, err
	}
	if home == filepath.Dir(home) {
		return Report{}, errors.New("filesystem root cannot be an installation home")
	}
	r := Report{Format: Contract, Home: home, HomeFingerprint: hash([]byte(home)), Resources: []Resource{}, Diagnostics: []Diagnostic{}}
	parent, err := os.Stat(filepath.Dir(home))
	if err != nil || !parent.IsDir() {
		return r, errors.New("installation home parent must already exist")
	}
	info, err := os.Lstat(home)
	if errors.Is(err, fs.ErrNotExist) {
		r.Layout = "ABSENT"
		// Absence inspection is a read observation. Retain the original parent
		// with DELETE sharing so its replacement can be observed and rejected.
		parentStore, err := safeio.OpenRemovalInputRoot(filepath.Dir(home))
		if err != nil {
			return r, err
		}
		witness := newNativeWitnesses(parentStore)
		if _, err := witness.selectMetadata(ctx, ".", safeio.MetadataObserve); err != nil {
			_ = witness.close()
			return r, err
		}
		return finalize(r, &selection{home: home, parent: parent, infos: map[string]fs.FileInfo{}, check: witness.check, closeFn: witness.close}), nil
	}
	if err != nil {
		return r, err
	}
	if !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return r, errors.New("installation home is not an ordinary unredirected directory")
	}
	store, err := safeio.Open(home)
	if err != nil {
		return r, err
	}
	retained := false
	witness := newNativeWitnesses(store)
	defer func() {
		if !retained {
			_ = witness.close()
		}
	}()
	pinned, err := store.RootInfo()
	if err != nil || !os.SameFile(info, pinned) || store.Path() != home {
		return r, ErrChanged
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return r, err
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(pinned, opened) {
		return r, ErrChanged
	}
	i := &inspection{ctx: ctx, store: store, root: root, report: r, resources: map[string]*Resource{}, infos: map[string]fs.FileInfo{}, witness: witness}
	defer func() {
		if !retained && i.storeSelection != nil {
			_ = i.storeSelection.Close()
		}
	}()
	i.resources["."] = &Resource{Path: ".", Role: "home", Kind: "directory", Ownership: Unknown, Reason: "home location never grants recursive ownership", Mode: observedMode(info)}
	i.infos["."] = pinned
	if err := i.observeNative("."); err != nil {
		return r, errors.Join(ErrChanged, err)
	}
	// The receipt is parsed only to select safe, bounded candidate paths. Its
	// home/format/source identity is validated before any ownership assignment.
	i.selectRelease()
	if err := i.walk("."); err != nil {
		return r, err
	}
	if err := i.inspectNative(); err != nil {
		return r, err
	}
	if err := i.inspectLegacy(); err != nil {
		return r, err
	}
	i.aggregateDirectories()
	if err := witness.check(ctx); err != nil {
		return r, errors.Join(ErrChanged, err)
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	current, err := os.Lstat(home)
	if err != nil || !os.SameFile(pinned, current) {
		return r, ErrChanged
	}
	for path, selected := range i.infos {
		current, err := root.Lstat(filepath.FromSlash(path))
		if err != nil || runtime.GOOS != "windows" && !os.SameFile(selected, current) || current.Mode() != selected.Mode() {
			return r, ErrChanged
		}
		if item := i.resources[path]; item.SHA256 != "" && (current.Size() != selected.Size() || !current.ModTime().Equal(selected.ModTime())) {
			return r, ErrChanged
		}
	}
	for _, item := range i.resources {
		i.report.Resources = append(i.report.Resources, *item)
	}
	sort.Slice(i.report.Resources, func(a, b int) bool { return i.report.Resources[a].Path < i.report.Resources[b].Path })
	if len(i.report.Resources) == 1 {
		i.report.Layout = "EMPTY"
	} else if i.report.Identity != nil || i.resources[nativeinstall.ReceiptPath] != nil {
		if i.legacy {
			i.report.Layout = "MIXED"
		} else if i.report.RuntimeResourcesVerified {
			i.report.Layout = "GO"
		} else {
			i.report.Layout = "INCOMPLETE"
		}
	} else if i.legacy {
		i.report.Layout = "LEGACY"
	} else {
		i.report.Layout = "UNKNOWN"
	}
	retained = true
	return finalize(i.report, &selection{home: home, parent: parent, root: pinned, infos: i.infos, check: func(ctx context.Context) error {
		if err := witness.check(ctx); err != nil {
			return err
		}
		if i.storeSelection != nil {
			return i.storeSelection.Check(ctx)
		}
		return nil
	}, closeFn: func() error {
		var err error
		if i.storeSelection != nil {
			err = i.storeSelection.Close()
		}
		return errors.Join(err, witness.close())
	}}), nil
}

func hash(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

func (i *inspection) walk(path string) error {
	if err := i.ctx.Err(); err != nil {
		return err
	}
	file, err := i.root.Open(filepath.FromSlash(path))
	if err != nil {
		return err
	}
	defer file.Close()
	entries, err := file.ReadDir(maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(entries)+len(i.resources) > maxEntries {
		return errors.New("installation ownership inventory exceeds its bounded entry limit")
	}
	sort.Slice(entries, func(a, b int) bool { return entries[a].Name() < entries[b].Name() })
	for _, entry := range entries {
		if err := i.ctx.Err(); err != nil {
			return err
		}
		// Descending into an earlier sibling may have consumed the inventory
		// budget since this directory's initial bounded ReadDir.
		if len(i.resources) >= maxEntries {
			return errors.New("installation ownership inventory exceeds its bounded entry limit")
		}
		name := entry.Name()
		if path != "." {
			name = path + "/" + name
		}
		if smallLegacyWrapper(name) && !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
			_, version, readErr := i.selectObservedLegacy(name, 64*1024, true)
			if version != nil {
				_ = version.Close()
			}
			if errors.Is(readErr, safeio.ErrChanged) || errors.Is(readErr, context.Canceled) {
				return errors.Join(ErrChanged, readErr)
			}
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		res := &Resource{Path: name, Mode: observedMode(info), Size: info.Size(), Ownership: Unknown, Reason: "unregistered resource is preserved", Role: role(name), Kind: "file"}
		if original := i.resources[name]; original != nil {
			res.SHA256 = original.SHA256
		} else {
			i.infos[name] = info
		}
		i.resources[name] = res
		if info.Mode()&os.ModeSymlink != 0 {
			res.Kind, res.Ownership, res.Reason = "link", Redirected, "link target is not followed or adopted"
			if target, err := i.store.ReadLink(name); err == nil {
				res.LinkTarget = target
			} else {
				res.Reason = "link metadata is unavailable; resource is preserved"
			}
			if isLegacyPath(name) && !(i.storeV3 && (name == "current" || name == "source")) {
				i.legacy = true
				res.Role = "legacy-execution"
			}
			continue
		}
		if !info.Mode().IsRegular() && !info.IsDir() {
			res.Kind, res.Ownership, res.Reason = "special", Unknown, "special entry is not opened"
			continue
		}
		if _, err := i.store.EntryKind(name); err != nil {
			res.Ownership, res.Reason = Redirected, "entry or parent is redirected, unreadable or changed; preserved"
			continue
		}
		if info.IsDir() {
			res.Kind = "directory"
		}
		if err := i.observeNative(name); err != nil {
			return errors.Join(ErrChanged, err)
		}
		if dataPath(name) {
			res.Ownership, res.Reason, res.Opaque = UserData, "user state, logs, recovery data or caches are retained without content reads", true
			continue
		}
		if isLegacyPath(name) && !(i.storeV3 && (name == "current" || name == "source")) {
			i.legacy = true
			res.Ownership, res.Reason, res.Role = LegacyUnverified, "legacy execution candidate is diagnostic only; old Python proofs are not inherited", "legacy-execution"
		}
		if info.IsDir() {
			if i.descend(name) {
				if err := i.walk(name); err != nil {
					return err
				}
			} else {
				res.Opaque = true
			}
		}
	}
	return nil
}

func observedMode(info fs.FileInfo) uint32 {
	return uint32(info.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky))
}

func dataPath(path string) bool {
	first := strings.SplitN(path, "/", 2)[0]
	switch first {
	case "state", "logs", "backups", "cache", ".cache":
		return true
	}
	return false
}
func isLegacyPath(path string) bool {
	first := strings.SplitN(path, "/", 2)[0]
	return first == "runtime" || first == "current" || first == "source" || path == "bin/agent-harness" || path == "bin/agent-harness.cmd"
}
func role(path string) string {
	switch {
	case path == nativeinstall.ReceiptPath:
		return "installation-receipt"
	case path == "bin/tenetora" || path == "bin/tenetora.exe" || path == "bin/tenetora.cmd":
		return "launcher"
	case strings.HasSuffix(path, "/manifest.json"):
		return "source-manifest"
	case strings.HasSuffix(path, "/bin/tenetora") || strings.HasSuffix(path, "/bin/tenetora.exe"):
		return "native-executable"
	default:
		return "unregistered"
	}
}
func (i *inspection) descend(path string) bool {
	return path == "bin" || path == "releases" || i.release != "" && (path == "releases/"+i.release || path == "releases/"+i.release+"/bin")
}
func (i *inspection) read(path string, limit int64) ([]byte, error) {
	res, ok := i.resources[path]
	if !ok || res.Kind != "file" || res.Ownership == Redirected {
		return nil, errors.New("candidate resource is missing or unsafe")
	}
	var raw []byte
	var err error
	if i.nativeBytePath(path) {
		if _, err = i.witness.selectMetadata(i.ctx, path, safeio.MetadataObserve); err != nil {
			return nil, err
		}
		if previous := i.witness.inputs[path]; previous != nil {
			return nil, errors.New("native byte input is already selected; its original retained version cannot be replaced")
		}
		inputLimit := 4
		if i.storeV3 {
			inputLimit = 6
		}
		if len(i.witness.inputs) >= inputLimit {
			return nil, errors.New("native byte witness set exceeds its fixed bound")
		}
		var selected *safeio.InputVersion
		raw, selected, err = i.store.SelectInput(i.ctx, path, limit, safeio.InputAuthored)
		if err == nil {
			i.witness.inputs[path] = selected
		}
	} else {
		sealed, exists := i.smallBytes[path]
		if !exists {
			return nil, errors.New("candidate bytes were not selected at their original observation")
		}
		if sealed.err != nil {
			return nil, sealed.err
		}
		if int64(len(sealed.raw)) > limit {
			return nil, errors.New("observed candidate exceeds requested byte bound")
		}
		raw = sealed.raw
	}
	if err != nil {
		return nil, err
	}
	res.SHA256 = hash(raw)
	return raw, nil
}
func (i *inspection) diagnose(path, code, message string) {
	i.report.Diagnostics = append(i.report.Diagnostics, Diagnostic{path, code, message})
}
func (i *inspection) aggregateDirectories() {
	paths := []string{"releases/" + i.release + "/bin", "releases/" + i.release, "releases", "bin"}
	for _, path := range paths {
		res := i.resources[path]
		if res == nil || res.Kind != "directory" || res.Opaque || res.Ownership == Redirected {
			continue
		}
		owned, children := true, 0
		for child, item := range i.resources {
			if filepath.ToSlash(filepath.Dir(child)) == path {
				children++
				owned = owned && item.Ownership == OwnedNative && item.BackupEligible && item.ReplaceEligible
			}
		}
		if owned && children > 0 && i.nativeOwned(path, 0700) {
			res.Ownership, res.Reason, res.BackupEligible, res.ReplaceEligible = OwnedNative, "all immediate children independently verify; no opaque or foreign descendants", true, true
		}
	}
}
func finalize(r Report, selected *selection) Report {
	// Opaque contents are absent from this digest intentionally. It is not a
	// recursive home-backup proof, nor can serialization reconstruct Snapshot.
	raw, _ := json.Marshal(struct {
		Format, Home, Layout string
		Identity             *Identity
		LegacySources        []LegacySource
		Resources            []Resource
		Native               bool
	}{r.Format, r.HomeFingerprint, r.Layout, r.Identity, r.LegacySources, r.Resources, r.RuntimeResourcesVerified})
	selected.digest = hash(raw)
	r.SnapshotSHA256 = selected.digest
	r.SnapshotAvailable = runtime.GOOS != "windows" || selected.check != nil
	if r.SnapshotAvailable {
		r.Snapshot = Snapshot{selected}
	}
	return r
}

// Revalidate compares the original in-process selection, byte identities and
// metadata inode identities. Passing a hash/report reconstructed from JSON or
// a fresh snapshot in place of the original selection does not validate a plan.
func Revalidate(ctx context.Context, opts Options, original Snapshot) (Report, error) {
	if original.selection == nil {
		return Report{}, errors.New("original in-process installation snapshot is required")
	}
	if runtime.GOOS == "windows" && original.selection.check == nil {
		return Report{}, ErrSnapshotUnavailable
	}
	original.selection.mu.Lock()
	defer original.selection.mu.Unlock()
	if original.selection.closed {
		return Report{}, errors.New("original installation snapshot is closed")
	}
	if original.selection.check != nil {
		if err := original.selection.check(ctx); err != nil {
			return Report{}, errors.Join(ErrChanged, err)
		}
	}
	now, err := Inspect(ctx, opts)
	if err != nil {
		return now, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = now.Close()
		}
	}()
	before, after := original.selection, now.Snapshot.selection
	refused := func(cause error) (Report, error) {
		// A read-only rejection must not look like an actionable fresh plan.
		// The deferred Close still owns now's actual selected native handles.
		result := now
		result.RuntimeResourcesVerified = false
		result.SnapshotAvailable = false
		result.SnapshotSHA256 = ""
		result.Snapshot = Snapshot{}
		for index := range result.Resources {
			result.Resources[index].BackupEligible = false
			result.Resources[index].ReplaceEligible = false
		}
		return result, cause
	}
	if after == nil || before.home != after.home || before.digest != after.digest || (before.root == nil) != (after.root == nil) {
		return refused(ErrChanged)
	}
	if runtime.GOOS != "windows" && (!os.SameFile(before.parent, after.parent) || before.root != nil && !os.SameFile(before.root, after.root)) {
		return refused(ErrChanged)
	}
	if runtime.GOOS != "windows" {
		for path, info := range before.infos {
			if next := after.infos[path]; next == nil || !os.SameFile(info, next) {
				return refused(ErrChanged)
			}
		}
	}
	// Fresh Inspect seals its own inputs. It cannot replace the original
	// retained selection's final currentness check, including metadata omitted
	// from the display digest and cancellation at the handoff boundary.
	if original.selection.check != nil {
		if err := original.selection.check(ctx); err != nil {
			return refused(errors.Join(ErrChanged, err))
		}
	}
	keep = true
	return now, nil
}
