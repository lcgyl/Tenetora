package nativeinstall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/lcgyl/tenetora/internal/safeio"
)

type Receipt struct {
	Format          string   `json:"format"`
	HomeFingerprint string   `json:"home_fingerprint"`
	ManifestSHA256  string   `json:"manifest_sha256"`
	ReleaseID       string   `json:"release_id"`
	Launcher        Launcher `json:"launcher,omitempty"`
	Activation      string   `json:"activation,omitempty"`
}
type Result struct {
	Status           string        `json:"status"`
	Version          string        `json:"version"`
	ReleaseID        string        `json:"release_id"`
	Launcher         string        `json:"launcher"`
	HostIntegrations string        `json:"host_integrations"`
	StoreOutcome     *StoreOutcome `json:"store_outcome,omitempty"`
	StoreStatePath   string        `json:"store_state_path,omitempty"`
}

type FreshPublication struct {
	RootID         string                              `json:"root_id"`
	ManifestSHA256 string                              `json:"manifest_sha256"`
	Stage          string                              `json:"stage,omitempty"`
	StageSHA256    string                              `json:"stage_sha256,omitempty"`
	Skeleton       *safeio.WindowsRuntimeSkeletonProof `json:"skeleton,omitempty"`
	Journal        *safeio.ControlJournalRef           `json:"journal,omitempty"`
	Descriptor     *safeio.PublicationProof            `json:"descriptor,omitempty"`
	Receipt        *safeio.PublicationProof            `json:"receipt,omitempty"`
}

type freshPublisherKey struct{}
type freshPublisher struct {
	issue    func(FreshPublication) error
	previous *FreshPublication
}

// InstallFreshWithPublication seals the known prepared root before native
// publication. The enclosing coordinator stores that proof before continuing.
func InstallFreshWithPublication(ctx context.Context, source, destination, manifest string, previous *FreshPublication, check func() error, issue func(FreshPublication) error) (Result, error) {
	if issue == nil || check == nil {
		return Result{}, errors.New("fresh runtime publication requires its machine owner")
	}
	return install(context.WithValue(ctx, freshPublisherKey{}, freshPublisher{issue, previous}), source, destination, manifest, check)
}

func releaseID(bundle Bundle) string  { return bundle.Manifest.Version + "-" + bundle.ManifestSHA256 }
func launcherTarget(id string) string { return "../releases/" + id + "/bin/tenetora" }

// Inspect verifies local ownership without running the executable. It does not
// elevate checksums to signatures or trust a directory/binary name by itself.
func Inspect(home string) (Bundle, Receipt, error) {
	return InspectContext(context.Background(), home)
}

func verifyHomeTree(root *os.Root, id string) error {
	return verifyHomeTreeFor(root, id, runtime.GOOS, Launcher{Kind: "symlink", Path: "bin/tenetora", Target: launcherTarget(id)})
}

func verifyHomeTreeFor(root *os.Root, id, osName string, launcher Launcher) error {
	release := "releases/" + id
	binary := release + "/" + binaryPath(osName)
	allowed := map[string]bool{ReceiptPath: true, "bin": true, launcher.Path: true, "releases": true, release: true, release + "/bin": true, binary: true, release + "/manifest.json": true}
	if osName == "windows" {
		allowed[safeio.PrivateRuntimePreparedPath] = true
	}
	return fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == "." {
			return nil
		}
		directory, auxiliaryMode, auxiliary := auxiliaryEntryPath(path, entry.IsDir())
		if !allowed[path] && !auxiliary {
			return errors.New("native home contains foreign entries; preserve them before maintenance")
		}
		if entry.Type()&os.ModeSymlink != 0 {
			if path != launcher.Path || launcher.Kind != "symlink" {
				return errors.New("native home contains unexpected redirection")
			}
			return nil
		}
		if entry.Type()&os.ModeIrregular != 0 || !entry.IsDir() && !entry.Type().IsRegular() {
			return errors.New("native home contains a special entry")
		}
		// Mutable inventory has a fixed structural boundary, separate from the
		// runtime receipt/manifest. Its contents never attest an installation.
		if auxiliary {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if entry.IsDir() != directory {
				return errors.New("native auxiliary inventory has the wrong directory or file kind")
			}
			if info.Mode().Perm() != auxiliaryMode {
				return errors.New("native auxiliary inventory state is not private")
			}
		}
		if path == binary || path == launcher.Path && launcher.Kind == "copy-exe" {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if osName != "windows" && info.Mode().Perm() != 0o700 {
				return errors.New("native executable permissions changed")
			}
		}
		return nil
	})
}

// Install installs only the runtime explicitly requested by setup --runtime-only.
// It stages complete immutable Go releases and activates the selected source
// through a versioned recoverable store. Existing Python or foreign homes are
// preserved and never adopted as Go installations.
func Install(ctx context.Context, source, home, expected string) (Result, error) {
	return install(ctx, source, home, expected, nil)
}

func install(ctx context.Context, source, home, expected string, beforeActivate func() error) (Result, error) {
	return installWithPolicy(ctx, source, home, expected, beforeActivate, false)
}

var errBootstrapReleaseChange = errors.New("bootstrap source differs from the active runtime; use tenetora upgrade to change releases")

// InstallInitialOrCurrent prepares a runtime for a host installation.
// Release changes must go through the machine upgrade or runtime-only entry.
func InstallInitialOrCurrent(ctx context.Context, source, home, expected string) (Result, error) {
	return installWithPolicy(ctx, source, home, expected, nil, true)
}

func InstallWithActivationCheck(ctx context.Context, source, home, expected string, check func() error) (Result, error) {
	if check == nil {
		return Result{}, errors.New("native activation requires its machine fence")
	}
	return install(ctx, source, home, expected, check)
}

func installPOSIX(ctx context.Context, source, home, expected string, beforeActivate func() error) (Result, error) {
	return installPOSIXWithEmptyProbe(ctx, source, home, expected, beforeActivate, nil)
}
func installPOSIXWithEmptyProbe(ctx context.Context, source, home, expected string, beforeActivate func() error, emptyProbe func(string) error) (returned Result, returnedErr error) {
	var factsBundle Bundle
	activated, durable := false, false
	preserveStage := false
	defer func() {
		if activated && returnedErr != nil {
			if returned == (Result{}) {
				returned = result(factsBundle, "activation-pending")
			}
			out := StoreOutcome{SourceVerified: true, TargetWrites: true, ReleasePublished: true, Published: true, Committed: true, Durable: durable, RecoveryRequired: true, Phase: "fresh-home-activation", RecoveryPath: ReceiptPath}
			var existing *StoreError
			if !errors.As(returnedErr, &existing) {
				returnedErr = &StoreError{Outcome: out, Cause: returnedErr}
			}
		}
	}()
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return Result{}, errors.New("native runtime activation is not implemented on this platform")
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	bundle, err := Verify(source, expected)
	if err != nil {
		return Result{}, err
	}
	factsBundle = bundle
	abs, err := filepath.Abs(home)
	if err != nil {
		return Result{}, err
	}
	parentPath, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return Result{}, errors.New("runtime home parent must already exist")
	}
	leaf := filepath.Base(abs)
	if leaf == "." || leaf == string(filepath.Separator) || len(leaf) > 200 {
		return Result{}, errors.New("invalid runtime home")
	}
	final := filepath.Join(parentPath, leaf)
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		return Result{}, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, parent.Close()) }()
	parentStore, err := safeio.Open(parentPath)
	if err != nil {
		return Result{}, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, parentStore.Close()) }()
	var selectedEmpty *os.Root

	if info, err := parent.Lstat(leaf); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return Result{}, errors.New("runtime home is not an unredirected directory")
		}
		entries, err := os.ReadDir(final)
		if err != nil {
			return Result{}, err
		}
		if len(entries) != 0 {
			installed, receipt, err := Inspect(final)
			if err != nil {
				return Result{}, errors.New("existing legacy, foreign or modified home is preserved; explicit reinstallation is required")
			}
			if receipt.ManifestSHA256 != expected {
				return Result{}, errors.New("a different runtime is already installed; upgrade transactions are not implemented yet")
			}
			return result(installed, "already-installed"), nil
		}
		metadata, err := parentStore.SelectMetadata(ctx, leaf, safeio.MetadataPrivateOwned)
		if err != nil {
			return Result{}, err
		}
		defer func() { returnedErr = errors.Join(returnedErr, metadata.Close()) }()
		facts, err := metadata.Facts()
		if err != nil || facts.Kind != "directory" || !facts.OwnerVerified || !exactNativeMode(facts.Mode, 0700) {
			return Result{}, safeio.ErrChanged
		}
		selectedEmpty, err = parentStore.OpenDirectory(leaf)
		if err != nil {
			return Result{}, err
		}
		defer func() { returnedErr = errors.Join(returnedErr, selectedEmpty.Close()) }()
		id, err := safeio.DirectoryIdentity(selectedEmpty)
		if err != nil || id != facts.NativeID {
			return Result{}, safeio.ErrChanged
		}
		if err := emptyDirectory(selectedEmpty); err != nil {
			return Result{}, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Result{}, err
	}
	publication, _ := ctx.Value(freshPublisherKey{}).(freshPublisher)
	if previous := publication.previous; selectedEmpty == nil && previous != nil && previous.Stage != "" {
		resumed, published, err := resumeFreshStage(ctx, parentStore, leaf, final, bundle, *previous, beforeActivate)
		activated, durable = published, published && err == nil
		if err != nil {
			return Result{}, err
		}
		if resumed {
			if _, _, err := Inspect(final); err != nil {
				return Result{}, err
			}
			return result(bundle, "installed"), nil
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Result{}, err
	}
	stageName := freshStagePrefix + hex.EncodeToString(nonce[:])
	if err := parent.Mkdir(stageName, 0o700); err != nil {
		return Result{}, err
	}
	stageInfo, err := parent.Lstat(stageName)
	if err != nil {
		return Result{}, err
	}
	defer func() {
		if !activated && !preserveStage {
			if current, err := parent.Lstat(stageName); err == nil && os.SameFile(stageInfo, current) {
				parent.RemoveAll(stageName)
			}
		}
	}()
	stage, err := parent.OpenRoot(stageName)
	if err != nil {
		return Result{}, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, stage.Close()) }()
	id := releaseID(bundle)
	release := "releases/" + id
	if err := stage.MkdirAll(release+"/bin", 0o700); err != nil {
		return Result{}, err
	}
	if err := stage.Mkdir("bin", 0o700); err != nil {
		return Result{}, err
	}
	write := func(name string, content []byte, mode fs.FileMode) error {
		file, err := stage.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		_, err = file.Write(content)
		if err == nil {
			err = file.Sync()
		}
		closeErr := file.Close()
		return errors.Join(err, closeErr)
	}
	if err := write(release+"/bin/tenetora", bundle.Binary, 0o700); err != nil {
		return Result{}, err
	}
	if err := write(release+"/manifest.json", bundle.ManifestBytes, 0o600); err != nil {
		return Result{}, err
	}
	if err := stage.Symlink(launcherTarget(id), "bin/tenetora"); err != nil {
		return Result{}, err
	}
	receipt := Receipt{Format: ReceiptFormat, HomeFingerprint: digest([]byte(final)), ManifestSHA256: expected, ReleaseID: id}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return Result{}, err
	}
	if err := write(ReceiptPath, raw, 0o600); err != nil {
		return Result{}, err
	}
	if err := verifyHomeTree(stage, id); err != nil {
		return Result{}, err
	}
	for _, path := range []string{release + "/bin", release, "releases", "bin", "."} {
		dir, err := stage.Open(path)
		if err != nil {
			return Result{}, err
		}
		err = dir.Sync()
		closeErr := dir.Close()
		if err != nil || closeErr != nil {
			return Result{}, errors.Join(err, closeErr)
		}
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if beforeActivate != nil {
		if err := beforeActivate(); err != nil {
			return Result{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if selectedEmpty != nil {
		out, err := activateSelectedEmptyHome(ctx, parentStore, final, leaf, stageName, stage, selectedEmpty, bundle, emptyProbe)
		if _, e := parentStore.EntryKind(emptyHomeRecordName(final)); e == nil {
			preserveStage = true
		}
		activated, durable = out.Published, out.Durable
		if err != nil {
			return Result{}, &StoreError{out, err}
		}
		if _, _, err := Inspect(final); err != nil {
			return result(bundle, "activation-pending"), &StoreError{out, err}
		}
		return result(bundle, "installed"), nil
	}
	if publication.issue != nil {
		rootID, err := safeio.DirectoryIdentity(stage)
		if err != nil {
			return Result{}, err
		}
		proof, err := freshStageProof(ctx, parentStore, stage, stageName, final, bundle)
		if err != nil {
			return Result{}, err
		}
		if err := publication.issue(FreshPublication{RootID: rootID, ManifestSHA256: expected, Stage: stageName, StageSHA256: proof}); err != nil {
			return Result{}, err
		}
	}
	moveErr := parentStore.MoveDirectory(ctx, stageName, leaf, stage)
	if current, e := parent.Lstat(leaf); e == nil && os.SameFile(stageInfo, current) {
		activated = true
	}
	if moveErr != nil {
		return Result{}, moveErr
	}
	if !activated {
		return Result{}, safeio.ErrChanged
	}
	directory, err := parent.Open(".")
	if err != nil {
		return Result{}, err
	}
	err = directory.Sync()
	closeErr := directory.Close()
	if err != nil || closeErr != nil {
		return Result{}, errors.Join(err, closeErr)
	}
	durable = true
	if _, _, err := Inspect(final); err != nil {
		return Result{}, err
	}
	return result(bundle, "installed"), nil
}

func result(bundle Bundle, status string) Result {
	return Result{Status: status, Version: bundle.Manifest.Version, ReleaseID: releaseID(bundle), Launcher: binaryPath(bundle.Manifest.OS), HostIntegrations: "not-requested"}
}
