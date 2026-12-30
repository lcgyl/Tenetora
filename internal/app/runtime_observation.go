package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/runtimeobservation"
)

func runtimeObservationReader(options environmentstatus.Options) func(context.Context, environmentstatus.SourceBinding) (environmentstatus.Observation, error) {
	directory, directoryErr := observationDirectory(options.Environment["TENETORA_OBSERVATION_DIR"], options.Homes.UserHome)
	storage := runtimeobservation.Options{Home: options.Homes.RuntimeHome, Directory: directory, Root: options.Root, Now: options.Now}
	// One independent native verification is sealed for this status request.
	// It is never shared across requests or repeated per platform/scope.
	var once sync.Once
	var selected runtimeExecutionIdentity
	var selectedErr error
	return func(ctx context.Context, source environmentstatus.SourceBinding) (environmentstatus.Observation, error) {
		if directoryErr != nil {
			return environmentstatus.Observation{Status: "invalid"}, directoryErr
		}
		document, present, err := runtimeobservation.Read(ctx, storage, source.Platform)
		if err != nil {
			return environmentstatus.Observation{Status: "invalid"}, err
		}
		if !present {
			return environmentstatus.Observation{Status: "missing"}, nil
		}
		view := environmentstatus.Observation{Status: "source-mismatch", Version: document.Source.Version, SourceFingerprint: document.Source.Fingerprint, ObservedAt: document.ObservedAt, DispatchStatus: "not-observed", SourceKind: document.Source.Kind, PluginAssociation: "unknown"}
		if document.Source.Kind == "go-cli" || document.Source.Kind == "native-hook" {
			once.Do(func() { selected, selectedErr = selectedRuntimeExecution(ctx, options.Homes.RuntimeHome) })
			if err := ctx.Err(); err != nil {
				return environmentstatus.Observation{Status: "invalid"}, err
			}
			if selectedErr != nil {
				view.ExecutionBinding = "unverified-runtime"
				return view, nil
			}
			if document.Source.Version != selected.version || document.Source.Fingerprint != observationExecutionFingerprint(source.Platform, selected.path, selected.sha256, selected.version) {
				return view, nil
			}
			view.Status, view.ExecutionBinding = "runtime-observed", "verified-selected-runtime"
			// Even a native-hook label can be invoked by the ordinary CLI. The
			// record binds execution to a binary, not an authenticated SDK call,
			// scope-specific plugin, host session, trust or semantic dispatch.
		} else {
			if source.Fingerprint == "" || document.Source.Fingerprint != source.Fingerprint || document.Source.Version != source.Version {
				return view, nil
			}
			view.Status, view.PluginAssociation = "observed", "recorded-source-match"
		}
		at, parseErr := time.Parse(time.RFC3339Nano, document.ObservedAt)
		if parseErr != nil || options.Now.IsZero() || options.Now.Sub(at) > 24*time.Hour || at.After(options.Now.Add(time.Minute)) {
			view.Status = "stale"
			return view, nil
		}
		if view.Status == "observed" {
			view.CurrentSession = options.Identity.SessionID != "" && runtimeobservation.Hash(options.Identity.SessionID) == document.CurrentSession.SessionHash
			if view.CurrentSession && document.LastDispatch != nil && document.LastDispatch.SessionHash == runtimeobservation.Hash(options.Identity.SessionID) {
				view.DispatchStatus = document.LastDispatch.Event
			}
		}
		return view, nil
	}
}

type runtimeExecutionIdentity struct{ path, sha256, version string }

func selectedRuntimeExecution(ctx context.Context, home string) (runtimeExecutionIdentity, error) {
	if err := ctx.Err(); err != nil {
		return runtimeExecutionIdentity{}, err
	}
	canonical, err := installregistry.NormalizePath(home, "")
	if err != nil {
		return runtimeExecutionIdentity{}, err
	}
	resources, err := installownership.Inspect(ctx, installownership.Options{Home: canonical})
	if err != nil {
		return runtimeExecutionIdentity{}, err
	}
	defer resources.Close()
	identity := resources.Identity
	if !resources.RuntimeResourcesVerified || identity == nil || !identity.SourceVerified || !identity.CurrentPlatform {
		return runtimeExecutionIdentity{}, errors.New("selected native runtime resources are unverified")
	}
	entry := "tenetora"
	if identity.OS == "windows" {
		entry += ".exe"
	}
	// Derive the physical entry from the already-verified resource set. Never follow
	// a launcher a second time after inspection and borrow a redirected path.
	relative := "releases/" + identity.ReleaseID + "/bin/" + entry
	sha := ""
	for _, resource := range resources.Resources {
		if resource.Path == relative && resource.Ownership == installownership.OwnedNative {
			sha = resource.SHA256
			break
		}
	}
	if sha == "" {
		return runtimeExecutionIdentity{}, errors.New("selected native executable identity is unavailable")
	}
	current, err := installownership.Revalidate(ctx, installownership.Options{Home: canonical}, resources.Snapshot)
	_ = current.Close()
	if err != nil {
		return runtimeExecutionIdentity{}, err
	}
	return runtimeExecutionIdentity{path: filepath.Join(canonical, filepath.FromSlash(relative)), sha256: sha, version: identity.Version}, nil
}

// Keep the serialized v1 tuple unchanged while sharing its derivation between
// actual-execution recording and independently verified runtime projection.
func observationExecutionFingerprint(platform, path, binarySHA, version string) string {
	identity := sha256.Sum256([]byte("tenetora-go-cli\x00" + platform + "\x00" + path + "\x00" + binarySHA + "\x00" + version))
	return hex.EncodeToString(identity[:])
}

// A generic observe call identifies its actual executing Go binary, rather
// than borrowing the installed plugin's advertised source. Thus it cannot
// fabricate a native host observation just by naming that host's platform.
func executingObservationSource(platform string) (runtimeobservation.Source, error) {
	executable, file, err := openObservationExecutable()
	if err != nil {
		return runtimeobservation.Source{}, err
	}
	defer file.Close()
	source, _, err := fingerprintObservationExecutable(platform, executable, file, sameObservationExecutable)
	return source, err
}

func openObservationExecutable() (string, *os.File, error) {
	executable, err := observationExecutablePath()
	if err != nil {
		return "", nil, err
	}
	file, err := os.Open(executable)
	return executable, file, err
}

func sameObservationExecutable(before, after os.FileInfo) bool {
	return os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime() == after.ModTime()
}

func fingerprintObservationExecutable(platform, executable string, file *os.File, same func(os.FileInfo, os.FileInfo) bool) (runtimeobservation.Source, os.FileInfo, error) {
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() > 256*1024*1024 {
		return runtimeobservation.Source{}, nil, errors.New("executing observation binary is unavailable")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, 256*1024*1024+1))
	if err != nil || n != before.Size() {
		return runtimeobservation.Source{}, nil, errors.New("executing observation binary changed")
	}
	after, err := file.Stat()
	named, e := os.Stat(executable)
	if err != nil || e != nil || !same(before, after) || !same(after, named) {
		return runtimeobservation.Source{}, nil, errors.New("executing observation binary changed")
	}
	return runtimeobservation.Source{Kind: "go-cli", Fingerprint: observationExecutionFingerprint(platform, executable, hex.EncodeToString(hash.Sum(nil)), buildinfo.Version), Version: buildinfo.Version}, after, nil
}

// Observation storage expansion uses the caller-selected home; named accounts
// are never looked up as a side effect of a status or observe invocation.
func observationDirectory(raw, userHome string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if strings.HasPrefix(raw, "~") && raw != "~" && !strings.HasPrefix(raw, "~/") && !strings.HasPrefix(raw, "~\\") {
		return "", errors.New("named user home expansion is unsupported for observation storage")
	}
	return installregistry.NormalizePath(raw, userHome)
}
