// Package releasefetch acquires explicitly selected native release inputs.
// Acquisition seals bytes; it does not grant target ownership or install hosts.
package releasefetch

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// The compressed transport and individual expanded members have separate
// bounds. This transport reuses the existing retained authored-input limit.
const MaxArchiveBytes int64 = 64 * 1024 * 1024
const maxBinaryBytes int64 = 64 * 1024 * 1024

// ErrOfflineZIPDigestMismatch means the offline archive differs from its pin.
var ErrOfflineZIPDigestMismatch = errors.New("offline native ZIP SHA256 does not match")

type LocalArchive struct {
	store        *safeio.Store
	input        *safeio.InputVersion
	sidecar      *safeio.InputVersion
	sidecarName  string
	name         string
	bundle       nativeinstall.Bundle
	temp         *safeio.PrivateTemp
	pins         map[string]*safeio.InputVersion
	sealed       bool
	materialized bool
	retainInputs bool
	closed       bool
	closeErr     error
}

// OpenLocalArchive never executes an archive member, writes an installation,
// or obtains the expected digest from the archive. expected pins manifest.json,
// retaining setup's existing --sha256 contract; it is NOT a ZIP digest.
func OpenLocalArchive(ctx context.Context, filename, expected string) (result *LocalArchive, returned error) {
	if len(expected) != 64 || strings.Trim(expected, "0123456789abcdef") != "" {
		return nil, errors.New("an explicit lowercase manifest SHA256 is required for the native ZIP")
	}
	return openLocalArchive(ctx, filename, expected, false)
}

// OpenUpgradeArchive independently pins the entire ZIP. The native manifest
// digest is derived only after that transport identity verifies.
func OpenUpgradeArchive(ctx context.Context, filename, expected string) (*LocalArchive, error) {
	if expected != "" && !validDigest(expected) {
		return nil, errors.New("invalid offline ZIP SHA256")
	}
	return openLocalArchive(ctx, filename, expected, true)
}

func openLocalArchive(ctx context.Context, filename, expected string, zipPin bool) (result *LocalArchive, returned error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(filename)
	if err != nil {
		return nil, sourceError("offline-zip-path", err)
	}
	a := &LocalArchive{name: filepath.Base(abs), pins: map[string]*safeio.InputVersion{}}
	defer func() {
		if returned != nil {
			if err := a.Close(); err != nil {
				returned = errors.Join(returned, sourceError("offline-zip-close", err))
			}
		}
	}()
	a.store, err = safeio.OpenInput(filepath.Dir(abs))
	if err != nil {
		return nil, sourceError("offline-zip-directory", err)
	}
	if zipPin && expected == "" {
		a.sidecarName = a.name + ".sha256"
		raw, sidecar, err := a.store.SelectInput(ctx, a.sidecarName, 4096, safeio.InputAuthored)
		if err != nil {
			return nil, sourceError("offline-zip-sha256-sidecar-unavailable", err)
		}
		a.sidecar = sidecar
		line := strings.TrimSpace(string(raw))
		digestEnd := strings.IndexAny(line, " \t")
		checksum, filename := line, ""
		if digestEnd >= 0 {
			checksum, filename = line[:digestEnd], strings.TrimPrefix(strings.TrimSpace(line[digestEnd:]), "*")
		}
		if !validDigest(checksum) || strings.ContainsAny(line, "\r\n\x00") || filename != "" && filename != a.name {
			return nil, errors.New("offline ZIP SHA256 sidecar does not match its archive")
		}
		expected = checksum
	}
	raw, input, err := a.store.SelectInput(ctx, a.name, MaxArchiveBytes, safeio.InputAuthored)
	if err != nil {
		return nil, sourceError("offline-zip-read", err)
	}
	a.input = input
	if zipPin {
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != expected {
			return nil, ErrOfflineZIPDigestMismatch
		}
	}
	a.bundle, err = verifyZIP(ctx, raw, expected, zipPin)
	if err != nil {
		return nil, err
	}
	a.sealed = true
	if err := a.Check(ctx); err != nil {
		return nil, sourceError("offline-zip-recheck", err)
	}
	return a, nil
}

// OpenZIPBytes accepts transport-owned memory, with no local file selection or
// ownership claim. The caller independently binds expected to manifest.json.
// Its verified bytes reuse exactly the same private materialization and close
// contract as offline acquisition. Concurrent mutation during the call is a
// caller data race; mutations after return cannot change the sealed bundle.
func OpenZIPBytes(ctx context.Context, raw []byte, expected string) (*LocalArchive, error) {
	bundle, err := VerifyZIP(ctx, raw, expected)
	if err != nil {
		return nil, err
	}
	return &LocalArchive{bundle: bundle, pins: map[string]*safeio.InputVersion{}, sealed: true}, nil
}

func (a *LocalArchive) Version() string        { return a.bundle.Manifest.Version }
func (a *LocalArchive) ManifestSHA256() string { return a.bundle.ManifestSHA256 }
func (a *LocalArchive) SourceSHA256() string   { return a.bundle.Manifest.SourceSHA256 }
func (a *LocalArchive) ResourceSHA256() string { return a.bundle.Manifest.PlatformResourceSHA256 }
func (a *LocalArchive) BinarySHA256() string   { return a.bundle.BinaryFile.SHA256 }

// Commit reads informational provenance from the retained, verified image.
// Development fixtures without a matching stamp have no release commit.
func (a *LocalArchive) Commit() string {
	if a == nil || a.closed {
		return ""
	}
	identity, err := buildinfo.ReadBinaryIdentity(a.bundle.Binary)
	if err != nil || identity.Version != a.Version() || identity.SourceSHA256 != a.SourceSHA256() || identity.ResourceSHA256 != a.ResourceSHA256() {
		return ""
	}
	return identity.Commit
}

// RunImage holds the verified bytes and the selected temporary executable
// through the caller's synchronous native process boundary.
func (a *LocalArchive) RunImage(ctx context.Context, run func(string) (bool, error)) (returned error) {
	if err := a.Check(ctx); err != nil {
		return err
	}
	image, err := safeio.NewPrivateTemp(ctx, "tenetora-native-worker-")
	if err != nil {
		return err
	}
	canClean := true
	defer func() {
		if canClean {
			returned = errors.Join(returned, image.Cleanup(context.WithoutCancel(ctx)))
		} else {
			returned = errors.Join(returned, image.Close(), fmt.Errorf("native worker scene retained at %s", image.Path()))
		}
	}()
	name, mode := "tenetora", fs.FileMode(0700)
	if runtime.GOOS == "windows" {
		name, mode = "tenetora.exe", 0600
	}
	if err := image.Store().PublishModeContext(ctx, name, a.bundle.Binary, mode); err != nil {
		return err
	}
	selected, err := image.Store().SelectInputDigest(ctx, name, maxBinaryBytes, safeio.InputAuthored)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, selected.Close()) }()
	facts, err := selected.Facts()
	if err != nil || facts.Size != a.bundle.BinaryFile.Size || facts.SHA256 != a.bundle.BinaryFile.SHA256 {
		return errors.Join(safeio.ErrChanged, err)
	}
	checkImage := func() error {
		return errors.Join(image.Check(ctx), selected.Check(ctx, image.Store(), name))
	}
	if err := errors.Join(a.Check(ctx), checkImage()); err != nil {
		canClean = false
		return err
	}
	var runErr error
	canClean, runErr = run(filepath.Join(image.Path(), name))
	// The worker may also read the materialized source by name.
	a.retainInputs = a.retainInputs || !canClean
	imageErr := checkImage()
	canClean = canClean && imageErr == nil
	return errors.Join(runErr, imageErr, a.Check(ctx))
}

func (a *LocalArchive) Check(ctx context.Context) error {
	if a == nil || a.closed || !a.sealed {
		return errors.New("native ZIP acquisition is closed or incomplete")
	}
	if a.store != nil || a.input != nil {
		if a.store == nil || a.input == nil {
			return errors.New("native ZIP local source fence is incomplete")
		}
		if err := a.input.Check(ctx, a.store, a.name); err != nil {
			return err
		}
		if a.sidecar != nil {
			if err := a.sidecar.Check(ctx, a.store, a.sidecarName); err != nil {
				return err
			}
		}
	}
	if a.temp != nil {
		if err := a.temp.Check(ctx); err != nil {
			return err
		}
		for name, pin := range a.pins {
			if err := pin.Check(ctx, a.temp.Store(), name); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

// Materialize creates only a private, creation-bound Go input scene. Files are
// not executed and retain private input permissions; nativeinstall alone owns
// final runtime layout/modes, receipts and publication.
func (a *LocalArchive) Materialize(ctx context.Context) (string, error) {
	if err := a.Check(ctx); err != nil {
		return "", err
	}
	if a.temp != nil && !a.materialized {
		return "", errors.New("native ZIP input scene was not completely materialized")
	}
	if a.temp == nil {
		var err error
		a.temp, err = safeio.NewPrivateTemp(ctx, "tenetora-native-zip-")
		if err != nil {
			return "", err
		}
		name := "bin/tenetora"
		if a.bundle.Manifest.OS == "windows" {
			name += ".exe"
		}
		for _, file := range []struct {
			name  string
			raw   []byte
			limit int64
		}{
			{"manifest.json", a.bundle.ManifestBytes, strictjson.MaxBytes},
			{name, a.bundle.Binary, maxBinaryBytes},
		} {
			pin, err := a.temp.CopyInput(ctx, file.name, file.raw, file.limit)
			if err != nil {
				return "", err
			}
			a.pins[file.name] = pin
		}
		a.materialized = true
	}
	if err := a.Check(ctx); err != nil {
		return "", err
	}
	return a.temp.Path(), nil
}

type CleanupError struct {
	Path  string
	Cause error
}

func (e *CleanupError) Error() string {
	return fmt.Sprintf("native ZIP input scene retained at %s: %v", e.Path, e.Cause)
}
func (e *CleanupError) Unwrap() error { return e.Cause }

// Close removes the selected input scene after synchronous operations.
// An unconfirmed worker exit requires keeping its source available.
func (a *LocalArchive) Close() error {
	if a == nil {
		return nil
	}
	if a.closed {
		return a.closeErr
	}
	a.closed = true
	var returned error
	for _, pin := range a.pins {
		returned = errors.Join(returned, pin.Close())
	}
	if a.temp != nil {
		if a.retainInputs {
			returned = errors.Join(returned, a.temp.Close(), &CleanupError{a.temp.Path(), errors.New("worker termination is unconfirmed")})
		} else if err := a.temp.Cleanup(context.Background()); err != nil {
			returned = errors.Join(returned, &CleanupError{a.temp.Path(), err})
		}
	}
	if a.input != nil {
		returned = errors.Join(returned, a.input.Close())
	}
	if a.sidecar != nil {
		returned = errors.Join(returned, a.sidecar.Close())
	}
	if a.store != nil {
		returned = errors.Join(returned, a.store.Close())
	}
	a.closeErr = returned
	return returned
}

// VerifyZIP performs the single bounded native archive/manifest validation,
// with no path I/O, execution or target writes. Returned bundle bytes are owned
// by VerifySealed, never aliases into the caller's transport buffer.
func VerifyZIP(ctx context.Context, raw []byte, expected string) (nativeinstall.Bundle, error) {
	return verifyZIP(ctx, raw, expected, false)
}

func verifyZIP(ctx context.Context, raw []byte, expected string, pinnedTransport bool) (nativeinstall.Bundle, error) {
	return verifyZIPTarget(ctx, raw, expected, pinnedTransport, runtime.GOOS, runtime.GOARCH, false)
}

// VerifyZIPTarget checks a bounded native ZIP for an explicitly selected
// packaging target, using the same members and integrity rules as installation.
func VerifyZIPTarget(ctx context.Context, raw []byte, expected, osName, arch string) (nativeinstall.Bundle, error) {
	return verifyZIPTarget(ctx, raw, expected, false, osName, arch, true)
}

func verifyZIPTarget(ctx context.Context, raw []byte, expected string, pinnedTransport bool, osName, arch string, releaseModes bool) (nativeinstall.Bundle, error) {
	if int64(len(raw)) > MaxArchiveBytes {
		return nativeinstall.Bundle{}, errors.New("native ZIP exceeds compressed transport limit")
	}
	if _, _, _, err := zipFooter(raw); err != nil {
		return nativeinstall.Bundle{}, err
	}
	r, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nativeinstall.Bundle{}, fmt.Errorf("invalid native ZIP: %w", err)
	}
	if err := validateContainer(raw, r, osName); err != nil {
		return nativeinstall.Bundle{}, err
	}
	var manifest, binary []byte
	for _, file := range r.File {
		if err := ctx.Err(); err != nil {
			return nativeinstall.Bundle{}, err
		}
		limit := maxBinaryBytes
		requiredMode := fs.FileMode(0700)
		if file.Name == "manifest.json" {
			limit = strictjson.MaxBytes
			requiredMode = 0600
		}
		if file.Name == "bin/" {
			limit = 0
		}
		if releaseModes && file.Mode().Perm() != requiredMode {
			return nativeinstall.Bundle{}, errors.New("native ZIP member permissions differ from its release contract")
		}
		reader, err := file.Open()
		if err != nil {
			return nativeinstall.Bundle{}, err
		}
		content, readErr := io.ReadAll(io.LimitReader(contextReader{ctx, reader}, limit+1))
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil {
			return nativeinstall.Bundle{}, errors.Join(readErr, closeErr)
		}
		if int64(len(content)) > limit || uint64(len(content)) != file.UncompressedSize64 {
			return nativeinstall.Bundle{}, errors.New("native ZIP member exceeds its exact declared expansion")
		}
		if file.Name == "manifest.json" {
			manifest = content
		} else if file.Name != "bin/" {
			binary = content
		}
	}
	if err := ctx.Err(); err != nil {
		return nativeinstall.Bundle{}, err
	}
	if pinnedTransport {
		sum := sha256.Sum256(manifest)
		expected = hex.EncodeToString(sum[:])
	}
	return nativeinstall.VerifySealedTarget(manifest, binary, expected, osName, arch)
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}
