package releasefetch

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/safeio"
)

type preparedInput struct {
	store *safeio.Store
	input *safeio.InputVersion
	name  string
}

// PreparedRelease keeps both caller-selected local files pinned. Its metadata
// is an offline input assertion, never evidence of remote channel resolution.
type PreparedRelease struct {
	archive    *LocalArchive
	descriptor ReleaseDescriptor
	facts      SelectionFacts
	inputs     []preparedInput
	closed     bool
}

func (p *PreparedRelease) Version() string               { return p.archive.Version() }
func (p *PreparedRelease) ManifestSHA256() string        { return p.archive.ManifestSHA256() }
func (p *PreparedRelease) SourceSHA256() string          { return p.archive.SourceSHA256() }
func (p *PreparedRelease) ResourceSHA256() string        { return p.archive.ResourceSHA256() }
func (p *PreparedRelease) BinarySHA256() string          { return p.archive.BinarySHA256() }
func (p *PreparedRelease) Descriptor() ReleaseDescriptor { return p.descriptor }
func (p *PreparedRelease) Facts() SelectionFacts         { return p.facts }
func (p *PreparedRelease) RunImage(ctx context.Context, run func(string) (bool, error)) error {
	if err := p.Check(ctx); err != nil {
		return err
	}
	return errors.Join(p.archive.RunImage(ctx, run), p.Check(ctx))
}
func (p *PreparedRelease) Check(ctx context.Context) error {
	if p == nil || p.closed || p.archive == nil {
		return sourceError("prepared-source-closed", nil)
	}
	for _, f := range p.inputs {
		if err := f.input.Check(ctx, f.store, f.name); err != nil {
			return err
		}
	}
	return p.archive.Check(ctx)
}
func (p *PreparedRelease) Materialize(ctx context.Context) (string, error) {
	if err := p.Check(ctx); err != nil {
		return "", err
	}
	dir, err := p.archive.Materialize(ctx)
	if err != nil {
		return "", err
	}
	if err := p.Check(ctx); err != nil {
		return "", err
	}
	return dir, nil
}
func (p *PreparedRelease) Close() error {
	if p == nil || p.closed {
		return nil
	}
	p.closed = true
	var err error
	if p.archive != nil {
		err = p.archive.Close()
	}
	for i := len(p.inputs) - 1; i >= 0; i-- {
		f := p.inputs[i]
		err = errors.Join(err, f.input.Close(), f.store.Close())
	}
	return err
}
func (p *PreparedRelease) read(ctx context.Context, filename string, maximum int64) ([]byte, error) {
	abs, err := filepath.Abs(filename)
	if err != nil {
		return nil, err
	}
	store, err := safeio.OpenInput(filepath.Dir(abs))
	if err != nil {
		return nil, err
	}
	name := filepath.Base(abs)
	raw, input, err := store.SelectInput(ctx, name, maximum, safeio.InputAuthored)
	if err != nil {
		return nil, errors.Join(err, store.Close())
	}
	p.inputs = append(p.inputs, preparedInput{store, input, name})
	return raw, nil
}

func OpenPreparedRelease(ctx context.Context, descriptorPath, zipPath, channel, expectedManifest string) (result *PreparedRelease, returned error) {
	if channel == "" {
		channel = "stable"
	}
	if !validChannel(channel) {
		return nil, sourceError("channel-invalid", nil)
	}
	p := &PreparedRelease{}
	defer func() {
		if returned != nil {
			if err := p.Close(); err != nil {
				returned = errors.Join(returned, sourceError("prepared-source-close", err))
			}
		}
	}()
	descriptorRaw, err := p.read(ctx, descriptorPath, MaxReleaseMetadataBytes)
	if err != nil {
		return nil, sourceError("prepared-descriptor-read", err)
	}
	// Validate the small descriptor before reading even the bounded ZIP input.
	d, err := ParseReleaseDescriptor(descriptorRaw, channel)
	if err != nil {
		return nil, err
	}
	if expectedManifest != "" && (!validDigest(expectedManifest) || expectedManifest != d.ManifestSHA256) {
		return nil, sourceError("manifest-pin-mismatch", nil)
	}
	zipRaw, err := p.read(ctx, zipPath, MaxArchiveBytes)
	if err != nil {
		return nil, sourceError("prepared-zip-read", err)
	}
	p.archive, p.descriptor, err = VerifyReleaseBytes(ctx, descriptorRaw, zipRaw, channel)
	if err != nil {
		return nil, err
	}
	d = p.descriptor
	p.facts = SelectionFacts{SourceKind: "prepared-offline", RequestedChannel: channel, EffectiveChannel: channel, Version: d.Version, OS: d.OS, Arch: d.Arch, VersionComparison: "not-requested", RemoteResolution: false}
	if err := p.Check(ctx); err != nil {
		return nil, sourceError("prepared-source-recheck", err)
	}
	return p, nil
}
