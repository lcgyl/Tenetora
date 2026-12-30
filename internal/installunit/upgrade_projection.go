package installunit

import (
	"context"
	"errors"
	"slices"

	"github.com/lcgyl/tenetora/internal/dshintegration"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// UpgradeProjection holds the exact published resource identities needed
// after a process exits between unit preparation and runtime activation.
type UpgradeProjection struct {
	Root        string                     `json:"root"`
	Files       []safeio.PublicationProof  `json:"files"`
	Links       []safeio.SymlinkProof      `json:"links,omitempty"`
	RuntimeHome string                     `json:"runtime_home"`
	Records     []upgradeRecordVersion     `json:"records"`
	DSHManifest *machineAuthoredBefore     `json:"dsh_manifest,omitempty"`
	Auxiliary   []installcoord.TargetFacts `json:"auxiliary_namespaces,omitempty"`
}

type upgradeRecordVersion struct {
	Path     string `json:"path"`
	NativeID string `json:"native_id"`
	SHA256   string `json:"sha256"`
	Mode     uint32 `json:"mode"`
}

func (p *MachineParticipant) UpgradeProjection(ctx context.Context) (UpgradeProjection, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.checkAfter(ctx); err != nil {
		return UpgradeProjection{}, err
	}
	selection := p.active
	projection := UpgradeProjection{Root: selection.target.Path(), Files: slices.Clone(p.after.Resources), RuntimeHome: selection.home.Path()}
	if p.options.MachineRoleDemotion && p.after.CursorRetirement != nil {
		projection.Files = append(projection.Files, *p.after.CursorRetirement)
	}
	projection.Links = slices.Clone(p.after.Links)
	projection.DSHManifest = p.before.DSHManifest
	for n, target := range p.auxiliary {
		facts := p.before.AuxiliaryNamespaces[n]
		if prepared := p.options.machineAuxPrepared[target]; prepared != nil {
			after, err := prepared.Facts()
			if err != nil || len(after.Created) != 1 || after.Created[0].Path != facts.Path {
				return UpgradeProjection{}, errors.Join(ErrConflict, err)
			}
			facts.Present, facts.TargetID = true, after.Created[0].NativeID
			facts.Ancestor, facts.AncestorID, facts.Missing = facts.Path, facts.TargetID, nil
		}
		projection.Auxiliary = append(projection.Auxiliary, facts)
	}
	for _, path := range []string{selection.currentPath, selection.operationPath, selection.intentPath(p.after.TransactionID), selection.terminalPath(p.after.TransactionID)} {
		record, err := observeUpgradeRecord(ctx, selection.home, path)
		if err != nil {
			return UpgradeProjection{}, err
		}
		projection.Records = append(projection.Records, record)
	}
	if err := p.checkAfter(ctx); err != nil {
		return UpgradeProjection{}, err
	}
	return projection, nil
}

func observeUpgradeRecord(ctx context.Context, store *safeio.Store, path string) (_ upgradeRecordVersion, returned error) {
	_, input, err := store.SelectInput(ctx, path, maxMetadataBytes, safeio.InputPrivateState)
	if err != nil {
		return upgradeRecordVersion{}, err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	facts, err := input.Facts()
	if err != nil {
		return upgradeRecordVersion{}, err
	}
	return upgradeRecordVersion{path, facts.NativeID, facts.SHA256, uint32(facts.Mode.Perm())}, input.Check(ctx, store, path)
}

func (p UpgradeProjection) Check(ctx context.Context) (returned error) {
	if len(p.Files) == 0 || len(p.Files) > 128 || len(p.Links) > 9 || len(p.Records) != 4 || len(p.Auxiliary) > 2 {
		return ErrConflict
	}
	store, err := safeio.Open(p.Root)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	if store.Path() != p.Root {
		return safeio.ErrChanged
	}
	for _, before := range p.Auxiliary {
		target, err := installcoord.Capture(ctx, before.Path)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, target.Close()) }()
		actual, err := target.Facts()
		if err != nil || !actual.Present || actual.Path != before.Path || actual.TargetID != before.TargetID {
			return errors.Join(safeio.ErrChanged, err)
		}
		if err := target.Check(ctx); err != nil {
			return err
		}
	}
	if manifest := p.DSHManifest; manifest != nil {
		if err := manifest.check(ctx, store, manifest.Path, dshintegration.MaxProfileBytes); err != nil {
			return err
		}
	}
	for _, proof := range p.Files {
		if err := store.CheckPublication(ctx, proof); err != nil {
			return err
		}
	}
	for _, proof := range p.Links {
		if err := store.CheckSymlink(ctx, proof); err != nil {
			return err
		}
	}
	runtime, err := safeio.Open(p.RuntimeHome)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, runtime.Close()) }()
	if runtime.Path() != p.RuntimeHome {
		return safeio.ErrChanged
	}
	for _, expected := range p.Records {
		actual, err := observeUpgradeRecord(ctx, runtime, expected.Path)
		if err != nil || actual != expected {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	return ctx.Err()
}
