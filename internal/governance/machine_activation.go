package governance

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// MachineActivationView identifies the checked project projection at the
// runtime activation fence. It never grants rollback or retirement authority.
type MachineActivationView struct {
	Root          string                      `json:"root"`
	Status        string                      `json:"classification"`
	Before        safeio.PublicationProof     `json:"before"`
	Preparations  []MachinePrivacyPreparation `json:"preparations,omitempty"`
	CanonicalID   string                      `json:"canonical_id,omitempty"`
	ProjectionSHA string                      `json:"projection_sha256"`
	Prepared      bool                        `json:"prepared"`
}

func (p *MachineKeep) ActivationView(ctx context.Context, proof safeio.PublicationProof) (MachineActivationView, error) {
	seal := MachineActivationView{Root: p.store.Path(), Status: p.before.Classification.Status, Before: proof,
		CanonicalID: p.preparedCanonicalID, Prepared: p.NeedsNormalization()}
	var err error
	if seal.Prepared {
		if proof != p.beforeProof {
			return seal, safeio.ErrChanged
		}
		err = p.CheckNormalization(ctx)
	} else {
		err = p.Check(ctx)
	}
	if err != nil {
		return seal, err
	}
	for _, item := range []*MachinePrivacyPreparation{p.privacyPreparation, p.gitPrivacyPreparation} {
		if item != nil {
			seal.Preparations = append(seal.Preparations, *item)
		}
	}
	seal.ProjectionSHA, err = p.activationProjection(ctx)
	return seal, err
}

func (p *MachineKeep) activationProjection(ctx context.Context) (string, error) {
	if err := p.checkRoots(ctx); err != nil {
		return "", err
	}
	snapshot, err := canonicalMigrationSnapshotAt(ctx, p.store)
	if err != nil {
		return "", err
	}
	inputs := make([]MachineKeepInput, 0, len(snapshot.Files))
	for _, file := range snapshot.Files {
		name := Canonical + "/" + file.Path
		_, version, err := p.store.SelectInput(ctx, name, maxInitFileBytes, safeio.InputAuthored)
		if err != nil {
			return "", err
		}
		facts, err := version.Facts()
		if err := errors.Join(err, version.Check(ctx, p.store, name), version.Close()); err != nil ||
			facts.SHA256 != digest(file.Raw) || facts.Mode.Perm() != file.Mode {
			return "", errors.Join(safeio.ErrChanged, err)
		}
		inputs = append(inputs, MachineKeepInput{Path: name, SHA256: facts.SHA256, NativeID: facts.NativeID, Mode: uint32(file.Mode)})
	}
	classification, err := classifyAtStore(ctx, p.store, p.home)
	if err != nil {
		return "", err
	}
	if !p.IsLegacyMigration() && classification.Status != p.before.Classification.Status {
		return "", safeio.ErrChanged
	}
	if p.IsLegacyMigration() {
		if err := p.verifyLegacyRetirementBackup(ctx); err != nil {
			return "", err
		}
	} else if p.NeedsNormalization() {
		if err := p.checkClassification(ctx); err != nil {
			return "", err
		}
	}
	raw, err := json.Marshal(struct {
		Entries        []treeEntry
		Files          []MachineKeepInput
		Classification Classification
	}{snapshot.Entries, inputs, classification})
	return digest(raw), errors.Join(err, p.checkRoots(ctx))
}

func (v MachineActivationView) Check(ctx context.Context, home string, control *safeio.Store) (returned error) {
	var p *MachineKeep
	if v.Prepared {
		var err error
		p, err = openMachineNormalizationRecovery(ctx, v.Root, v.Status, home, control, v.Before, v.Preparations, v.CanonicalID, false)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, p.Close()) }()
		pointer, plan, err := p.normalizationPlan(ctx)
		if err != nil || pointer.State != "applying" {
			return errors.Join(safeio.ErrChanged, err)
		}
		if err := p.checkPreparedNormalization(ctx, pointer, plan); err != nil {
			return err
		}
	} else {
		raw, selected, err := control.SelectPublicationInput(ctx, v.Before, v.Before.Path, 16*strictjson.MaxBytes)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, selected.Close()) }()
		original, err := DecodeMachineKeepBefore(raw, v.Root, v.Status)
		if err != nil || original.NormalizationID != "" {
			return errors.Join(safeio.ErrChanged, err)
		}
		store, err := openClassificationRoot(v.Root)
		if err != nil {
			return err
		}
		p = &MachineKeep{store: store, home: home, before: original}
		defer func() { returned = errors.Join(returned, p.Close()) }()
		p.root, err = store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
		if err != nil {
			return err
		}
		p.canonical, err = store.SelectMetadata(ctx, Canonical, safeio.MetadataObserve)
		if err != nil {
			return err
		}
		root, rErr := p.root.Facts()
		canonical, cErr := p.canonical.Facts()
		if rErr != nil || cErr != nil || root.NativeID != original.RootNativeID || canonical.NativeID != original.CanonicalNativeID {
			return errors.Join(safeio.ErrChanged, rErr, cErr)
		}
	}
	got, err := p.activationProjection(ctx)
	if err != nil || got != v.ProjectionSHA {
		return errors.Join(safeio.ErrChanged, err)
	}
	return nil
}

func (v MachineActivationView) Finalize(ctx context.Context, home string, control *safeio.Store) (returned error) {
	if !v.Prepared {
		return nil
	}
	p, err := OpenMachineNormalizationRecovery(ctx, v.Root, v.Status, home, control, v.Before, v.Preparations, v.CanonicalID)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, p.Close()) }()
	return p.FinalizeNormalization(ctx)
}
