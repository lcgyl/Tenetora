package installunit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"slices"

	"github.com/lcgyl/tenetora/internal/dshintegration"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const dshRetirementFormat = "tenetora-go-dsh-retirement-v1"

type DSHRetirement struct {
	Status           string                 `json:"status"`
	Profiles         []DSHRetirementProfile `json:"profiles"`
	Changed          bool                   `json:"changed"`
	RecoveryRequired bool                   `json:"recovery_required"`
}

type DSHRetirementProfile struct {
	Profile          string `json:"profile"`
	Status           string `json:"status"`
	Changed          bool   `json:"changed"`
	RecoveryRequired bool   `json:"recovery_required"`
	UnitID           string `json:"-"`
}

func InspectDSHRetirement(ctx context.Context, options Options) (DSHRetirement, error) {
	return retireDSH(ctx, options, false)
}

func ApplyDSHRetirement(ctx context.Context, options Options) (DSHRetirement, error) {
	return retireDSH(ctx, options, true)
}

func retireDSH(ctx context.Context, options Options, apply bool) (DSHRetirement, error) {
	out := DSHRetirement{Status: "absent", Profiles: []DSHRetirementProfile{}}
	if apply && options.observeRetiredRuntime {
		out.Status = "blocked"
		return out, ErrConflict
	}
	paths, err := dshRetirementProfiles(ctx, options)
	if err != nil {
		out.Status = "blocked"
		return out, err
	}
	for _, profile := range paths {
		view, err := retireDSHProfile(ctx, options, profile, false)
		if view.Status != "unrelated" {
			out.Profiles = append(out.Profiles, view)
		}
		if err != nil {
			out.Status = "blocked"
			out.RecoveryRequired = view.RecoveryRequired
			return out, err
		}
	}
	if len(out.Profiles) == 0 {
		return out, nil
	}
	out.Status = "detached"
	for i, profile := range out.Profiles {
		if profile.Status == "detached" {
			continue
		}
		if apply {
			view, err := retireDSHProfile(ctx, options, profile.Profile, true)
			out.Profiles[i] = view
			out.Changed = out.Changed || view.Changed
			out.RecoveryRequired = out.RecoveryRequired || view.RecoveryRequired
			if err != nil || view.Status != "detached" {
				out.Status = "blocked"
				if out.RecoveryRequired {
					out.Status = "recovery-required"
				}
				return out, errors.Join(ErrRecovery, err)
			}
		} else if profile.RecoveryRequired {
			out.Status, out.RecoveryRequired = "recovery-required", true
		} else if !out.RecoveryRequired {
			out.Status = "ready"
		}
	}
	if apply {
		view, err := retireDSH(ctx, options, false)
		if err != nil || view.Status != "detached" || len(view.Profiles) != len(out.Profiles) {
			out.Status, out.RecoveryRequired = "recovery-required", true
			return out, errors.Join(ErrRecovery, err)
		}
		for index, profile := range view.Profiles {
			if profile.Profile != out.Profiles[index].Profile || profile.UnitID != out.Profiles[index].UnitID {
				out.Status, out.RecoveryRequired = "recovery-required", true
				return out, ErrRecovery
			}
		}
	}
	return out, nil
}

func dshRetirementProfiles(ctx context.Context, options Options) ([]string, error) {
	home, err := installregistry.NormalizePath(selectedDSHHome(options), options.Homes.UserHome)
	if err != nil {
		return nil, err
	}
	var paths []string
	store, err := safeio.OpenInput(home)
	if err == nil {
		if store.Path() != home {
			return nil, errors.Join(safeio.ErrChanged, store.Close())
		}
		entries, readErr := store.ReadDirBounded(ctx, "profiles", 512)
		if readErr != nil && !recoveryInputMissing(readErr) {
			return nil, errors.Join(readErr, store.Close())
		}
		for _, entry := range entries {
			if entry.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
				return nil, errors.Join(safeio.ErrChanged, store.Close())
			}
			if entry.IsDir() {
				paths = append(paths, filepath.Join(home, "profiles", entry.Name()))
			}
		}
		if err := store.Close(); err != nil {
			return nil, err
		}
	} else if !recoveryInputMissing(err) {
		return nil, err
	}
	current, err := selectedDSHProfile(options)
	if err != nil {
		return nil, err
	}
	paths = append(paths, current)
	slices.Sort(paths)
	return slices.Compact(paths), nil
}

func readDSHRetirementProfile(ctx context.Context, profile, home string) (initialized, referenced bool, returned error) {
	store, err := safeio.OpenInput(profile)
	if recoveryInputMissing(err) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	if store.Path() != profile {
		return false, false, safeio.ErrChanged
	}
	manifest, err := store.ReadFile("package.json", dshintegration.MaxProfileBytes)
	initialized = err == nil
	if err != nil && !recoveryInputMissing(err) {
		return false, false, err
	}
	patch, err := store.ReadFile("cordis.patch.yml", dshintegration.MaxPatchBytes)
	if err != nil && !recoveryInputMissing(err) {
		return initialized, false, err
	}
	referenced, err = dshintegration.ReferencesRuntime(manifest, patch, profile, home)
	return initialized, referenced, err
}

func retireDSHProfile(ctx context.Context, options Options, profile string, apply bool) (out DSHRetirementProfile, returned error) {
	out = DSHRetirementProfile{Profile: profile, Status: "unrelated"}
	initialized, referenced, err := readDSHRetirementProfile(ctx, profile, options.Homes.RuntimeHome)
	patchPending := initialized && errors.Is(err, safeio.ErrFixedPending)
	if err != nil && !patchPending {
		out.Status = "blocked"
		return out, err
	}
	if !initialized {
		if referenced {
			out.Status = "blocked"
			return out, errors.New("uninitialized DSH profile still references the selected home")
		}
		return out, nil
	}
	env := make(map[string]string, len(options.Environment)+1)
	for key, value := range options.Environment {
		env[key] = value
	}
	env["DSH_PROFILE_DIR"] = profile
	options.Environment = env
	options.Tool, options.Scope, options.Action, options.Mode = "dsh", "global", "update", "auto"
	options.AllowSkillsOnly, options.RequireFull, options.Force = false, false, false
	options.TargetRoot = profile
	s, err := selectRecoveryAssessmentUnit(ctx, options)
	if err != nil {
		if !referenced && !patchPending {
			return out, nil
		}
		out.Status = "blocked"
		return out, errors.Join(errors.New("DSH reference has no verified profile ownership"), err)
	}
	defer s.close()
	current, err := readWire(ctx, s.home, s.currentPath)
	if err != nil {
		return out, err
	}
	defer func() { current.close() }()
	if !current.present {
		if referenced || patchPending {
			out.Status = "blocked"
			return out, errors.New("DSH profile references this home without its installation receipt")
		}
		return out, nil
	}
	out.Status, out.UnitID = "unverified", s.binding.UnitID
	if apply {
		s.unlockTarget, err = s.target.LockExisting(ctx, path.Join(s.binding.Target, ".tenetora-install.lock"))
		if err != nil {
			return out, err
		}
		s.unlockHome, err = s.home.LockExisting(ctx, s.unitDir+"/.lock")
		if err != nil {
			return out, err
		}
	}
	r, err := s.decodeReceipt(current.raw)
	if err != nil || r.DSH == nil || r.DSH.Mode != "native" {
		return out, errors.Join(ErrConflict, err)
	}
	receiptSHA := digest(current.raw)
	floor, err := s.floor(ctx)
	if err != nil || floor.Revision != r.Revision || floor.ID != r.TransactionID || floor.ReceiptSHA256 != receiptSHA {
		return out, errors.Join(ErrConflict, err)
	}
	op, err := s.readOperationReadonly(ctx)
	if op != nil {
		defer op.wire.close()
	}
	if err != nil || op == nil || op.Status != "committed" && op.Status != "rolled-back" {
		return out, errors.Join(ErrRecovery, err)
	}
	managed, err := s.dshManagedFromReceipt(ctx, r)
	if err != nil {
		return out, err
	}
	fence := func() error {
		return errors.Join(s.checkRoots(ctx, !s.options.observeRetiredRuntime), current.version.Check(ctx, s.home, s.currentPath),
			op.wire.version.Check(ctx, s.home, s.operationPath), s.validateDSHPolicy(ctx),
			s.verifyReceiptResources(ctx, r, false), s.verifyDSHInventory(ctx, r, nil))
	}
	if err := fence(); err != nil {
		return out, err
	}
	name := path.Join(s.unitDir, "dsh-retirement.json")
	journal, err := readWire(ctx, s.home, name)
	if err != nil {
		return out, err
	}
	defer func() { journal.close() }()
	record := claudeRetirementRecord{}
	patchPath := s.dsh.patch
	bundle := filepath.Join(s.target.Path(), filepath.FromSlash(s.dsh.bundle))
	projectPatch := func(raw []byte) ([]byte, error) {
		projected, err := dshintegration.RetirePatch(raw, managed, profile, bundle)
		if err != nil {
			return nil, err
		}
		reference, err := dshintegration.ReferencesRuntime(s.dsh.manifestRaw, projected, profile, s.options.Homes.RuntimeHome)
		if err != nil || reference {
			return nil, errors.Join(errors.New("DSH profile contains another reference to the selected home"), err)
		}
		return projected, nil
	}
	if patchPending && !journal.present {
		out.RecoveryRequired = true
		return out, ErrRecovery
	}
	if journal.present {
		if err := strictjson.Decode(journal.raw, &record); err != nil || record.Format != dshRetirementFormat ||
			record.Kind != "patch" || !hashPattern.MatchString(record.ReceiptSHA) ||
			(!record.Settled && record.ReceiptSHA != receiptSHA) || !s.validProof(record.Before, patchPath) ||
			record.After != nil && !s.validProof(*record.After, patchPath) ||
			record.Detached && (!record.Verified || record.After == nil) || record.Settled && !record.Verified {
			out.RecoveryRequired = true
			return out, errors.Join(ErrRecovery, err)
		}
		if !record.Settled {
			out.Status, out.RecoveryRequired = "recovery-required", true
			if !apply {
				return out, nil
			}
			if !record.Verified {
				raw, input, err := s.target.SelectPublicationAnchorInput(ctx, record.Before, dshintegration.MaxPatchBytes)
				if err != nil {
					return out, err
				}
				_, projectionErr := projectPatch(raw)
				if projectionErr == nil && record.After != nil {
					projectionErr = dshintegration.ValidateRecordedRetirementProjection(raw, managed, profile, bundle, record.After.SHA)
				}
				if err := errors.Join(projectionErr, input.Check(ctx, s.target, record.Before.Anchor), input.Close()); err != nil {
					return out, err
				}
				if record.After != nil && (record.After.Mode != record.Before.Mode ||
					record.After.ParentID != record.Before.ParentID) {
					return out, ErrRecovery
				}
			}
			neutral, err := s.prepareDSHNeutralRetirement(ctx, options, &record, receiptSHA, patchPath, apply)
			if err != nil {
				return out, err
			}
			defer func() { returned = errors.Join(returned, neutral.close()) }()
			if err := s.finishMetadataRetirement(ctx, &record, &journal, dshintegration.MaxPatchBytes); err != nil {
				return out, err
			}
			if err := s.finishDSHNeutralRetirement(ctx, options, neutral, patchPath); err != nil {
				return out, err
			}
			out.Changed = record.Detached
		} else {
			neutral, err := s.prepareDSHNeutralRetirement(ctx, options, &record, receiptSHA, patchPath, apply)
			if err != nil {
				return out, err
			}
			defer func() { returned = errors.Join(returned, neutral.close()) }()
			if neutral != nil {
				out.Status, out.RecoveryRequired = "recovery-required", true
				if !apply {
					return out, nil
				}
				out.Changed = true
			}
			if apply {
				if err := s.finishDSHNeutralRetirement(ctx, options, neutral, patchPath); err != nil {
					return out, err
				}
			}
		}
	}
	referenced, err = s.dshRetirementStillReferenced(ctx)
	if err != nil {
		return out, err
	}
	if !referenced {
		out.Status, out.RecoveryRequired = "detached", false
		return out, fence()
	}
	raw, input, err := s.target.SelectInput(ctx, patchPath, dshintegration.MaxPatchBytes, safeio.InputAuthored)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	projected, err := projectPatch(raw)
	if err != nil || bytes.Equal(raw, projected) {
		return out, errors.Join(ErrConflict, err)
	}
	out.Status = "ready"
	if err := errors.Join(input.Check(ctx, s.target, patchPath), fence()); err != nil || !apply {
		return out, err
	}
	facts, err := input.Facts()
	if err != nil {
		return out, err
	}
	mode := facts.Mode.Perm()
	record = claudeRetirementRecord{Format: dshRetirementFormat, ReceiptSHA: receiptSHA, Kind: "patch"}
	out.RecoveryRequired = true
	prior, err := s.target.EnsureJournaledInputAnchor(ctx, patchPath, digest(raw), mode, input, nil, func(proof safeio.PublicationProof) error {
		record.Before = proof
		return saveWire(ctx, s.home, name, &journal, encode(record))
	})
	if err != nil {
		return out, err
	}
	if err := s.target.ReplaceInput(ctx, patchPath, prior.SHA, mode, input, projected, mode, dshintegration.MaxPatchBytes, func(proof safeio.PublicationProof) error {
		if err := fence(); err != nil {
			return err
		}
		record.After = &proof
		if err := saveWire(ctx, s.home, name, &journal, encode(record)); err != nil {
			return err
		}
		return checkpoint(ctx, options, "dsh-retirement-issued")
	}); err != nil {
		outcome, _ := safeio.FixedOutcomeFromError(err)
		out.Changed = outcome.Published
		return out, err
	}
	out.Changed = true
	if err := checkpoint(ctx, options, "dsh-retirement-published"); err != nil {
		return out, err
	}
	if err := s.finishMetadataRetirement(ctx, &record, &journal, dshintegration.MaxPatchBytes); err != nil {
		return out, err
	}
	referenced, err = s.dshRetirementStillReferenced(ctx)
	if err != nil || referenced {
		return out, errors.Join(ErrRecovery, err)
	}
	out.Status, out.RecoveryRequired = "detached", false
	return out, fence()
}

func (s *selected) dshRetirementStillReferenced(ctx context.Context) (bool, error) {
	raw, err := s.target.ReadFile(s.dsh.patch, dshintegration.MaxPatchBytes)
	if err != nil && !recoveryInputMissing(err) {
		return false, err
	}
	referenced, err := dshintegration.ReferencesRuntime(s.dsh.manifestRaw, raw, s.dsh.profileAbs, s.options.Homes.RuntimeHome)
	if err != nil || referenced {
		return referenced, err
	}
	bundle := filepath.Join(s.target.Path(), filepath.FromSlash(s.dsh.bundle))
	if err := dshintegration.RetiredPatchClear(raw, s.dsh.profileAbs, bundle); err != nil {
		return false, errors.Join(errors.New("DSH profile still mounts the selected bundle"), err)
	}
	return false, nil
}
