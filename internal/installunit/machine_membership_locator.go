package installunit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const machineLocatorFormat = "tenetora-go-machine-unit-locator-v1"

// A locator only finds a finite canonical producer unit. It never grants
// restoration, ownership, creator or cleanup authority.
type machineUnitLocator struct {
	Format     string            `json:"format"`
	Membership MachineMembership `json:"membership"`
	Binding    binding           `json:"binding"`
	Source     sourceIdentity    `json:"source"`
}

func (b *machineMembershipBinding) locatorName() string { return b.facts.Before.Path + ".unit.json" }

func machineUnitStoreGeometry(ctx context.Context, options Options, target string) (string, string, error) {
	options.TargetRoot = target
	store := filepath.Dir(target)
	var err error
	switch {
	case machineCodexProjectRoute(options) && (options.Scope == "global" || target == filepath.Join(options.Root, ".codex")):
		store, err = codexProjectStoreParent(options)
	case zcodeGlobal(options.Tool, options.Scope):
		store, err = zcodeStoreParent(ctx, options)
	}
	if err != nil {
		return "", "", err
	}
	name, err := filepath.Rel(store, target)
	if err != nil || name == "." || !inside(store, target) {
		return "", "", errors.Join(ErrConflict, err)
	}
	return store, filepath.ToSlash(name), nil
}

func validateMachineLocator(ctx context.Context, v machineUnitLocator, before MachineBefore, member MachineMembership, options Options) error {
	store, name, err := machineUnitStoreGeometry(ctx, options, before.TargetRoot)
	if err != nil {
		return err
	}
	base := v.Binding
	unit := base.UnitID
	base.UnitID = ""
	canonicalUnit := digest(encode(base)) == unit
	if !canonicalUnit && zcodeGlobal(options.Tool, options.Scope) && before.UnitID == unit {
		// A settled cache transfer derives its own generation ID. A locator
		// can reuse it only from the exact captured receipt. Selection still
		// verifies the transfer's immutable commit and current journal.
		var current receipt
		canonicalUnit = strictjson.Decode(before.CurrentReceipt, &current) == nil && current.Binding == v.Binding && current.ZCode != nil
	}
	project := digest([]byte(options.Root))
	if options.Scope == "global" {
		project = ""
	}
	if v.Format != machineLocatorFormat || v.Membership != member || validateMachineMembership(&v.Membership) != nil || v.Source != before.DesiredSource || !hashPattern.MatchString(unit) || !canonicalUnit ||
		v.Binding.Tool != options.Tool || v.Binding.Scope != options.Scope || v.Binding.HomeSHA256 != digest([]byte(options.Homes.RuntimeHome)) || v.Binding.StoreSHA256 != digest([]byte(store)) ||
		v.Binding.Target != name || v.Binding.ProjectSHA256 != project || !nativeIDPattern.MatchString(v.Binding.HomeID) || !nativeIDPattern.MatchString(v.Binding.StoreID) || !nativeIDPattern.MatchString(v.Binding.TargetID) ||
		before.UnitID != "" && before.UnitID != unit || before.Present && v.Binding.TargetID != before.Namespace.TargetID {
		return ErrConflict
	}
	return nil
}

func (b *machineMembershipBinding) ensureLocator(ctx context.Context, options Options, unit binding, source sourceIdentity) error {
	if err := b.check(ctx); err != nil {
		return err
	}
	if b.qualify == nil {
		return errors.Join(ErrConflict, errors.New("machine control publication requires its retained namespace qualifier"))
	}
	var before MachineBefore
	if err := strictjson.DecodeBounded(b.raw, &before, 16*maxMetadataBytes); err != nil {
		return err
	}
	v := machineUnitLocator{Format: machineLocatorFormat, Membership: b.facts, Binding: unit, Source: source}
	if err := validateMachineLocator(ctx, v, before, b.facts, options); err != nil {
		return err
	}
	raw := encode(v)
	if b.locatorInput != nil {
		if !bytes.Equal(raw, b.locatorRaw) {
			return ErrConflict
		}
		return b.check(ctx)
	}
	existing, input, err := b.store.SelectInput(ctx, b.locatorName(), maxMetadataBytes, safeio.InputPrivateState)
	if err == nil {
		if !bytes.Equal(existing, raw) {
			return errors.Join(ErrConflict, input.Close())
		}
		b.locatorInput, b.locatorRaw = input, existing
		return b.check(ctx)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := b.qualify(ctx, b.locatorName()); err != nil {
		return err
	}
	var proof safeio.PublicationProof
	if err := b.store.PublishModeContext(ctx, b.locatorName(), raw, 0600, func(value safeio.PublicationProof) error { proof = value; return nil }); err != nil {
		return err
	}
	actual, selected, err := b.store.SelectPublicationInput(ctx, proof, b.locatorName(), maxMetadataBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, raw) {
		return errors.Join(ErrConflict, selected.Close())
	}
	b.locatorInput, b.locatorRaw, b.locatorProof = selected, actual, proof
	return b.check(ctx)
}

func (r *MachineRestart) selectLocator(ctx context.Context) (*machineUnitLocator, error) {
	b := r.membership
	if b.locatorInput != nil {
		if err := b.check(ctx); err != nil {
			return nil, err
		}
		var v machineUnitLocator
		if strictjson.Decode(b.locatorRaw, &v) != nil || validateMachineLocator(ctx, v, r.before, b.facts, r.options) != nil {
			return nil, ErrConflict
		}
		return &v, nil
	}
	raw, input, err := b.store.SelectInput(ctx, b.locatorName(), maxMetadataBytes, safeio.InputPrivateState)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var v machineUnitLocator
	if strictjson.Decode(raw, &v) != nil || validateMachineLocator(ctx, v, r.before, b.facts, r.options) != nil || !bytes.Equal(raw, encode(v)) {
		return nil, errors.Join(ErrConflict, input.Close())
	}
	b.locatorInput, b.locatorRaw = input, raw
	if err := b.check(ctx); err != nil {
		return nil, err
	}
	return &v, nil
}
