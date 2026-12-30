package githooks

import (
	"context"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type MachineHookProjection struct {
	Before safeio.PublicationProof `json:"before"`
	Result MachineHookResult       `json:"result"`
}

func (p MachineHookProjection) Check(ctx context.Context, options Options, control *safeio.Store) error {
	return withMachineHookJournal(ctx, options, control, p.Before, false, func(owner *MachineHooks, j *operationJournal) error {
		if j == nil {
			if p.Result.Status == "updated" {
				return safeio.ErrChanged
			}
			return owner.checkOriginal(ctx)
		}
		if j.Status != "committed" || p.Result.Status != "updated" || len(j.Entries) != len(owner.scope.Inputs) {
			return safeio.ErrChanged
		}
		for _, entry := range j.Entries {
			if entry.Current == nil || owner.selectedStore(entry.Store).CheckPublication(ctx, *entry.Current) != nil {
				return safeio.ErrChanged
			}
		}
		return ctx.Err()
	})
}

func CompensateMachine(ctx context.Context, options Options, control *safeio.Store, before safeio.PublicationProof) error {
	return withMachineHookJournal(ctx, options, control, before, true, func(owner *MachineHooks, j *operationJournal) error {
		if j == nil || j.Status == "rolled-back" {
			return owner.checkOriginal(ctx)
		}
		if err := rollback(ctx, owner.project, owner.hooks, j); err != nil {
			return err
		}
		return owner.checkOriginal(ctx)
	})
}

func FinalizeMachine(ctx context.Context, options Options, control *safeio.Store, before safeio.PublicationProof) error {
	return withMachineHookJournal(ctx, options, control, before, true, func(owner *MachineHooks, j *operationJournal) error {
		if j == nil {
			return nil
		}
		if j.Status != "committed" {
			return safeio.ErrChanged
		}
		if err := cleanup(ctx, owner.project, owner.hooks, *j); err != nil {
			return err
		}
		j.MachineBefore = nil
		return saveJournal(owner.project, j)
	})
}

func (p *MachineHooks) selectedStore(kind string) *safeio.Store {
	if kind == "project" {
		return p.project
	}
	if kind == "hooks" {
		return p.hooks
	}
	return nil
}

func (p *MachineHooks) checkOriginal(ctx context.Context) error {
	for _, input := range p.scope.Inputs {
		store := p.selectedStore(input.Store)
		if store == nil {
			return safeio.ErrChanged
		}
		raw, selected, err := store.SelectInput(ctx, input.Path, maxHookBytes, safeio.InputAuthored)
		if !input.Present && errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrFixedPending) && !errors.Is(err, safeio.ErrChanged) {
			continue
		}
		if err != nil {
			return err
		}
		facts, err := selected.Facts()
		err = errors.Join(err, selected.Check(ctx, store, input.Path), selected.Close())
		if err != nil || !input.Present || digest(raw) != input.Digest || facts.NativeID != input.NativeID || uint32(facts.Mode.Perm()) != input.Mode {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	return ctx.Err()
}

func withMachineHookJournal(ctx context.Context, options Options, control *safeio.Store, before safeio.PublicationProof, writing bool,
	act func(*MachineHooks, *operationJournal) error) (returned error) {
	raw, input, err := control.SelectPublicationInput(ctx, before, before.Path, strictjson.MaxBytes)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	var scope MachineHookBefore
	if strictjson.Decode(raw, &scope) != nil || scope.Root != options.Root || len(scope.Inputs) > 12 {
		return safeio.ErrChanged
	}
	project, err := safeio.Open(scope.Root)
	if err != nil {
		return err
	}
	p := &MachineHooks{options: options, project: project, scope: MachineHookBefore{Root: scope.Root}}
	defer func() { returned = errors.Join(returned, p.Close()) }()
	if project.Path() != scope.Root {
		return safeio.ErrChanged
	}
	if err := p.openEffectiveHooks(ctx); err != nil {
		return err
	}
	if p.scope.Hooks != scope.Hooks || p.scope.Common != scope.Common {
		return safeio.ErrChanged
	}
	p.scope = scope
	if len(scope.Inputs) == 0 {
		return act(p, nil)
	}
	if writing {
		lock, err := project.Lock(ctx, ".tenetora/state/.commit-hooks.lock")
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, lock()) }()
		if p.hooks != nil {
			lock, err := p.hooks.Lock(ctx, ".tenetora-hooks.lock")
			if err != nil {
				return err
			}
			defer func() { returned = errors.Join(returned, lock()) }()
		}
		if _, err := project.RecoverFixed(ctx, operationPath); err != nil {
			return err
		}
	}
	operation, err := selectFile(project, "project", operationPath)
	if err != nil {
		return err
	}
	defer operation.close()
	if operation.input == nil {
		return act(p, nil)
	}
	j, err := decodeJournal(operation.content, project.Fingerprint())
	if err != nil {
		return err
	}
	if j.MachineBefore == nil {
		return act(p, nil)
	}
	if *j.MachineBefore != before || len(j.Entries) > len(scope.Inputs) {
		return safeio.ErrChanged
	}
	for n, entry := range j.Entries {
		want := scope.Inputs[n]
		if entry.Store != want.Store || entry.Path != want.Path || (entry.Previous != nil) != want.Present ||
			entry.Previous != nil && (entry.Previous.SHA != want.Digest || entry.Previous.FileID != want.NativeID || entry.Previous.Mode != want.Mode) ||
			entry.Current != nil && (entry.Current.SHA != want.After || entry.Current.Mode != want.AfterMode) {
			return safeio.ErrChanged
		}
	}
	hookID := ""
	if p.hooks != nil {
		hookID = p.hooks.Fingerprint()
	}
	if err := validateJournalStores(j, hookID, p.options.commonSHA, true); err != nil {
		return err
	}
	j.selection = operation
	defer func() {
		if j.selection != nil && j.selection != operation {
			j.selection.close()
		}
	}()
	return act(p, &j)
}
