package installunit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"path"
	"regexp"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// MachineMembership is a diagnostic record in the immutable producer intent.
// Its exact Before publication is selected by the machine owner and checked by
// the producer before publication. A caller's decoded struct is not a binding.
type MachineMembership struct {
	OperationID string                  `json:"operation_id"`
	Before      safeio.PublicationProof `json:"before"`
}

type machineMembershipBinding struct {
	facts        MachineMembership
	store        *safeio.Store // Borrowed until the participant/restart is closed.
	input        *safeio.InputVersion
	raw          []byte
	qualify      func(context.Context, string) error
	locatorInput *safeio.InputVersion
	locatorRaw   []byte
	locatorProof safeio.PublicationProof
}

var machineBeforeName = lazypattern.New(`\.([a-f0-9]{32})\.before-[0-9]{8}\.json$`)

func validateMachineMembership(value *MachineMembership) error {
	if value == nil {
		return nil // A standalone producer and historical intents stay valid.
	}
	p := value.Before
	match := machineBeforeName.FindStringSubmatch(p.Path)
	if !idPattern.MatchString(value.OperationID) || len(match) != 2 || match[1] != value.OperationID ||
		p.Format != "tenetora-go-publication-v1" || !hashPattern.MatchString(p.Root) ||
		!hashPattern.MatchString(p.SHA) || !nativeIDPattern.MatchString(p.FileID) ||
		!nativeIDPattern.MatchString(p.ParentID) || p.Mode != 0600 ||
		path.Dir(p.Path) != "." || path.Dir(p.Anchor) != "." || path.Dir(p.Temporary) != "." ||
		!regexp.MustCompile(`^\.tenetora-init-pub-[a-f0-9]{32}$`).MatchString(p.Anchor) ||
		!regexp.MustCompile(`^\.tenetora-write-[a-f0-9]{32}$`).MatchString(p.Temporary) {
		return ErrConflict
	}
	return safeio.ValidateComponent(p.Path)
}

func machineMembershipFacts(o Options) *MachineMembership {
	if o.machineMembership == nil {
		return nil
	}
	value := o.machineMembership.facts
	return &value
}

func (b *machineMembershipBinding) check(ctx context.Context) error {
	if b == nil || b.store == nil || b.input == nil {
		return ErrConflict
	}
	if err := validateMachineMembership(&b.facts); err != nil {
		return err
	}
	raw, err := b.store.ReadInput(ctx, b.facts.Before.Path, 16*maxMetadataBytes, b.input)
	if err != nil || !bytes.Equal(raw, b.raw) {
		return errors.Join(ErrConflict, err)
	}
	if err := b.store.CheckPublication(ctx, b.facts.Before); err != nil {
		return err
	}
	if b.locatorInput != nil {
		raw, err := b.store.ReadInput(ctx, b.locatorName(), maxMetadataBytes, b.locatorInput)
		if err != nil || !bytes.Equal(raw, b.locatorRaw) {
			return errors.Join(ErrConflict, err)
		}
		if b.locatorProof.Format != "" {
			return b.store.CheckPublication(ctx, b.locatorProof)
		}
	}
	return nil
}

func (b *machineMembershipBinding) close() error {
	if b == nil {
		return nil
	}
	return errors.Join(b.input.Close(), b.locatorInput.Close())
}

// BindMachineBefore establishes the immutable machine-to-producer membership
// before Apply. It consumes the exact publication of this participant's actual
// private Before; it never replaces a capture with caller-provided JSON.
func (p *MachineParticipant) BindMachineBefore(ctx context.Context, control *safeio.Store, before safeio.PublicationProof, operationID string, qualifier ...func(context.Context, string) error) (returned error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return fs.ErrClosed
	}
	if p.applied || control == nil || p.options.machineMembership != nil || len(qualifier) > 1 {
		return ErrConflict
	}
	if err := p.checkCaptured(ctx); err != nil {
		return err
	}
	value := MachineMembership{OperationID: operationID, Before: before}
	if err := validateMachineMembership(&value); err != nil {
		return err
	}
	raw, input, err := control.SelectPublicationInput(ctx, before, before.Path, 16*maxMetadataBytes)
	if err != nil {
		return err
	}
	bound := &machineMembershipBinding{facts: value, store: control, input: input, raw: raw}
	if len(qualifier) == 1 {
		bound.qualify = qualifier[0]
	}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, bound.close())
		}
	}()
	actual, err := json.Marshal(p.before)
	if err != nil || !bytes.Equal(append(actual, '\n'), raw) {
		return errors.Join(ErrConflict, err)
	}
	if err := bound.check(ctx); err != nil {
		return err
	}
	p.options.machineMembership = bound
	priorCheckpoint := p.options.Checkpoint
	p.options.Checkpoint = func(ctx context.Context, phase string) error {
		if err := bound.check(ctx); err != nil {
			return err
		}
		if priorCheckpoint != nil {
			return priorCheckpoint(ctx, phase)
		}
		return nil
	}
	return nil
}
