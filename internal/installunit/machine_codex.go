package installunit

import (
	"context"
	"errors"
	"path"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func (s *selected) machineCodexNative() bool {
	return codexGlobal(s.options.Tool, s.options.Scope) && s.codex != nil &&
		s.codex.mode == "native" && (s.codexProject == nil || s.machineCodexProject() && s.codexCanonicalNative()) && s.codexAdoption == nil
}

func sameMachineCodexSpec(a, b *codexSpec) bool {
	return a == b || a != nil && b != nil && *a == *b
}

func (p *MachineParticipant) captureMachineCodex(ctx context.Context) (returned error) {
	s := p.observed
	if !s.machineCodexNative() {
		return nil
	}
	p.before.CodexNative = true
	name := path.Join(s.binding.Target, "config.toml")
	_, input, err := s.target.SelectInput(ctx, name, s.resourceLimit(name), safeio.InputAuthored)
	if recoveryInputMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	p.before.CodexConfig, err = machineAuthoredFacts(name, input)
	return errors.Join(err, input.Check(ctx, s.target, name))
}

func (s *selected) checkMachineCodex(ctx context.Context, b MachineBefore) error {
	if s.machineCodexNative() != b.CodexNative || !b.CodexNative && b.CodexConfig != nil {
		return ErrConflict
	}
	if !b.CodexNative {
		return nil
	}
	if err := s.checkCodexSDK(ctx); err != nil {
		return err
	}
	name := path.Join(s.binding.Target, "config.toml")
	return b.CodexConfig.check(ctx, s.target, name, s.resourceLimit(name))
}

func (s *selected) machineCodexIssued(i *codexIntent, b MachineBefore) bool {
	return b.CodexNative && i != nil && s.codexDocument(i.Document.Path) &&
		b.CodexConfig.matches(i.Document.Before) && (i.Document.Legacy != nil) == s.options.CodexLegacyRepair
}
