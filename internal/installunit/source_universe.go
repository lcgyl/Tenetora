package installunit

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"runtime"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// Only exact known autoload-family paths are inspected. Unrelated SDK peers
// are neither read, enumerated for ownership nor automatically removed.
func (s *selected) checkSourceUniverse(ctx context.Context) error {
	if err := s.checkRuntimeOwner(ctx); err != nil {
		return err
	}
	if s.dsh != nil {
		return s.checkDSHSurface(ctx)
	}
	if zcodeGlobal(s.options.Tool, s.options.Scope) {
		return s.checkZcodeNativePeers(ctx)
	}
	if codexGlobal(s.options.Tool, s.options.Scope) {
		return s.checkCodexNativePeers(ctx)
	}
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		return s.checkClaudeNativePeers(ctx)
	}
	if s.options.Tool == "cursor" {
		return s.checkCursorSurface(ctx)
	}
	if !runtimeAdapter(s.options.Tool) {
		return nil
	}
	conflict := func() error { return fmt.Errorf("runtime-source-conflict: %w", ErrConflict) }
	if err := s.checkSourcePeers(ctx); err != nil {
		return err
	}
	primary := s.primaryRuntimePath()
	_, nameErr := s.target.EntryKind(primary)
	if errors.Is(nameErr, fs.ErrNotExist) {
		return nil
	}
	if nameErr != nil && !errors.Is(nameErr, safeio.ErrFixedPending) {
		return conflict()
	}
	op, err := s.readOperationReadonly(ctx)
	if err != nil {
		return errors.Join(conflict(), err)
	}
	if op == nil {
		return conflict()
	}
	defer func() { op.wire.close() }()
	view, err := s.selectRecovery(ctx, op)
	if err != nil {
		return errors.Join(conflict(), err)
	}
	defer view.close()
	proofs := append([]safeio.PublicationProof{}, view.current.Resources...)
	for _, e := range op.Entries {
		for _, p := range []*safeio.PublicationProof{e.Previous, e.Current} {
			if p != nil {
				proofs = append(proofs, *p)
			}
		}
	}
	for _, proof := range proofs {
		if proof.Path != primary {
			continue
		}
		selected := primary
		if errors.Is(nameErr, safeio.ErrFixedPending) {
			selected = proof.Anchor
			if err := s.target.CheckPublicationFile(ctx, proof, selected); err != nil {
				continue
			}
		} else if err := s.target.CheckPublication(ctx, proof); err != nil {
			continue
		}
		if runtime.GOOS == "windows" {
			if s.verifyWindowsPrivateProofFile(ctx, proof, selected) == nil {
				return nil
			}
			continue
		}
		raw, err := s.target.ReadFile(selected, maxFileBytes)
		mode, e := s.target.EntryKind(selected)
		if err == nil && e == nil && digest(raw) == proof.SHA && mode.Perm() == fs.FileMode(proof.Mode) {
			return nil
		}
	}
	return conflict()
}

func (s *selected) primaryRuntimePath() string {
	if s.dsh != nil {
		return path.Join(s.dsh.bundle, "package.json")
	}
	if s.options.Tool == "cursor" {
		return path.Join(s.binding.Target, "hooks.json")
	}
	name := "plugins/tenetora.js"
	if s.options.Tool == "pi" {
		name = "extensions/tenetora.ts"
	}
	return path.Join(s.binding.Target, name)
}
func (s *selected) checkSourcePeers(ctx context.Context) error {
	if err := s.checkLifecycleSurface(ctx); err != nil {
		return err
	}
	if s.dsh != nil {
		return s.checkDSHSurface(ctx)
	}
	if zcodeGlobal(s.options.Tool, s.options.Scope) {
		return s.checkZcodeNativePeers(ctx)
	}
	if codexGlobal(s.options.Tool, s.options.Scope) {
		return s.checkCodexNativePeers(ctx)
	}
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		return s.checkClaudeNativePeers(ctx)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.options.Tool == "cursor" {
		return s.checkCursorSurface(ctx)
	}
	for _, peer := range s.legacyRuntimePaths() {
		if _, err := s.target.EntryKind(peer); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("runtime-source-conflict: %w", ErrConflict)
		}
	}
	return nil
}
