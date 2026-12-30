package installunit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// A layout candidate is only routing data. The old selector retains actual
// roots and authenticates its controller/intent/terminal/proofs; the new writer
// repeats those checks after acquiring the same target and unit locks.
type codexProjectLayout struct {
	Target, Store, SkillBase, Kind string
	Binding                        binding
	Legacy                         *codexProjectLegacy
}
type codexProjectLegacy struct {
	old  *selected
	view *recoveryView
	op   *operation
}

func (l *codexProjectLegacy) close() {
	if l == nil {
		return
	}
	l.view.close()
	if l.op != nil {
		l.op.wire.close()
	}
	l.old.close()
}
func (l *codexProjectLegacy) check(ctx context.Context, s *selected) error {
	if l == nil {
		return nil
	}
	if s.binding != l.old.binding {
		return ErrConflict
	}
	if l.view != nil {
		if err := l.view.check(ctx, l.old); err != nil {
			return err
		}
	}
	return l.old.checkRoots(ctx, true)
}
func selectCodexProjectLayout(ctx context.Context, o Options) (*codexProjectLayout, error) {
	if o.Tool != "codex" || o.Scope != "project" || !codexProject(o) {
		return nil, nil
	}
	oldOptions := o
	oldOptions.codexProjectLayout = nil
	oldOptions.CodexHooks = "auto"
	oldOptions.codexProjectMode = ""
	oldOptions.TargetRoot = filepath.Join(o.Root, ".codex/skills")
	// Look for an old controller before interpreting the shared skills tree.
	// The newer .codex controller can legitimately own links in that tree.
	old, err := selectRecoveryAssessmentUnit(ctx, oldOptions)
	if recoveryInputMissing(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("Codex legacy project selector: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			old.close()
		}
	}()
	// Inspect a bounded private carrier only to select the known old geometry.
	// A promoted carrier is fully authenticated by the ordinary new selector.
	layout := &codexProjectLayout{Target: oldOptions.TargetRoot, Store: old.target.Path(), SkillBase: old.binding.Target, Binding: old.binding, Kind: "legacy"}
	w, err := readWire(ctx, old.home, old.operationPath)
	if errors.Is(err, safeio.ErrFixedPending) && o.machineMembership != nil && o.TargetRoot == layout.Target {
		if err := o.machineMembership.check(ctx); err != nil {
			return nil, err
		}
		// This selects a grammar for immutable intent verification. Pending
		// contents do not establish ownership or authorize a write.
		layout.Kind = "pending"
		layout.Legacy = &codexProjectLegacy{old: old}
		keep = true
		return layout, nil
	}
	if err != nil {
		return nil, err
	}
	defer w.close()
	if !w.present {
		return nil, nil
	}
	if err := old.checkSourcePeers(ctx); err != nil {
		return nil, err
	}
	var hint operation
	if json.Unmarshal(w.raw, &hint) != nil || hint.Binding != old.binding {
		return nil, fmt.Errorf("Codex legacy project binding: %w", ErrConflict)
	}
	project := hint.Proposal.CodexProject
	if hint.Proposal.MachineRestore != nil {
		var issued receipt
		if json.Unmarshal(hint.Proposal.MachineRestore.IssuedAfter, &issued) != nil {
			return nil, ErrConflict
		}
		project = issued.CodexProject
	}
	if project != nil {
		if project.LegacySkillBase != old.binding.Target || project.Path != "hooks.json" {
			return nil, fmt.Errorf("Codex promoted project geometry: %w", ErrConflict)
		}
		// The promoted controller includes both grammars. The ordinary new
		// selector authenticates it after routing; this retained old selector
		// only decodes the immutable legacy receipts/intents it still names.
		layout.Kind = "promoted"
		layout.Legacy = &codexProjectLegacy{old: old}
		keep = true
		return layout, nil
	}
	op, err := old.readOperationReadonly(ctx)
	if err != nil {
		return nil, err
	}
	if op == nil {
		return nil, ErrConflict
	}
	// The live old commitment fixes the geometry. Full controller checks
	// run in the selected writer, which can decode both old and promoted
	// intents, including an uncommitted promotion left by fixed recovery.
	view, err := old.selectRecovery(ctx, op)
	if err != nil {
		op.wire.close()
		return nil, err
	}
	legacy := &codexProjectLegacy{old: old, view: view, op: op}
	if view.current.Revision > 0 {
		if err := old.verifyReceipt(ctx, view.current); err != nil {
			view.close()
			op.wire.close()
			return nil, err
		}
	}
	if err := view.check(ctx, old); err != nil {
		view.close()
		op.wire.close()
		return nil, err
	}
	layout.Legacy = legacy
	keep = true
	return layout, nil
}

// CodexProjectInstallationTarget is read-only. Unknown existing skill files
// never select old geometry and do not become owned by matching content.
func CodexProjectInstallationTarget(ctx context.Context, o Options) (string, error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	target := filepath.Join(o.Root, ".codex")
	if o.Scope == "global" {
		return codexProjectProfile(o)
	}
	if o.CodexHooks == "off" {
		value, found, err := CodexProjectRemovalTarget(ctx, o)
		if err != nil {
			return "", err
		}
		if found {
			return value, nil
		}
	}
	layout, err := selectCodexProjectLayout(ctx, o)
	if err != nil {
		return "", err
	}
	if layout == nil {
		return target, nil
	}
	if layout.Legacy != nil {
		defer layout.Legacy.close()
	}
	return layout.Target, nil
}
func (s *selected) legacyCodexReceipt(raw []byte) bool {
	if s.options.codexProjectLayout == nil || s.options.codexProjectLayout.Legacy == nil {
		return false
	}
	var r receipt
	return json.Unmarshal(raw, &r) == nil && r.CodexProject == nil && r.MachineRestore == nil
}
func (s *selected) legacyCodexIntent(raw []byte) bool {
	if s.options.codexProjectLayout == nil || s.options.codexProjectLayout.Legacy == nil {
		return false
	}
	var i intent
	return json.Unmarshal(raw, &i) == nil && i.CodexProject == nil && i.MachineRestore == nil
}
func (s *selected) legacyCodexOperation(raw []byte) bool {
	if s.options.codexProjectLayout == nil || s.options.codexProjectLayout.Legacy == nil {
		return false
	}
	var o operation
	return json.Unmarshal(raw, &o) == nil && o.Proposal.CodexProject == nil && o.Proposal.MachineRestore == nil
}
func (s *selected) checkCodexProjectLegacy(ctx context.Context) error {
	if layout := s.options.codexProjectLayout; layout != nil && layout.Legacy != nil {
		return layout.Legacy.check(ctx, s)
	}
	return nil
}

// Only existing ancestors are opened; selecting an absent profile config
// creates no directory and never applies private ACLs to an ordinary parent.
func openCodexProjectConfig(ctx context.Context, absolute string) (*codexProjectConfig, error) {
	parent := filepath.Dir(absolute)
	for {
		info, err := os.Lstat(parent)
		if err == nil {
			if !info.IsDir() {
				return nil, ErrConflict
			}
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		next := filepath.Dir(parent)
		if next == parent {
			return nil, ErrConflict
		}
		parent = next
	}
	store, err := safeio.Open(parent)
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(parent, absolute)
	if err != nil {
		store.Close()
		return nil, err
	}
	root, err := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		store.Close()
		return nil, err
	}
	input := &codexProjectConfig{store: store, name: filepath.ToSlash(rel), root: root}
	parts := strings.Split(input.name, "/")
	if len(parts) > 1 {
		// parent is the nearest existing ancestor, so the first missing
		// component is a direct leaf under this retained root.
		prefix := parts[0]
		meta, err := store.SelectMetadata(ctx, prefix, safeio.MetadataObserve)
		if errors.Is(err, fs.ErrNotExist) {
			if _, again := store.EntryKind(prefix); !errors.Is(again, fs.ErrNotExist) {
				root.Close()
				store.Close()
				return nil, safeio.ErrChanged
			}
			input.missingParent = prefix
			return input, nil
		}
		if meta != nil {
			meta.Close()
		}
		root.Close()
		store.Close()
		if err != nil {
			return nil, err
		}
		return nil, safeio.ErrChanged
	}
	return input, nil
}

func (s *selected) checkCodexConfigAbsent(ctx context.Context, input *codexProjectConfig) error {
	if input.missingParent != "" {
		_, err := input.store.EntryKind(input.missingParent)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		wanted := filepath.Join(s.options.Root, ".codex")
		if s.codexProject.preparedParentID == "" || filepath.Join(input.store.Path(), filepath.FromSlash(input.missingParent)) != wanted {
			return safeio.ErrChanged
		}
		parent, err := input.store.SelectMetadata(ctx, input.missingParent, safeio.MetadataObserve)
		if err != nil {
			return err
		}
		defer parent.Close()
		facts, err := parent.Facts()
		if err != nil || facts.Kind != "directory" || facts.NativeID != s.codexProject.preparedParentID {
			return safeio.ErrChanged
		}
	}
	if _, err := input.store.EntryKind(input.name); !errors.Is(err, fs.ErrNotExist) {
		return safeio.ErrChanged
	}
	return nil
}
func (s *selected) recordCodexProjectParent(ctx context.Context, relative, id string) error {
	if s.codexProject == nil || filepath.Join(s.target.Path(), filepath.FromSlash(relative)) != filepath.Join(s.options.Root, ".codex") {
		return nil
	}
	s.codexProject.preparedParentID = id
	return s.checkCodexProjectRoots(ctx)
}
