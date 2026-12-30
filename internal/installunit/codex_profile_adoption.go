package installunit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type codexOldProfile struct {
	Binding binding
	Store   string
}
type codexAdoptionSpec struct {
	Binding     binding                   `json:"old_binding"`
	Store       string                    `json:"old_store"`
	Receipt     []byte                    `json:"old_receipt"`
	IntentSHA   string                    `json:"old_intent_sha256"`
	TerminalSHA string                    `json:"old_terminal_sha256"`
	Before      []safeio.PublicationProof `json:"before"`
	Links       []safeio.SymlinkProof     `json:"links,omitempty"`
}
type codexProfileAdoption struct {
	pending                  *codexAdoptionSpec
	old                      *selected
	controller               *controllerSelection
	receipt                  receipt
	raw                      []byte
	intentWire, terminalWire *wire
	spec                     *codexAdoptionSpec
	before                   receipt
}

func (a *codexProfileAdoption) close() {
	if a == nil {
		return
	}
	a.intentWire.close()
	a.terminalWire.close()
	a.controller.close()
	a.old.close()
}
func (s *selected) profileAbsolute(relative string) string {
	return filepath.Join(s.target.Path(), filepath.FromSlash(relative))
}
func (s *selected) discoverCodexProfileAdoption(ctx context.Context) error {
	if !codexCanonicalGlobal(s.options) {
		return nil
	}
	current, err := readWire(ctx, s.home, s.currentPath)
	if err != nil && !errors.Is(err, safeio.ErrFixedPending) {
		return err
	}
	if current != nil {
		defer current.close()
		if current.present {
			var installed receipt
			if strictjson.Decode(current.raw, &installed) != nil || installed.Binding != s.binding {
				return ErrConflict
			}
			if !emptyRestoredLifecycle(installed) || len(installed.MachineRestore.CodexAdopted)+len(installed.MachineRestore.CodexAdoptedLinks) == 0 {
				return nil
			}
			if err := s.verifyMachineRestoreReceipt(ctx, installed); err != nil {
				return err
			}
		}
	}
	var pending *codexAdoptionSpec
	operationWire, wireErr := readWire(ctx, s.home, s.operationPath)
	if wireErr != nil && !errors.Is(wireErr, safeio.ErrFixedPending) {
		return wireErr
	}
	if operationWire != nil {
		var hint operation
		if operationWire.present && json.Unmarshal(operationWire.raw, &hint) == nil && hint.Binding == s.binding {
			iw, e := readWire(ctx, s.home, s.intentPath(hint.ID))
			if e != nil {
				operationWire.close()
				return e
			}
			var saved intent
			if iw.present && json.Unmarshal(iw.raw, &saved) == nil && saved.Binding == s.binding && digest(iw.raw) == hint.IntentSHA256 {
				pending = saved.CodexAdoption
			}
			iw.close()
		}
		operationWire.close()
	}
	entries, err := s.home.ReadDirBounded(ctx, stateDirectory, maxTransactions*4)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var chosen *codexProfileAdoption
	for _, entry := range entries {
		if !entry.IsDir() || !hashPattern.MatchString(entry.Name()) || entry.Name() == s.binding.UnitID {
			continue
		}
		w, err := readWire(ctx, s.home, path.Join(stateDirectory, entry.Name(), "current.json"))
		if err != nil {
			return err
		}
		if !w.present {
			w.close()
			continue
		}
		var hint receipt
		valid := json.Unmarshal(w.raw, &hint) == nil
		raw := bytes.Clone(w.raw)
		w.close()
		if !valid || hint.Binding.Tool != "codex" || hint.Binding.Scope != "global" || hint.Binding.HomeSHA256 != s.binding.HomeSHA256 || hint.Binding.HomeID != s.binding.HomeID || hint.Binding.TargetID != s.binding.TargetID || hint.Codex != nil || hint.Lifecycle == nil {
			continue
		}
		oldStore, err := transferStore(s.options.TargetRoot, hint.Binding)
		if err != nil {
			return err
		}
		o := s.options
		o.codexOldProfile = &codexOldProfile{hint.Binding, oldStore}
		o.CodexHooks = "off"
		o.codexProjectMode = ""
		o.TargetRoot = s.options.TargetRoot
		if hint.CodexProject != nil {
			o.CodexHooks = "project"
			o.Root = hint.CodexProject.ProjectRoot
			if o.Root == "" {
				o.Root = filepath.Dir(filepath.Dir(filepath.Join(oldStore, filepath.FromSlash(hint.CodexProject.Path))))
			}
		}
		old, err := selectUnitPhase(ctx, o, true)
		if err != nil {
			return err
		}
		if old.binding != hint.Binding || old.target.Path() != oldStore {
			old.close()
			return ErrConflict
		}
		c, err := old.selectController(ctx)
		if err != nil {
			old.close()
			return err
		}
		var r receipt
		var actual []byte
		if pending != nil && pending.Binding == hint.Binding {
			r, err = old.decodeReceipt(pending.Receipt)
			actual = bytes.Clone(pending.Receipt)
			if !bytes.Equal(actual, raw) {
				err = ErrRecovery
			}
		} else {
			r, actual, err = old.loadCurrent(ctx)
		}
		if err != nil || !bytes.Equal(actual, raw) {
			c.close()
			old.close()
			return errors.Join(ErrConflict, err)
		}
		iw, err := readWire(ctx, old.home, old.intentPath(r.TransactionID))
		if err != nil {
			c.close()
			old.close()
			return err
		}
		tw, err := readWire(ctx, old.home, old.terminalPath(r.TransactionID))
		if err != nil {
			iw.close()
			c.close()
			old.close()
			return err
		}
		a := &codexProfileAdoption{old: old, controller: c, receipt: r, raw: raw, intentWire: iw, terminalWire: tw, pending: pending}
		if chosen != nil {
			a.close()
			chosen.close()
			return ErrConflict
		}
		chosen = a
	}
	s.codexAdoption = chosen
	if chosen != nil && chosen.receipt.CodexProject != nil {
		spec := *chosen.receipt.CodexProject
		root := chosen.old.codexRecordedProjectRoot(spec)
		spec.ProjectRoot = root
		spec.Path = s.projectRelative(filepath.Join(root, ".codex/hooks.json"))
		spec.LegacySkillBase = ""
		if root == s.options.Root {
			s.codexProject.previousSpec = &spec
		} else {
			store, err := safeio.Open(root)
			if err != nil {
				return err
			}
			meta, err := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
			if err != nil {
				store.Close()
				return err
			}
			s.codexProject.others = append(s.codexProject.others, &codexOtherProject{spec: spec, store: store, root: meta})
		}
	}
	return nil
}
func (s *selected) checkCodexProfileAdoption(ctx context.Context) error {
	a := s.codexAdoption
	if a == nil {
		return nil
	}
	if err := a.controller.check(ctx, a.old); err != nil {
		return err
	}
	if err := a.intentWire.version.Check(ctx, a.old.home, a.old.intentPath(a.receipt.TransactionID)); err != nil {
		return err
	}
	if err := a.terminalWire.version.Check(ctx, a.old.home, a.old.terminalPath(a.receipt.TransactionID)); err != nil {
		return err
	}
	if a.pending != nil {
		return s.checkCodexAdoptionBefore(ctx, intent{CodexAdoption: a.pending})
	}
	return a.old.verifyReceipt(ctx, a.receipt)
}
func (s *selected) lockCodexAdoptionUnits(ctx context.Context, existing bool) (returned error) {
	type unit struct {
		value    *selected
		existing bool
	}
	values := []unit{{s, existing}, {s.codexAdoption.old, true}}
	slices.SortFunc(values, func(a, b unit) int { return strings.Compare(a.value.unitDir, b.value.unitDir) })
	var releases []func() error
	releaseAll := func() error {
		var err error
		for n := len(releases) - 1; n >= 0; n-- {
			err = errors.Join(err, releases[n]())
		}
		releases = nil
		return err
	}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, releaseAll())
		}
	}()
	for _, item := range values {
		v := item.value
		if !item.existing {
			if err := v.home.EnsureDirectory(ctx, v.unitDir+"/transactions"); err != nil {
				return err
			}
		}
		var release func() error
		var err error
		if item.existing {
			release, err = v.home.LockExisting(ctx, v.unitDir+"/.lock")
		} else {
			release, err = v.home.Lock(ctx, v.unitDir+"/.lock")
		}
		if err != nil {
			return err
		}
		releases = append(releases, release)
	}
	s.unlockHome = releaseAll
	return nil
}
func (s *selected) prepareCodexAdoption(ctx context.Context) error {
	a := s.codexAdoption
	if a == nil || a.spec != nil {
		return nil
	}
	if err := s.checkCodexProfileAdoption(ctx); err != nil {
		return err
	}
	if err := a.old.verifyReceipt(ctx, a.receipt); err != nil {
		return err
	}
	a.pending = nil
	spec := &codexAdoptionSpec{Binding: a.old.binding, Store: a.old.target.Path(), Receipt: bytes.Clone(a.raw), IntentSHA: digest(a.intentWire.raw), TerminalSHA: digest(a.terminalWire.raw)}
	view := a.receipt
	view.Binding = s.binding
	view.Revision = a.receipt.Revision
	view.Resources = nil
	view.Links = nil
	for _, old := range a.receipt.Resources {
		if a.receipt.CodexProject != nil && old.Path == a.receipt.CodexProject.Path {
			continue
		}
		absolute := filepath.Join(a.old.target.Path(), filepath.FromSlash(old.Path))
		name := s.projectRelative(absolute)
		raw, input, err := s.target.SelectInput(ctx, name, s.resourceLimit(name), safeio.InputAuthored)
		if err != nil {
			return err
		}
		if digest(raw) != old.SHA {
			input.Close()
			return ErrConflict
		}
		if err := a.old.target.CheckPublication(ctx, old); err != nil {
			input.Close()
			return err
		}
		proof, err := s.target.AnchorInput(ctx, name, digest(raw), fs.FileMode(old.Mode), input)
		input.Close()
		if err != nil {
			return err
		}
		if proof.FileID != old.FileID || proof.ParentID != old.ParentID {
			return ErrConflict
		}
		spec.Before = append(spec.Before, proof)
		view.Resources = append(view.Resources, proof)
	}
	if a.receipt.Lifecycle != nil {
		mode := *a.receipt.Lifecycle
		mode.Skills = append([]lifecycleSkillMode{}, mode.Skills...)
		for n := range mode.Skills {
			item := &mode.Skills[n]
			item.Path = s.projectRelative(filepath.Join(a.old.target.Path(), filepath.FromSlash(item.Path)))
			if item.Backing != "" {
				item.Backing = s.projectRelative(filepath.Join(a.old.target.Path(), filepath.FromSlash(item.Backing)))
			}
		}
		view.Lifecycle = &mode
	}
	for _, old := range a.receipt.Links {
		name := s.projectRelative(filepath.Join(a.old.target.Path(), filepath.FromSlash(old.Path)))
		backing := s.projectRelative(filepath.Join(a.old.target.Path(), filepath.FromSlash(old.TargetRoot)))
		proof, err := s.target.RetainDirectorySymlink(ctx, a.old.target, old, name, backing, func(p safeio.SymlinkProof) error { return nil })
		if err != nil {
			return err
		}
		spec.Links = append(spec.Links, proof)
		view.Links = append(view.Links, proof)
	}
	if view.CodexProject != nil {
		p := *view.CodexProject
		root := a.old.codexRecordedProjectRoot(p)
		p.ProjectRoot = root
		p.Path = s.projectRelative(filepath.Join(root, ".codex/hooks.json"))
		p.LegacySkillBase = ""
		view.CodexProject = &p
	}
	a.spec, a.before = spec, view
	return s.checkCodexProfileAdoption(ctx)
}
func (s *selected) codexPriorProjectIntent(ctx context.Context, current receipt) (*codexProjectIntent, error) {
	if a := s.codexAdoption; a != nil && a.spec != nil && current.TransactionID == a.receipt.TransactionID && a.receipt.CodexProject != nil {
		p, err := a.old.codexProjectIntentForReceipt(ctx, a.receipt)
		if err != nil {
			return nil, err
		}
		copy := *p
		copy.Spec = *a.before.CodexProject
		copy.Before = nil
		return &copy, nil
	}
	return s.codexProjectIntentForReceipt(ctx, current)
}
func (s *selected) validateCodexAdoption(i intent) error {
	if i.CodexAdoption == nil {
		return nil
	}
	a := i.CodexAdoption
	if !codexCanonicalGlobal(s.options) || a.Binding.UnitID == s.binding.UnitID || !hashPattern.MatchString(a.IntentSHA) || !hashPattern.MatchString(a.TerminalSHA) || !filepath.IsAbs(a.Store) {
		return ErrConflict
	}
	var old receipt
	if json.Unmarshal(a.Receipt, &old) != nil || old.Binding != a.Binding || old.Codex != nil || old.Lifecycle == nil || len(a.Before) != len(codexOldSkillProofs(old)) || len(a.Links) != len(old.Links) {
		return ErrConflict
	}
	for n, p := range a.Before {
		before := codexOldSkillProofs(old)[n]
		if p.Format != "tenetora-go-publication-v1" || p.Root != s.target.Fingerprint() || !hashPattern.MatchString(p.SHA) || !s.resourceMode(p.Path, p.Mode) || !nativeIDPattern.MatchString(p.FileID) || !nativeIDPattern.MatchString(p.ParentID) || path.Dir(p.Anchor) != path.Dir(p.Path) || path.Dir(p.Temporary) != path.Dir(p.Path) || filepath.Join(a.Store, filepath.FromSlash(before.Path)) != s.profileAbsolute(p.Path) || p.FileID != before.FileID || p.ParentID != before.ParentID || p.SHA != before.SHA || p.Mode != before.Mode {
			return ErrConflict
		}
	}
	for n, p := range a.Links {
		before := old.Links[n]
		if p.Root != s.target.Fingerprint() || p.FileID != before.FileID || p.ParentID != before.ParentID || p.TargetID != before.TargetID || p.Target != before.Target || filepath.Join(a.Store, filepath.FromSlash(before.Path)) != s.profileAbsolute(p.Path) || filepath.Join(a.Store, filepath.FromSlash(before.TargetRoot)) != s.profileAbsolute(p.TargetRoot) {
			return ErrConflict
		}
	}
	return s.validateCodexAdoptionMetadata(context.Background(), a)
}
func (s *selected) checkCodexAdoptionBefore(ctx context.Context, i intent) error {
	if i.CodexAdoption == nil {
		return nil
	}
	for _, p := range i.CodexAdoption.Before {
		if err := s.target.CheckPublicationFile(ctx, p, p.Anchor); err != nil {
			return err
		}
	}
	for _, p := range i.CodexAdoption.Links {
		if err := s.target.CheckSymlinkFile(ctx, p, p.Anchor); err != nil {
			return err
		}
	}
	return nil
}

func (s *selected) validateCodexAdoptionMetadata(ctx context.Context, a *codexAdoptionSpec) error {
	for _, retained := range []*codexProfileAdoption{s.codexAdoption, s.options.codexAdoptionWitness} {
		if retained != nil && retained.old.binding == a.Binding && retained.old.target.Path() == a.Store &&
			bytes.Equal(retained.raw, a.Receipt) && digest(retained.intentWire.raw) == a.IntentSHA &&
			digest(retained.terminalWire.raw) == a.TerminalSHA {
			return retained.checkAdoptionMetadata(ctx)
		}
	}
	witness, err := s.selectCodexAdoptionWitness(ctx, a)
	if err != nil {
		return err
	}
	defer witness.close()
	return nil
}

func (a *codexProfileAdoption) checkAdoptionMetadata(ctx context.Context) error {
	return errors.Join(a.old.checkRoots(ctx, false),
		a.intentWire.version.Check(ctx, a.old.home, a.old.intentPath(a.receipt.TransactionID)),
		a.terminalWire.version.Check(ctx, a.old.home, a.old.terminalPath(a.receipt.TransactionID)))
}

func (s *selected) selectCodexAdoptionWitness(ctx context.Context, a *codexAdoptionSpec) (_ *codexProfileAdoption, returned error) {
	var r receipt
	if json.Unmarshal(a.Receipt, &r) != nil || r.Binding != a.Binding || r.Binding.Tool != "codex" || r.Binding.Scope != "global" || r.Binding.HomeID != s.binding.HomeID || r.Binding.HomeSHA256 != s.binding.HomeSHA256 || r.Binding.TargetID != s.binding.TargetID {
		return nil, ErrConflict
	}
	store, err := transferStore(s.options.TargetRoot, r.Binding)
	if err != nil || store != a.Store {
		return nil, ErrConflict
	}
	o := s.options
	o.codexOldProfile = &codexOldProfile{r.Binding, a.Store}
	o.CodexHooks = "off"
	o.codexProjectMode = ""
	if r.CodexProject != nil {
		o.CodexHooks = "project"
		o.Root = r.CodexProject.ProjectRoot
		if o.Root == "" {
			o.Root = filepath.Dir(filepath.Dir(filepath.Join(a.Store, filepath.FromSlash(r.CodexProject.Path))))
		}
	}
	old, err := selectUnitPhase(ctx, o, true)
	if err != nil {
		return nil, err
	}
	witness := &codexProfileAdoption{old: old, receipt: r, raw: bytes.Clone(a.Receipt)}
	defer func() {
		if returned != nil {
			witness.close()
		}
	}()
	if old.binding != a.Binding {
		return nil, ErrConflict
	}
	if _, err := old.decodeReceipt(a.Receipt); err != nil {
		return nil, err
	}
	iw, err := readWire(ctx, old.home, old.intentPath(r.TransactionID))
	if err != nil {
		return nil, err
	}
	witness.intentWire = iw
	tw, err := readWire(ctx, old.home, old.terminalPath(r.TransactionID))
	if err != nil {
		return nil, err
	}
	witness.terminalWire = tw
	i, err := old.decodeIntent(iw.raw, r.TransactionID)
	if err != nil || digest(iw.raw) != a.IntentSHA || digest(tw.raw) != a.TerminalSHA {
		return nil, ErrConflict
	}
	terminal, err := old.decodeTerminal(tw.raw, r.TransactionID, i, digest(iw.raw))
	if err != nil || terminal.Status != "committed" || terminal.ReceiptSHA256 != digest(a.Receipt) {
		return nil, ErrConflict
	}
	return witness, witness.checkAdoptionMetadata(ctx)
}

// A historical skills/native unit cannot delete or republish the shared files
// after the canonical profile owner commits. Domain selection is still read
// only; declining an unsupported reverse transition grants no new authority.
func (s *selected) rejectCodexOldWriter(ctx context.Context) error {
	o := s.options
	if !codexGlobal(o.Tool, o.Scope) || codexProject(o) || o.codexOldProfile != nil {
		return nil
	}
	profile, err := codexProjectProfile(o)
	if err != nil {
		return err
	}
	rootPath := filepath.VolumeName(profile) + string(filepath.Separator)
	target, err := safeio.Open(rootPath)
	if err != nil {
		return err
	}
	defer target.Close()
	relative, err := filepath.Rel(rootPath, profile)
	if err != nil {
		return err
	}
	meta, err := target.SelectMetadata(ctx, filepath.ToSlash(relative), safeio.MetadataObserve)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer meta.Close()
	facts, err := meta.Facts()
	if err != nil {
		return err
	}
	entries, err := s.home.ReadDirBounded(ctx, stateDirectory, maxTransactions*4)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !hashPattern.MatchString(entry.Name()) {
			continue
		}
		w, err := readWire(ctx, s.home, path.Join(stateDirectory, entry.Name(), "current.json"))
		if errors.Is(err, safeio.ErrFixedPending) && entry.Name() == s.binding.UnitID {
			// Only the selected unit's authenticated operation can proceed to
			// the existing controller and retained-publication recovery checks.
			op, operationErr := s.readOperationReadonly(ctx)
			if operationErr != nil || op == nil {
				return errors.Join(err, operationErr)
			}
			op.wire.close()
			continue
		}
		if err != nil {
			return err
		}
		var r receipt
		valid := w.present && json.Unmarshal(w.raw, &r) == nil
		w.close()
		if valid && r.Binding.Tool == "codex" && r.Binding.Scope == "global" && r.Binding.TargetID == facts.NativeID && r.Binding.StoreSHA256 == target.Fingerprint() && r.CodexProject != nil {
			return errors.Join(ErrConflict, errors.New("the canonical Codex project profile owns shared skills; an old/native unit cannot implicitly take them over"))
		}
	}
	return meta.CheckDirectory(ctx, target, filepath.ToSlash(relative))
}

func codexOldSkillProofs(r receipt) []safeio.PublicationProof {
	var out []safeio.PublicationProof
	for _, p := range r.Resources {
		if r.CodexProject == nil || p.Path != r.CodexProject.Path {
			out = append(out, p)
		}
	}
	return out
}
func (s *selected) adoptedPreviousOwned(ctx context.Context, a *codexAdoptionSpec) (map[string]*codexintegration.ProjectOwnership, error) {
	result := map[string]*codexintegration.ProjectOwnership{}
	var r receipt
	if json.Unmarshal(a.Receipt, &r) != nil {
		return nil, ErrConflict
	}
	if r.CodexProject == nil {
		return result, nil
	}
	o := s.options
	o.codexOldProfile = &codexOldProfile{r.Binding, a.Store}
	o.CodexHooks = "project"
	o.Root = r.CodexProject.ProjectRoot
	if o.Root == "" {
		o.Root = filepath.Dir(filepath.Dir(filepath.Join(a.Store, filepath.FromSlash(r.CodexProject.Path))))
	}
	old, err := selectUnitPhase(ctx, o, true)
	if err != nil {
		return nil, err
	}
	defer old.close()
	if old.binding != r.Binding {
		return nil, ErrConflict
	}
	p, err := old.codexProjectIntentForReceipt(ctx, r)
	if err != nil {
		return nil, err
	}
	name := s.projectRelative(filepath.Join(o.Root, ".codex/hooks.json"))
	result[name] = p.Owned
	return result, nil
}
