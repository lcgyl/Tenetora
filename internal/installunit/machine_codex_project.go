package installunit

import (
	"bytes"
	"context"
	"errors"
	"path"
	"path/filepath"
	"reflect"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type machineCodexConfigBefore struct {
	Store         string                 `json:"store"`
	DirectoryID   string                 `json:"directory_id"`
	Name          string                 `json:"name"`
	MissingParent string                 `json:"missing_parent,omitempty"`
	File          *machineAuthoredBefore `json:"file,omitempty"`
}

func machineCodexProjectRoute(o Options) bool {
	return o.Tool == "codex" && (o.Scope == "project" || o.Scope == "global") && codexProject(o)
}

func machineCodexProjectMode(mode string) bool {
	return mode == "project-fallback" || mode == "off"
}

func (s *selected) machineCodexProject() bool {
	return machineCodexProjectRoute(s.options) && s.codexProject != nil && len(s.codexProject.others) == 0
}

func machineCodexAdoptionMatches(unit binding, store string, raw []byte, intentSHA, terminalSHA string, prior *codexAdoptionSpec) bool {
	return prior != nil && prior.Binding == unit && prior.Store == store && bytes.Equal(prior.Receipt, raw) &&
		prior.IntentSHA == intentSHA && prior.TerminalSHA == terminalSHA && len(prior.Before) == 0 && len(prior.Links) == 0
}

func machineCodexAdoptionIssued(issued, prior *codexAdoptionSpec) bool {
	if issued == nil {
		return prior == nil
	}
	return machineCodexAdoptionMatches(issued.Binding, issued.Store, issued.Receipt, issued.IntentSHA, issued.TerminalSHA, prior)
}

func sameCodexAdoptionSkillModes(old, selected *lifecycleModes) bool {
	if old == nil || selected == nil || len(old.Skills) != len(selected.Skills) {
		return false
	}
	for i, skill := range old.Skills {
		if skill.Kind != selected.Skills[i].Kind || filepath.Base(skill.Path) != filepath.Base(selected.Skills[i].Path) {
			return false
		}
	}
	return true
}

func (s *selected) machineAdoptsLinkedSkillsAsCopies(a *codexProfileAdoption) bool {
	if a == nil || a.receipt.Lifecycle == nil || s.lifecycle == nil || !allLifecycleCopies(s.lifecycle) ||
		len(a.receipt.Lifecycle.Skills) != len(s.lifecycle.Skills) || len(a.receipt.Links) != len(s.lifecycle.Skills) {
		return false
	}
	for n, old := range a.receipt.Lifecycle.Skills {
		actual := s.projectRelative(filepath.Join(a.old.target.Path(), filepath.FromSlash(old.Path)))
		if old.Kind != "symlink" || actual != s.lifecycle.Skills[n].Path {
			return false
		}
	}
	return true
}

func (s *selected) machineAdoptionCopyChild(name string) bool {
	a := s.codexAdoption
	if !s.machineAdoptsLinkedSkillsAsCopies(a) {
		return false
	}
	for _, skill := range s.lifecycle.Skills {
		if skill.Path == path.Dir(name) {
			return true
		}
	}
	return false
}

func (s *selected) machineCodexAdoptedPath(name string, before *codexAdoptionSpec) bool {
	if before == nil {
		return false
	}
	var prior receipt
	if strictjson.Decode(before.Receipt, &prior) != nil {
		return false
	}
	for _, proof := range codexOldSkillProofs(prior) {
		if s.projectRelative(filepath.Join(before.Store, filepath.FromSlash(proof.Path))) == name {
			return true
		}
	}
	return false
}

func sameMachineCodexProjectSpec(a, b *codexProjectSpec) bool {
	return a == b || a != nil && b != nil && *a == *b
}

func (s *selected) machineCodexConfigFacts(ctx context.Context) ([]machineCodexConfigBefore, error) {
	if err := s.checkCodexProjectRoots(ctx); err != nil {
		return nil, err
	}
	result := make([]machineCodexConfigBefore, 0, len(s.codexProject.configs))
	for _, input := range s.codexProject.configs {
		root, err := input.root.Facts()
		if err != nil {
			return nil, err
		}
		file, err := machineAuthoredFacts(input.name, input.version)
		if err != nil {
			return nil, err
		}
		result = append(result, machineCodexConfigBefore{input.store.Path(), root.NativeID, input.name, input.missingParent, file})
	}
	return result, nil
}

func observeMissingMachineCodexProject(ctx context.Context, o Options) (_ []machineCodexConfigBefore, returned error) {
	store, err := safeio.Open(o.Root)
	if err != nil {
		return nil, err
	}
	s := &selected{options: o, codexProject: &codexProjectInput{projectStore: store}}
	defer s.codexProject.close()
	root, err := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return nil, err
	}
	s.codexProject.projectRoot = root
	s.codexProject.spec.ProjectID, err = s.codexProjectRootID(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.observeCodexProjectConfigs(ctx); err != nil {
		return nil, err
	}
	facts, err := s.machineCodexConfigFacts(ctx)
	if err != nil {
		return nil, err
	}
	for _, input := range facts {
		if filepath.Join(input.Store, filepath.FromSlash(input.Name)) == filepath.Join(o.TargetRoot, "config.toml") {
			if input.File != nil || filepath.Join(input.Store, input.MissingParent) != o.TargetRoot {
				return nil, errors.Join(ErrConflict, safeio.ErrChanged)
			}
			return facts, nil
		}
	}
	return nil, ErrConflict
}

func (p *MachineParticipant) captureMachineCodexProject(ctx context.Context) error {
	s := p.observed
	if !s.machineCodexProject() {
		return nil
	}
	if err := s.observeCodexProjectConfigs(ctx); err != nil {
		return err
	}
	facts, err := s.machineCodexConfigFacts(ctx)
	if err != nil {
		return err
	}
	p.before.CodexProjectConfigs = facts
	name := s.codexProjectPath()
	_, input, err := s.target.SelectInput(ctx, name, s.resourceLimit(name), safeio.InputAuthored)
	if recoveryInputMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer input.Close()
	p.before.CodexProjectHook, err = machineAuthoredFacts(name, input)
	if err != nil {
		return err
	}
	return input.Check(ctx, s.target, name)
}

func (s *selected) checkMachineCodexProject(ctx context.Context, b MachineBefore, hook bool) error {
	if !s.machineCodexProject() {
		if b.CodexProjectHook != nil || len(b.CodexProjectConfigs) != 0 {
			return ErrConflict
		}
		return nil
	}
	if len(s.codexProject.configs) == 0 {
		if err := s.observeCodexProjectConfigs(ctx); err != nil {
			return err
		}
	}
	actual, err := s.machineCodexConfigFacts(ctx)
	if err != nil {
		return err
	}
	expected := append([]machineCodexConfigBefore(nil), b.CodexProjectConfigs...)
	if !b.Present {
		if s.options.TargetRoot != b.TargetRoot || !bindMachineCodexConfigParent(expected, b.Namespace, s.binding.TargetID) {
			return ErrConflict
		}
	}
	for n, target := range s.options.machineAuxiliary {
		if n >= len(b.AuxiliaryNamespaces) {
			return ErrConflict
		}
		original := b.AuxiliaryNamespaces[n]
		if original.Present {
			continue
		}
		facts, err := target.Facts()
		if err != nil {
			return err
		}
		id := facts.TargetID
		if prepared := s.options.machineAuxPrepared[target]; prepared != nil {
			publication, err := prepared.Facts()
			if err != nil || len(publication.Created) != 1 || publication.Created[0].Path != original.Path {
				return errors.Join(ErrConflict, err)
			}
			id = publication.Created[0].NativeID
		}
		if id != "" && !bindMachineCodexConfigParent(expected, original, id) {
			return ErrConflict
		}
	}
	if !reflect.DeepEqual(actual, expected) {
		return ErrConflict
	}
	if hook {
		name := s.codexProjectPath()
		return b.CodexProjectHook.check(ctx, s.target, name, s.resourceLimit(name))
	}
	return nil
}

func bindMachineCodexConfigParent(expected []machineCodexConfigBefore, original installcoord.TargetFacts, id string) bool {
	for n, input := range expected {
		if filepath.Join(input.Store, filepath.FromSlash(input.Name)) != filepath.Join(original.Path, "config.toml") {
			continue
		}
		if input.File != nil || filepath.Join(input.Store, input.MissingParent) != original.Path || input.DirectoryID != original.AncestorID || id == "" {
			return false
		}
		expected[n] = machineCodexConfigBefore{Store: original.Path, DirectoryID: id, Name: "config.toml"}
		return true
	}
	return false
}

func (s *selected) machineCodexProjectIssued(i *codexProjectIntent, b MachineBefore) bool {
	return s.machineCodexProject() && i != nil && len(i.Others) == 0 && machineCodexProjectMode(i.Spec.Mode) &&
		(i.Spec.Mode == "off") == s.codexProjectOff() &&
		i.Spec.LegacySkillBase == s.codexProject.spec.LegacySkillBase && s.codexProjectDocument(i.Spec.Path) && b.CodexProjectHook.matches(i.Before)
}
