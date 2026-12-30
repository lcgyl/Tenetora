package installunit

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func (s *selected) machineClaudeNative() bool {
	return s.claude != nil && s.claude.mode == "native"
}

func sameMachineClaudeSpec(a, b *claudeSpec) bool {
	return a == b || a != nil && b != nil && *a == *b
}

func (s *selected) machineUsesSelectedResources() bool {
	return s.machineClaudeNative() || s.machineCodexNative() || s.machineCodexProject() || s.zcode != nil || s.dsh != nil && s.dsh.mode == "native"
}

func (s *selected) machineConvertsMarketplaceFallback(current receipt) bool {
	count := 18
	if current.CodexProject != nil {
		if !s.codexCanonicalNative() || len(current.CodexProjects) != 0 {
			return false
		}
		count++
	}
	return (claudeGlobal(s.options.Tool, s.options.Scope) || codexGlobal(s.options.Tool, s.options.Scope) && (s.codexProject == nil || s.codexCanonicalNative())) &&
		current.Claude == nil && current.Codex == nil &&
		len(current.Resources) == count && len(current.Links) <= 9 &&
		len(s.machineRetiredMarketplaceSkills(current))+2*len(current.Links) == 18
}

func (s *selected) machineRetiredMarketplaceSkills(current receipt) []safeio.PublicationProof {
	var proofs []safeio.PublicationProof
	for _, proof := range current.Resources {
		if claudeGlobal(s.options.Tool, s.options.Scope) && s.claudeLoosePath(proof.Path) ||
			codexGlobal(s.options.Tool, s.options.Scope) && s.codexLoosePath(proof.Path) {
			proofs = append(proofs, proof)
		}
	}
	return proofs
}

func (s *selected) machineAuthoredDocument(name string) bool {
	return s.cursorHooks(name) || s.dshPatch(name) || s.machineNativeDocument(name)
}

func (s *selected) machineNativeDocument(name string) bool {
	return s.machineClaudeNative() && s.claudeDocument(name) || s.machineCodexNative() && s.codexDocument(name) ||
		s.machineCodexProject() && s.codexProjectDocument(name) ||
		s.zcode != nil && s.zcodeDocument(name)
}

func (s *selected) machineDesiredResources(ctx context.Context, source sourceIdentity) ([]resource, error) {
	if s.machineClaudeNative() {
		spec := s.claudeSpec(source, "pending")
		return s.claudeResources(source, &spec)
	}
	if s.machineCodexProject() {
		view := *s
		return view.resourcesFromSource(ctx, s.binding.Target, source.Version, source.ManifestSHA256, source.SourceSHA256)
	}
	if s.machineCodexNative() {
		spec := s.codexSpec(source, "pending")
		return s.codexResources(source, &spec)
	}
	if s.zcode != nil {
		spec, err := s.zcodeSpec(source)
		if err != nil {
			return nil, err
		}
		return s.zcodeResources(source, &spec)
	}
	return s.resources, nil
}

func (p *MachineParticipant) captureMachineClaude(ctx context.Context) error {
	s := p.observed
	if !s.machineClaudeNative() {
		return nil
	}
	p.before.ClaudeNative = true
	var err error
	p.before.ClaudeDocuments, err = s.captureMachineAuthoredDocuments(ctx, claudeDocumentNames(s.binding.Target))
	return err
}

func (s *selected) captureMachineAuthoredDocuments(ctx context.Context, names map[string]string) ([]machineAuthoredBefore, error) {
	var docs []machineAuthoredBefore
	for _, name := range names {
		_, input, err := s.target.SelectInput(ctx, name, s.resourceLimit(name), safeio.InputAuthored)
		if recoveryInputMissing(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		facts, err := machineAuthoredFacts(name, input)
		if err = errors.Join(err, input.Check(ctx, s.target, name), input.Close()); err != nil {
			return nil, err
		}
		docs = append(docs, *facts)
	}
	slices.SortFunc(docs, func(a, b machineAuthoredBefore) int {
		return cmp.Compare(a.Path, b.Path)
	})
	return docs, nil
}

func machineAuthoredDocumentAt(documents []machineAuthoredBefore, name string) *machineAuthoredBefore {
	for n := range documents {
		if documents[n].Path == name {
			return &documents[n]
		}
	}
	return nil
}

func (s *selected) checkMachineClaude(ctx context.Context, b MachineBefore) error {
	if s.machineClaudeNative() != b.ClaudeNative || len(b.ClaudeDocuments) > 3 {
		return ErrConflict
	}
	if !s.machineClaudeNative() {
		if len(b.ClaudeDocuments) != 0 {
			return ErrConflict
		}
		return nil
	}
	if err := s.checkClaudeSDK(ctx); err != nil {
		return err
	}
	for _, name := range claudeDocumentNames(s.binding.Target) {
		if err := machineAuthoredDocumentAt(b.ClaudeDocuments, name).check(ctx, s.target, name, maxFileBytes); err != nil {
			return err
		}
	}
	return nil
}

func (s *selected) machineClaudeIssued(i *claudeIntent, b MachineBefore) bool {
	if !b.ClaudeNative || i == nil || len(i.Documents) != 3 {
		return false
	}
	expected := claudeDocumentNames(s.binding.Target)
	matched := 0
	for _, document := range i.Documents {
		facts := machineAuthoredDocumentAt(b.ClaudeDocuments, document.Path)
		if document.Path != expected[document.Kind] || !facts.matches(document.Before) {
			return false
		}
		delete(expected, document.Kind)
		if facts != nil {
			matched++
		}
	}
	return len(expected) == 0 && matched == len(b.ClaudeDocuments)
}

func (s *selected) checkMachineNativeResources(i intent, expected []resource) bool {
	if len(i.Resources) != len(expected) {
		return false
	}
	for n, actual := range i.Resources {
		want := expected[n]
		if actual.Path != want.Path || !s.machineNativeDocument(actual.Path) && (actual.SHA256 != want.SHA256 || actual.Mode != want.Mode) {
			return false
		}
	}
	return true
}
