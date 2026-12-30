package installunit

// Historical marketplace records select their own native/fallback shape. A
// current SDK choice cannot add native ancillary paths to a fallback record,
// and recorded resource headers cannot grant ownership of additional paths.
func (s *selected) marketplaceRecordView(modes *lifecycleModes, claude *claudeSpec, codex *codexSpec) *selected {
	if !claudeGlobal(s.options.Tool, s.options.Scope) && !codexGlobal(s.options.Tool, s.options.Scope) {
		return s
	}
	clone := *s
	clone.lifecycle = modes
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		input := claudeInput{}
		if s.claude != nil {
			input = *s.claude
		}
		input.mode, input.spec = "skills-only", claude
		if claude != nil {
			input.mode = "native"
		}
		clone.claude = &input
		if claude == nil {
			clone.resources = nil
		}
	} else {
		input := codexInput{}
		if s.codex != nil {
			input = *s.codex
		}
		input.mode, input.spec = "skills-only", codex
		if codex != nil {
			input.mode = "native"
		}
		clone.codex = &input
		if codex == nil {
			clone.resources = nil
			// A historical project owner carries its authenticated hook document
			// alongside lifecycle files. Its selected descriptor, not arbitrary
			// recorded headers, supplies this one ancillary path.
			if s.options.codexOldProfile != nil && s.codexProject != nil {
				for _, r := range s.resources {
					if s.codexProjectDocument(r.Path) {
						clone.resources = append(clone.resources, r)
					}
				}
			}
		}
	}
	return &clone
}
func (s *selected) marketplaceIntentRecordView(i intent) *selected {
	var claude *claudeSpec
	if i.Claude != nil {
		claude = &i.Claude.Spec
	}
	return s.marketplaceRecordView(i.Lifecycle, claude, codexIntentSpec(i.Codex))
}
