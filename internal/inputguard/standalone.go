package inputguard

// StandaloneInput retains only the caller-selected source/path metadata; raw
// text is never emitted in the result. Guard-action's anonymous file labels
// remain a separate output contract over the same bounded collector/scanner.
type StandaloneInput struct{ Source, Text, Path string }
type InputSummary struct {
	Source string `json:"source"`
	Path   string `json:"path,omitempty"`
	Bytes  int    `json:"bytes"`
}
type StandaloneFinding struct {
	Finding
	Path string `json:"path,omitempty"`
}
type StandaloneSemanticReview struct {
	Recommendation          string     `json:"recommendation"`
	Role                    *string    `json:"role"`
	Precondition            string     `json:"precondition"`
	InputPolicy             string     `json:"input_policy"`
	Permissions             Permission `json:"permissions"`
	SpawnsAgent             bool       `json:"spawns_agent"`
	ResolutionOrder         []string   `json:"resolution_order"`
	BuiltinIsolationAllowed []string   `json:"builtin_isolation_allowed"`
}
type StandaloneResult struct {
	Format                string                   `json:"format"`
	Version               int                      `json:"version"`
	Status                string                   `json:"status"`
	Inputs                []InputSummary           `json:"inputs"`
	Findings              []StandaloneFinding      `json:"findings"`
	Truncated             bool                     `json:"findings_truncated"`
	SemanticReview        StandaloneSemanticReview `json:"semantic_review"`
	AuthorizationEligible bool                     `json:"authorization_eligible"`
}

func Standalone(inputs []StandaloneInput) (StandaloneResult, error) {
	result := StandaloneResult{Format: "tenetora-go-prompt-guard-v1", Version: 1, Status: "pass", Inputs: []InputSummary{}, Findings: []StandaloneFinding{}}
	// One bounded scan retains private input origins, so equal source labels
	// never attach a finding to the wrong caller-selected file.
	all := []Input{}
	for _, input := range inputs {
		all = append(all, Input{Source: input.Source, Text: input.Text})
	}
	combined, err := Scan(all)
	if err != nil {
		return result, err
	}
	semantic := combined.SemanticReview
	result.SemanticReview = StandaloneSemanticReview{Recommendation: semantic.Recommendation, Precondition: semantic.Precondition, InputPolicy: semantic.InputPolicy, Permissions: semantic.Permissions, SpawnsAgent: semantic.SpawnsAgent, ResolutionOrder: semantic.ResolutionOrder, BuiltinIsolationAllowed: semantic.BuiltinIsolationAllowed}
	if semantic.Role != "" {
		role := semantic.Role
		result.SemanticReview.Role = &role
	}
	result.Truncated = combined.Truncated
	for _, input := range inputs {
		result.Inputs = append(result.Inputs, InputSummary{Source: input.Source, Path: input.Path, Bytes: len(input.Text)})
	}
	for _, finding := range combined.Findings {
		if description, ok := standaloneDescriptions[finding.Type]; ok {
			finding.Message, finding.Recommendation = description[0], description[1]
		}
		result.Findings = append(result.Findings, StandaloneFinding{Finding: finding, Path: inputs[finding.inputIndex].Path})
	}

	if len(result.Findings) > 0 || result.Truncated {
		result.Status = "warn"
	}
	return result, nil
}
