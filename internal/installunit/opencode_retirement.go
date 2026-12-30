package installunit

import "context"

type OpenCodeRetirement adapterRetirementResult

var openCodeRetirementPolicy = adapterRetirementPolicy{"opencode", "OpenCode", checkOpenCodeRetirementReferences}

func InspectOpenCodeRetirement(ctx context.Context, options Options, projects []string) (OpenCodeRetirement, error) {
	result, err := retireAdapter(ctx, options, projects, false, openCodeRetirementPolicy)
	return OpenCodeRetirement(result), err
}

func ApplyOpenCodeRetirement(ctx context.Context, options Options, projects []string) (OpenCodeRetirement, error) {
	result, err := retireAdapter(ctx, options, projects, true, openCodeRetirementPolicy)
	return OpenCodeRetirement(result), err
}
