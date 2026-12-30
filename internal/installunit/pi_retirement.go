package installunit

import "context"

type PiRetirement adapterRetirementResult

var piRetirementPolicy = adapterRetirementPolicy{"pi", "Pi", checkPiRetirementReferences}

func InspectPiRetirement(ctx context.Context, options Options, projects []string) (PiRetirement, error) {
	result, err := retireAdapter(ctx, options, projects, false, piRetirementPolicy)
	return PiRetirement(result), err
}

func ApplyPiRetirement(ctx context.Context, options Options, projects []string) (PiRetirement, error) {
	result, err := retireAdapter(ctx, options, projects, true, piRetirementPolicy)
	return PiRetirement(result), err
}
