package app

import (
	"context"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func withInvocationOccupationBudget(ctx context.Context) context.Context {
	return safeio.WithWindowsOccupationBudget(ctx)
}
