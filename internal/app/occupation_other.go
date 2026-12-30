//go:build !windows

package app

import "context"

func withInvocationOccupationBudget(ctx context.Context) context.Context { return ctx }
