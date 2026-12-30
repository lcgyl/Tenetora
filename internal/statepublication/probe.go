package statepublication

import "context"

// This private, per-call seam permits real failure/cancellation tests without
// a global toggle, exported production hook or environment-driven behavior.
type probeKey struct{}

func publicationProbe(ctx context.Context, c Config, stage string) error {
	if check, ok := ctx.Value(probeKey{}).(func(Config, string) error); ok {
		return check(c, stage)
	}
	return ctx.Err()
}
