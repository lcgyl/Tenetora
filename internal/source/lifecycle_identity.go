package source

import (
	"context"
	"slices"
	"strings"
	"time"
)

// LifecycleContinuity returns a local opaque repository hint, never an
// execution identity. Remote configuration is observed locally, not contacted.
func LifecycleContinuity(parent context.Context, root string) string {
	for _, probe := range []struct {
		label string
		args  []string
	}{{"origin", []string{"config", "--get", "remote.origin.url"}}, {"root", []string{"rev-list", "--max-parents=0", "--all"}}} {
		ctx, cancel := context.WithTimeout(parent, 5*time.Second)
		raw, err := gitContext(ctx, root, probe.args...)
		cancel()
		if err != nil {
			if parent.Err() != nil {
				return ""
			}
			continue
		}
		values := []string{}
		for _, line := range strings.Split(strings.ToValidUTF8(string(raw), "\ufffd"), "\n") {
			if value := strings.TrimSpace(line); value != "" {
				values = append(values, value)
			}
		}
		if len(values) == 0 {
			continue
		}
		slices.Sort(values)
		return reviewHash([]byte("git-" + probe.label + "\x00" + strings.Join(values, "\x00")))
	}
	return ""
}
