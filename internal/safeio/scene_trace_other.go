//go:build !windows

package safeio

import "context"

func traceSceneNativeFacts(_ context.Context, entry *sceneEntry, _ *int64) map[string]any {
	return map[string]any{"id": entry.id(), "security_digest": entry.security, "mode": entry.info.Mode().String(),
		"size": entry.info.Size(), "write": entry.info.ModTime(), "platform_detail": "Windows native details unavailable"}
}
