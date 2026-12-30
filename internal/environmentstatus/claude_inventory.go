package environmentstatus

import (
	"context"
	"encoding/json"
)

// ClaudePluginInventory interprets an unchanged selected profile through the
// SDK's metadata API in a private snapshot. It does not inspect runtimeHome,
// authorize writes, establish resource ownership, or attest human approval.
// Installation callers retain responsibility for their source and file proofs.
func ClaudePluginInventory(ctx context.Context, selectedHome string, options Options, selectedCommand string) ([]map[string]json.RawMessage, string) {
	raw, status := queryClaudeMetadataSnapshot(ctx, selectedHome, options, selectedCommand)
	if status != "present" {
		return nil, status
	}
	entries, err := pluginEntries(raw, "claude")
	if err != nil {
		return nil, "invalid"
	}
	return entries, "present"
}
