package governance

// This exact replacement is public routing text, never local preferences.
// Existing shared placeholders may already be tracked; newly created local
// artifacts and every other payload still require private storage.
const sharedClaudeLocalRepairPointer = "# Claude Local\n\nLocal-only Claude Code preferences are intentionally kept out of shared harness files.\n\nUse `.tenetora/local/agents/claude-local.md` on this machine when local Claude preferences are present.\n"

func privateInitPublication(relative string, beforePresent bool, afterSHA string) bool {
	if relative == Canonical+"/agents/claude-local.md" && beforePresent && afterSHA == digest([]byte(sharedClaudeLocalRepairPointer)) {
		return false
	}
	return privateInitArtifact(relative)
}
