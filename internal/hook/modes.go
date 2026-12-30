package hook

// SupportedMode describes actual native handlers, not host installation/trust.
func SupportedMode(mode string) bool {
	return mode == "session-start" || mode == "user-prompt-submit" || mode == "stop" || mode == "pre-tool-commit" || externalInputMode(mode) || subagentMode(mode)
}

// SupportsPlatformMode describes implemented callback protocols only; it does
// not mean a host plugin is installed, trusted or observed.
func SupportsPlatformMode(mode, platform string) bool {
	if platform == "codex" {
		return codexEventName(mode) != ""
	}
	if platform == "cursor" {
		native, _ := cursorEventName(mode)
		return native != ""
	}
	if platform == "pi" {
		return piEventName(mode) != ""
	}
	if platform == "opencode" {
		return opencodeEventName(mode) != ""
	}
	if platform == "zcode" {
		return zcodeEventName(mode) != ""
	}
	return platform == "claude" && SupportedMode(mode)
}

func externalInputMode(mode string) bool {
	return mode == "pre-tool-external-input" || mode == "post-tool-external-input"
}
