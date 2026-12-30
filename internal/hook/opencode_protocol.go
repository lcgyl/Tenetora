package hook

import (
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"strings"
	"unicode/utf8"
)

type OpenCodeProtocolError struct{ Code string }

func (e *OpenCodeProtocolError) Error() string  { return e.Code }
func opencodeProtocolFailure(code string) error { return &OpenCodeProtocolError{Code: code} }

func opencodeEventName(mode string) string {
	switch mode {
	case "session-start":
		return "SessionStart"
	case "pre-tool-commit":
		return "PreToolUse"
	}
	return ""
}

var opencodeOpaqueSession = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$`)

// AdaptOpenCodeEvent consumes the canonical frame emitted by the installed extension,
// not OpenCode's raw SDK event. The extension resolves its actual session manager and
// context cwd; raw owner/status/root/completion aliases cannot become authority.
func AdaptOpenCodeEvent(mode string, event map[string]any) (map[string]any, error) {
	name := opencodeEventName(mode)
	if name == "" {
		return nil, opencodeProtocolFailure("unsupported-opencode-hook-mode")
	}
	if event == nil {
		return nil, opencodeProtocolFailure("opencode-input-object-required")
	}
	result := map[string]any{}
	for _, key := range []string{"session_id", "cwd", "hook_event_name"} {
		value, ok := event[key].(string)
		if !ok || !utf8.ValidString(value) {
			return nil, opencodeProtocolFailure("opencode-required-string-invalid")
		}
		result[key] = value
	}
	if result["hook_event_name"] != name {
		return nil, opencodeProtocolFailure("opencode-hook-event-mismatch")
	}
	if strings.TrimSpace(result["cwd"].(string)) == "" {
		return nil, opencodeProtocolFailure("opencode-cwd-required")
	}
	id := result["session_id"].(string)
	if id != "" && !opencodeOpaqueSession.MatchString(id) {
		return nil, opencodeProtocolFailure("opencode-session-id-not-opaque")
	}
	if mode == "pre-tool-commit" {
		tool, ok := event["tool_name"].(string)
		if !ok || !utf8.ValidString(tool) || strings.TrimSpace(tool) == "" {
			return nil, opencodeProtocolFailure("opencode-tool-name-invalid")
		}
		input, ok := event["tool_input"].(map[string]any)
		if !ok {
			return nil, opencodeProtocolFailure("opencode-tool-input-object-required")
		}
		result["tool_name"] = tool
		projected := make(map[string]any, len(input))
		for key, value := range input {
			if key != "command" && key != "cwd" && key != "workdir" && key != "working_directory" {
				projected[key] = value
			}
		}
		if strings.EqualFold(tool, "bash") || strings.EqualFold(tool, "powershell") {
			command, ok := input["command"].(string)
			if !ok || !utf8.ValidString(command) {
				return nil, opencodeProtocolFailure("opencode-shell-command-invalid")
			}
			projected = map[string]any{"command": command}
		}
		result["tool_input"] = projected
	}
	return result, nil
}

// OpenCodeResponse preserves the extension's existing shared response envelope. The
// JavaScript SDK bridge consumes context and translates only deny/block to a
// native tool-call block; neither layer may invent permission or semantic pass.
func OpenCodeResponse(mode string, value Response) (Response, error) {
	name := opencodeEventName(mode)
	if name == "" {
		return Response{}, opencodeProtocolFailure("unsupported-opencode-hook-mode")
	}
	if !utf8.ValidString(value.SystemMessage) || !utf8.ValidString(value.Reason) {
		return Response{}, opencodeProtocolFailure("opencode-output-text-invalid")
	}
	result := Response{Decision: value.Decision, Reason: value.Reason, SystemMessage: value.SystemMessage, NonBlocking: value.NonBlocking}
	if value.Decision != "" {
		if value.Decision != "block" || mode != "pre-tool-commit" || strings.TrimSpace(value.Reason) == "" {
			return Response{}, opencodeProtocolFailure("opencode-output-decision-invalid")
		}
	} else if value.Reason != "" {
		return Response{}, opencodeProtocolFailure("opencode-output-reason-without-decision")
	}
	if value.Specific == nil {
		return result, nil
	}
	specific := *value.Specific
	if specific.HookEventName != name {
		return Response{}, opencodeProtocolFailure("opencode-output-event-mismatch")
	}
	if !utf8.ValidString(specific.AdditionalContext) || !utf8.ValidString(specific.PermissionDecisionReason) {
		return Response{}, opencodeProtocolFailure("opencode-output-text-invalid")
	}
	if mode != "pre-tool-commit" && (specific.PermissionDecision != "" || specific.PermissionDecisionReason != "") {
		return Response{}, opencodeProtocolFailure("opencode-output-permission-not-applicable")
	}
	if specific.PermissionDecision != "" && specific.PermissionDecision != "deny" {
		return Response{}, opencodeProtocolFailure("opencode-output-permission-unsupported")
	}
	if specific.PermissionDecision == "deny" && strings.TrimSpace(specific.PermissionDecisionReason) == "" || specific.PermissionDecision == "" && specific.PermissionDecisionReason != "" {
		return Response{}, opencodeProtocolFailure("opencode-output-permission-reason-invalid")
	}
	result.Specific = &specific
	return result, nil
}
