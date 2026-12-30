package hook

import (
	"strings"
	"unicode/utf8"
)

// CodexProtocolError contains a fixed protocol code, never callback input.
type CodexProtocolError struct{ Code string }

func (e *CodexProtocolError) Error() string { return e.Code }

func codexProtocolFailure(code string) error { return &CodexProtocolError{Code: code} }

func codexEventName(mode string) string {
	switch mode {
	case "session-start":
		return "SessionStart"
	case "user-prompt-submit":
		return "UserPromptSubmit"
	case "pre-tool-commit":
		return "PreToolUse"
	case "subagent-start":
		return "SubagentStart"
	case "subagent-stop":
		return "SubagentStop"
	case "stop":
		return "Stop"
	}
	return ""
}

// AdaptCodexEvent validates the frozen 0.167.2 command-stdin frame. The outer
// caller owns bounded strict JSON decoding and the selected project boundary.
// Only official canonical fields enter shared business processing: unknown
// owner/root/status/completion aliases are not SDK-supplied authority. Existing
// non-SDK compatibility entry points may choose their own input boundary.
func AdaptCodexEvent(mode string, event map[string]any) (map[string]any, error) {
	name := codexEventName(mode)
	if name == "" {
		return nil, codexProtocolFailure("unsupported-codex-hook-mode")
	}
	if event == nil {
		return nil, codexProtocolFailure("codex-input-object-required")
	}
	result := map[string]any{}
	stringsRequired := []string{"session_id", "cwd", "hook_event_name", "model", "permission_mode"}
	if mode == "session-start" {
		stringsRequired = append(stringsRequired, "source")
	} else {
		stringsRequired = append(stringsRequired, "turn_id")
	}
	switch mode {
	case "user-prompt-submit":
		stringsRequired = append(stringsRequired, "prompt")
	case "pre-tool-commit":
		stringsRequired = append(stringsRequired, "tool_name", "tool_use_id")
	case "subagent-start", "subagent-stop":
		stringsRequired = append(stringsRequired, "agent_id", "agent_type")
	}
	for _, field := range stringsRequired {
		value, ok := event[field].(string)
		if !ok || !utf8.ValidString(value) {
			return nil, codexProtocolFailure("codex-required-string-invalid")
		}
		result[field] = value
	}
	if result["hook_event_name"] != name {
		return nil, codexProtocolFailure("codex-hook-event-mismatch")
	}
	permission := result["permission_mode"].(string)
	if permission != "default" && permission != "acceptEdits" && permission != "plan" && permission != "dontAsk" && permission != "bypassPermissions" {
		return nil, codexProtocolFailure("codex-permission-mode-invalid")
	}
	if mode == "session-start" {
		source := result["source"].(string)
		if source != "startup" && source != "resume" && source != "clear" && source != "compact" && source != "fork" {
			return nil, codexProtocolFailure("codex-session-source-invalid")
		}
	}
	nullable := []string{"transcript_path"}
	if mode == "stop" || mode == "subagent-stop" {
		nullable = append(nullable, "last_assistant_message")
		value, ok := event["stop_hook_active"].(bool)
		if !ok {
			return nil, codexProtocolFailure("codex-stop-active-invalid")
		}
		result["stop_hook_active"] = value
	}
	if mode == "subagent-stop" {
		nullable = append(nullable, "agent_transcript_path")
	}
	for _, field := range nullable {
		value, present := event[field]
		if !present {
			return nil, codexProtocolFailure("codex-required-nullable-missing")
		}
		if value != nil {
			if text, ok := value.(string); !ok || !utf8.ValidString(text) {
				return nil, codexProtocolFailure("codex-nullable-string-invalid")
			}
		}
		result[field] = value
	}
	if mode == "pre-tool-commit" || mode == "user-prompt-submit" {
		for _, field := range []string{"agent_id", "agent_type"} {
			if value, present := event[field]; present {
				if text, ok := value.(string); !ok || !utf8.ValidString(text) {
					return nil, codexProtocolFailure("codex-optional-agent-invalid")
				}
				result[field] = value
			}
		}
	}
	if mode == "pre-tool-commit" {
		input, present := event["tool_input"]
		if !present {
			return nil, codexProtocolFailure("codex-tool-input-missing")
		}
		tool := result["tool_name"].(string)
		if tool == "Bash" {
			object, ok := input.(map[string]any)
			if !ok {
				return nil, codexProtocolFailure("codex-shell-input-invalid")
			}
			command, ok := object["command"].(string)
			if !ok || !utf8.ValidString(command) {
				return nil, codexProtocolFailure("codex-shell-command-invalid")
			}
			// The actual exec_command builder emits only command; its selected
			// local tool cwd is already serialized in the official cwd field.
			result["tool_input"] = map[string]any{"command": command}
		} else if object, ok := input.(map[string]any); ok {
			projected := make(map[string]any, len(object))
			for key, value := range object {
				if key != "command" && key != "workdir" && key != "working_directory" && key != "cwd" {
					projected[key] = value
				}
			}
			if tool == "apply_patch" {
				// Official apply_patch Custom input is command-shaped patch data,
				// not a shell command. Preserve it for path protection only.
				patch, ok := object["command"].(string)
				if !ok || !utf8.ValidString(patch) {
					return nil, codexProtocolFailure("codex-patch-input-invalid")
				}
				projected["patch"] = patch
			}
			result["tool_input"] = projected
		} else {
			if tool == "apply_patch" {
				return nil, codexProtocolFailure("codex-patch-input-invalid")
			}
			result["tool_input"] = input // Other JSON arguments remain inert data.
		}
	}
	return result, nil
}

// CodexResponse projects shared business output onto the event-specific native
// command schema. In particular SubagentStop has no hookSpecificOutput field;
// a manual lifecycle reminder is systemMessage, never an invented block/pass.
func CodexResponse(mode string, value Response) (Response, error) {
	name := codexEventName(mode)
	if name == "" {
		return Response{}, codexProtocolFailure("unsupported-codex-hook-mode")
	}
	if !utf8.ValidString(value.SystemMessage) || !utf8.ValidString(value.Reason) {
		return Response{}, codexProtocolFailure("codex-output-text-invalid")
	}
	result := Response{Decision: value.Decision, Reason: value.Reason, SystemMessage: value.SystemMessage, NonBlocking: value.NonBlocking}
	if value.Decision != "" {
		if value.Decision != "block" || mode == "session-start" || mode == "subagent-start" || strings.TrimSpace(value.Reason) == "" {
			return Response{}, codexProtocolFailure("codex-output-decision-invalid")
		}
	} else if value.Reason != "" {
		return Response{}, codexProtocolFailure("codex-output-reason-without-decision")
	}
	if value.Specific == nil {
		return result, nil
	}
	specific := *value.Specific
	if specific.HookEventName != name {
		return Response{}, codexProtocolFailure("codex-output-event-mismatch")
	}
	if !utf8.ValidString(specific.AdditionalContext) || !utf8.ValidString(specific.PermissionDecisionReason) {
		return Response{}, codexProtocolFailure("codex-output-text-invalid")
	}
	if mode != "pre-tool-commit" && (specific.PermissionDecision != "" || specific.PermissionDecisionReason != "") {
		return Response{}, codexProtocolFailure("codex-output-permission-not-applicable")
	}
	if mode == "pre-tool-commit" {
		if specific.PermissionDecision != "" && specific.PermissionDecision != "deny" {
			return Response{}, codexProtocolFailure("codex-output-permission-unsupported")
		}
		if specific.PermissionDecision == "deny" && strings.TrimSpace(specific.PermissionDecisionReason) == "" || specific.PermissionDecision == "" && specific.PermissionDecisionReason != "" {
			return Response{}, codexProtocolFailure("codex-output-permission-reason-invalid")
		}
	}
	if mode == "subagent-stop" {
		if specific.AdditionalContext != "" {
			if result.SystemMessage != "" {
				result.SystemMessage += "\n"
			}
			result.SystemMessage += specific.AdditionalContext
		}
		return result, nil
	}
	if mode == "stop" {
		return Response{}, codexProtocolFailure("codex-stop-specific-output-unsupported")
	}
	result.Specific = &specific
	return result, nil
}
