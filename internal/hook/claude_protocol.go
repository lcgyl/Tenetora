package hook

import (
	"strings"
	"unicode/utf8"
)

// ClaudeProtocolError never contains callback input or filesystem paths.
type ClaudeProtocolError struct{ Code string }

func (e *ClaudeProtocolError) Error() string  { return e.Code }
func claudeProtocolFailure(code string) error { return &ClaudeProtocolError{Code: code} }

func claudeEventName(mode string) string {
	switch mode {
	case "session-start":
		return "SessionStart"
	case "user-prompt-submit":
		return "UserPromptSubmit"
	case "pre-tool-commit", "pre-tool-external-input":
		return "PreToolUse"
	case "post-tool-external-input":
		return "PostToolUse"
	case "subagent-start":
		return "SubagentStart"
	case "subagent-stop":
		return "SubagentStop"
	case "stop":
		return "Stop"
	}
	return ""
}

// AdaptClaudeEvent projects the Claude command-stdin protocol onto shared
// business input. Claude has no required turn_id or model on tool/stop events;
// SubagentStart/Stop keep the parent session_id with a distinct agent_id.
// Outer callers retain bounded strict JSON decoding and project selection.
// Unknown owner/root/status/completion aliases never become SDK authority.
func AdaptClaudeEvent(mode string, event map[string]any) (map[string]any, error) {
	name := claudeEventName(mode)
	if name == "" {
		return nil, claudeProtocolFailure("unsupported-claude-hook-mode")
	}
	if event == nil {
		return nil, claudeProtocolFailure("claude-input-object-required")
	}
	result := map[string]any{}
	required := []string{"session_id", "transcript_path", "cwd", "hook_event_name"}
	switch mode {
	case "session-start":
		required = append(required, "source")
	case "user-prompt-submit":
		required = append(required, "prompt")
	case "pre-tool-commit", "pre-tool-external-input", "post-tool-external-input":
		required = append(required, "tool_name", "tool_use_id")
	case "subagent-start", "subagent-stop":
		required = append(required, "agent_id", "agent_type")
	}
	for _, key := range required {
		text, ok := event[key].(string)
		if !ok || !utf8.ValidString(text) {
			return nil, claudeProtocolFailure("claude-required-string-invalid")
		}
		result[key] = text
	}
	if result["hook_event_name"] != name {
		return nil, claudeProtocolFailure("claude-hook-event-mismatch")
	}
	optional := []string{"prompt_id", "agent_id", "agent_type", "scratchpad_dir", "permission_mode"}
	if mode == "session-start" {
		optional = append(optional, "model", "session_title")
	}
	if mode == "stop" || mode == "subagent-stop" {
		optional = append(optional, "last_assistant_message")
	}
	if mode == "subagent-stop" {
		optional = append(optional, "agent_transcript_path")
	}
	for _, key := range optional {
		if value, exists := event[key]; exists {
			text, ok := value.(string)
			if !ok || !utf8.ValidString(text) {
				return nil, claudeProtocolFailure("claude-optional-string-invalid")
			}
			result[key] = text
		}
	}
	if permission, ok := result["permission_mode"].(string); ok && permission != "default" && permission != "acceptEdits" && permission != "plan" && permission != "auto" && permission != "dontAsk" && permission != "bypassPermissions" {
		return nil, claudeProtocolFailure("claude-permission-mode-invalid")
	}
	if mode == "session-start" {
		source := result["source"].(string)
		if source != "startup" && source != "resume" && source != "clear" && source != "compact" && source != "fork" {
			return nil, claudeProtocolFailure("claude-session-source-invalid")
		}
	}
	if mode == "stop" || mode == "subagent-stop" {
		active, ok := event["stop_hook_active"].(bool)
		if !ok {
			return nil, claudeProtocolFailure("claude-stop-active-invalid")
		}
		result["stop_hook_active"] = active
	}
	if mode == "pre-tool-commit" || mode == "pre-tool-external-input" || mode == "post-tool-external-input" {
		input, ok := event["tool_input"].(map[string]any)
		if !ok {
			return nil, claudeProtocolFailure("claude-tool-input-object-required")
		}
		projected := make(map[string]any, len(input))
		for key, value := range input {
			if key != "cwd" && key != "workdir" && key != "working_directory" {
				projected[key] = value
			}
		}
		if result["tool_name"] == "Bash" {
			command, ok := input["command"].(string)
			if !ok || !utf8.ValidString(command) {
				return nil, claudeProtocolFailure("claude-shell-command-invalid")
			}
			result["tool_input"] = map[string]any{"command": command}
		} else {
			// Other tools' JSON remains data, never a shell command alias.
			delete(projected, "command")
			result["tool_input"] = projected
		}
	}
	if mode == "post-tool-external-input" {
		response, present := event["tool_response"]
		if !present {
			return nil, claudeProtocolFailure("claude-tool-response-missing")
		}
		result["tool_response"] = response
	}
	return result, nil
}

// ClaudeResponse validates only the output fields Tenetora actually produces.
// Informational SubagentStop output stays systemMessage: additionalContext
// makes the native SDK continue the child, even though its JSON is valid.
func ClaudeResponse(mode string, value Response) (Response, error) {
	name := claudeEventName(mode)
	if name == "" {
		return Response{}, claudeProtocolFailure("unsupported-claude-hook-mode")
	}
	if !utf8.ValidString(value.SystemMessage) || !utf8.ValidString(value.Reason) {
		return Response{}, claudeProtocolFailure("claude-output-text-invalid")
	}
	result := Response{Decision: value.Decision, Reason: value.Reason, SystemMessage: value.SystemMessage, NonBlocking: value.NonBlocking}
	if value.Decision != "" {
		if value.Decision != "block" || mode == "session-start" || mode == "subagent-start" || strings.TrimSpace(value.Reason) == "" {
			return Response{}, claudeProtocolFailure("claude-output-decision-invalid")
		}
	} else if value.Reason != "" {
		return Response{}, claudeProtocolFailure("claude-output-reason-without-decision")
	}
	if value.Specific == nil {
		return result, nil
	}
	specific := *value.Specific
	if specific.HookEventName != name {
		return Response{}, claudeProtocolFailure("claude-output-event-mismatch")
	}
	if !utf8.ValidString(specific.AdditionalContext) || !utf8.ValidString(specific.PermissionDecisionReason) {
		return Response{}, claudeProtocolFailure("claude-output-text-invalid")
	}
	pre := mode == "pre-tool-commit" || mode == "pre-tool-external-input"
	if !pre && (specific.PermissionDecision != "" || specific.PermissionDecisionReason != "") {
		return Response{}, claudeProtocolFailure("claude-output-permission-not-applicable")
	}
	if pre {
		// This adapter cannot create an allow or ask result from a guard.
		if specific.PermissionDecision != "" && specific.PermissionDecision != "deny" {
			return Response{}, claudeProtocolFailure("claude-output-permission-unsupported")
		}
		if specific.PermissionDecision == "deny" && strings.TrimSpace(specific.PermissionDecisionReason) == "" || specific.PermissionDecision == "" && specific.PermissionDecisionReason != "" {
			return Response{}, claudeProtocolFailure("claude-output-permission-reason-invalid")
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
	result.Specific = &specific
	return result, nil
}
