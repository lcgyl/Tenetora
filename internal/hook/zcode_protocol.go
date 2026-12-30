package hook

import (
	"reflect"
	"strings"
	"unicode/utf8"
)

// ZCodeProtocolError contains a fixed code, never untrusted event details.
type ZCodeProtocolError struct{ Code string }

func (e *ZCodeProtocolError) Error() string  { return e.Code }
func zcodeProtocolFailure(code string) error { return &ZCodeProtocolError{Code: code} }

// These are Tenetora's original eight modes. Declaring the process resource is
// not evidence that every ZCode version emits each event (notably subagents).
func zcodeEventName(mode string) string {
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

func zcodeAlias(event map[string]any, names ...string) (any, bool, error) {
	var selected any
	present := false
	for _, name := range names {
		if value, exists := event[name]; exists {
			if present && !reflect.DeepEqual(value, selected) {
				return nil, false, zcodeProtocolFailure("zcode-input-alias-conflict")
			}
			selected, present = value, true
		}
	}
	return selected, present, nil
}
func zcodeString(event, result map[string]any, key string, required bool, names ...string) error {
	value, present, err := zcodeAlias(event, names...)
	if err != nil {
		return err
	}
	if !present {
		if required {
			return zcodeProtocolFailure("zcode-required-string-missing")
		}
		return nil
	}
	text, ok := value.(string)
	if !ok || !utf8.ValidString(text) {
		return zcodeProtocolFailure("zcode-input-string-invalid")
	}
	result[key] = text
	return nil
}

// AdaptZCodeEvent projects known process-stdin data onto shared handlers. The
// outer caller owns strict bounded JSON decoding. CamelCase is the native
// contract; snake_case aliases from the configured runner must agree with it.
// Owner/status/completion/root aliases are not native authority and are dropped.
// Subagent fields retain the original compatibility contract, not a claim that
// the locally inspected 3.18.2 configured-runner schema emits subagent hooks.
func AdaptZCodeEvent(mode string, event map[string]any) (map[string]any, error) {
	name := zcodeEventName(mode)
	if name == "" {
		return nil, zcodeProtocolFailure("unsupported-zcode-hook-mode")
	}
	if event == nil {
		return nil, zcodeProtocolFailure("zcode-input-object-required")
	}
	result := map[string]any{}
	for _, field := range []struct {
		key      string
		required bool
		names    []string
	}{
		{"session_id", true, []string{"session_id", "sessionId"}},
		{"hook_event_name", true, []string{"hook_event_name", "hookEventName"}},
		{"cwd", true, []string{"cwd"}},
		{"transcript_path", false, []string{"transcript_path", "transcriptPath"}},
		{"permission_mode", false, []string{"permission_mode", "mode"}},
		{"turn_id", false, []string{"turn_id", "turnId"}},
		{"agent_type", false, []string{"agent_type", "agentName", "agentType"}},
		{"agent_id", false, []string{"agent_id", "agentId"}},
	} {
		if err := zcodeString(event, result, field.key, field.required, field.names...); err != nil {
			return nil, err
		}
	}
	if result["hook_event_name"] != name {
		return nil, zcodeProtocolFailure("zcode-hook-event-mismatch")
	}
	if mode == "session-start" {
		if err := zcodeString(event, result, "source", true, "source"); err != nil {
			return nil, err
		}
		if err := zcodeString(event, result, "model", false, "model"); err != nil {
			return nil, err
		}
	}
	if mode == "user-prompt-submit" {
		if err := zcodeString(event, result, "prompt", true, "prompt"); err != nil {
			return nil, err
		}
	}
	if mode == "pre-tool-commit" || mode == "pre-tool-external-input" || mode == "post-tool-external-input" {
		if err := zcodeString(event, result, "tool_name", true, "tool_name", "toolName"); err != nil {
			return nil, err
		}
		if err := zcodeString(event, result, "tool_use_id", true, "tool_use_id", "toolCallId"); err != nil {
			return nil, err
		}
		input, present, err := zcodeAlias(event, "tool_input", "toolInput")
		if err != nil {
			return nil, err
		}
		object, ok := input.(map[string]any)
		if !present || !ok {
			return nil, zcodeProtocolFailure("zcode-tool-input-object-required")
		}
		if result["tool_name"] == "Bash" {
			command, ok := object["command"].(string)
			if !ok || !utf8.ValidString(command) {
				return nil, zcodeProtocolFailure("zcode-shell-command-invalid")
			}
			result["tool_input"] = map[string]any{"command": command}
		} else {
			projected := map[string]any{}
			for key, value := range object {
				if key != "command" && key != "cwd" && key != "workdir" && key != "working_directory" {
					projected[key] = value
				}
			}
			result["tool_input"] = projected
		}
	}
	if mode == "post-tool-external-input" {
		response, present, err := zcodeAlias(event, "tool_response", "toolResponse")
		if err != nil {
			return nil, err
		}
		if !present {
			return nil, zcodeProtocolFailure("zcode-tool-response-missing")
		}
		result["tool_response"] = response
	}
	if mode == "stop" {
		active, present, err := zcodeAlias(event, "stop_hook_active", "stopHookActive")
		if err != nil {
			return nil, err
		}
		if present {
			value, ok := active.(bool)
			if !ok {
				return nil, zcodeProtocolFailure("zcode-stop-active-invalid")
			}
			result["stop_hook_active"] = value
		}
		if err := zcodeString(event, result, "last_assistant_message", false, "last_assistant_message", "responseText"); err != nil {
			return nil, err
		}
		// responsePreview is intentionally not a replacement for full response.
	}
	return result, nil
}

// ZCodeResponse emits the original supported subset. Ordinary Stop and
// subagent-result reminders stay systemMessage with no decision/continuation.
// A completion guard's explicit block/reason remains a real Stop continuation.
func ZCodeResponse(mode string, value Response) (Response, error) {
	name := zcodeEventName(mode)
	if name == "" {
		return Response{}, zcodeProtocolFailure("unsupported-zcode-hook-mode")
	}
	if !utf8.ValidString(value.SystemMessage) || !utf8.ValidString(value.Reason) {
		return Response{}, zcodeProtocolFailure("zcode-output-text-invalid")
	}
	result := Response{Decision: value.Decision, Reason: value.Reason, SystemMessage: value.SystemMessage, NonBlocking: value.NonBlocking}
	if value.Decision != "" {
		if value.Decision != "block" || mode == "session-start" || mode == "subagent-start" || strings.TrimSpace(value.Reason) == "" {
			return Response{}, zcodeProtocolFailure("zcode-output-decision-invalid")
		}
	} else if value.Reason != "" {
		return Response{}, zcodeProtocolFailure("zcode-output-reason-without-decision")
	}
	if value.Specific == nil {
		return result, nil
	}
	specific := *value.Specific
	if specific.HookEventName != name {
		return Response{}, zcodeProtocolFailure("zcode-output-event-mismatch")
	}
	if !utf8.ValidString(specific.AdditionalContext) || !utf8.ValidString(specific.PermissionDecisionReason) {
		return Response{}, zcodeProtocolFailure("zcode-output-text-invalid")
	}
	pre := mode == "pre-tool-commit" || mode == "pre-tool-external-input"
	if !pre && (specific.PermissionDecision != "" || specific.PermissionDecisionReason != "") {
		return Response{}, zcodeProtocolFailure("zcode-output-permission-not-applicable")
	}
	if pre {
		if specific.PermissionDecision != "" && specific.PermissionDecision != "deny" {
			return Response{}, zcodeProtocolFailure("zcode-output-permission-unsupported")
		}
		if specific.PermissionDecision == "deny" && strings.TrimSpace(specific.PermissionDecisionReason) == "" || specific.PermissionDecision == "" && specific.PermissionDecisionReason != "" {
			return Response{}, zcodeProtocolFailure("zcode-output-permission-reason-invalid")
		}
	}
	if mode == "stop" || mode == "subagent-stop" {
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
