package hook

import (
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"strings"
	"unicode/utf8"
)

type PiProtocolError struct{ Code string }

func (e *PiProtocolError) Error() string  { return e.Code }
func piProtocolFailure(code string) error { return &PiProtocolError{Code: code} }

func piEventName(mode string) string {
	switch mode {
	case "session-start":
		return "SessionStart"
	case "user-prompt-submit":
		return "UserPromptSubmit"
	case "pre-tool-commit":
		return "PreToolUse"
	}
	return ""
}

var piOpaqueSession = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$`)

// AdaptPiEvent consumes the canonical frame emitted by the installed extension,
// not Pi's raw SDK event. The extension resolves its actual session manager and
// context cwd; raw owner/status/root/completion aliases cannot become authority.
func AdaptPiEvent(mode string, event map[string]any) (map[string]any, error) {
	name := piEventName(mode)
	if name == "" {
		return nil, piProtocolFailure("unsupported-pi-hook-mode")
	}
	if event == nil {
		return nil, piProtocolFailure("pi-input-object-required")
	}
	result := map[string]any{}
	for _, key := range []string{"session_id", "cwd", "hook_event_name"} {
		value, ok := event[key].(string)
		if !ok || !utf8.ValidString(value) {
			return nil, piProtocolFailure("pi-required-string-invalid")
		}
		result[key] = value
	}
	if result["hook_event_name"] != name {
		return nil, piProtocolFailure("pi-hook-event-mismatch")
	}
	if strings.TrimSpace(result["cwd"].(string)) == "" {
		return nil, piProtocolFailure("pi-cwd-required")
	}
	id := result["session_id"].(string)
	if id != "" && !piOpaqueSession.MatchString(id) {
		return nil, piProtocolFailure("pi-session-id-not-opaque")
	}
	if mode == "user-prompt-submit" {
		prompt, ok := event["prompt"].(string)
		if !ok || !utf8.ValidString(prompt) {
			return nil, piProtocolFailure("pi-prompt-invalid")
		}
		result["prompt"] = prompt
	}
	if mode == "pre-tool-commit" {
		tool, ok := event["tool_name"].(string)
		if !ok || !utf8.ValidString(tool) || strings.TrimSpace(tool) == "" {
			return nil, piProtocolFailure("pi-tool-name-invalid")
		}
		input, ok := event["tool_input"].(map[string]any)
		if !ok {
			return nil, piProtocolFailure("pi-tool-input-object-required")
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
				return nil, piProtocolFailure("pi-shell-command-invalid")
			}
			projected = map[string]any{"command": command}
		}
		result["tool_input"] = projected
	}
	return result, nil
}

// PiResponse preserves the extension's existing shared response envelope. The
// TypeScript SDK bridge consumes context and translates only deny/block to a
// native tool-call block; neither layer may invent permission or semantic pass.
func PiResponse(mode string, value Response) (Response, error) {
	name := piEventName(mode)
	if name == "" {
		return Response{}, piProtocolFailure("unsupported-pi-hook-mode")
	}
	if !utf8.ValidString(value.SystemMessage) || !utf8.ValidString(value.Reason) {
		return Response{}, piProtocolFailure("pi-output-text-invalid")
	}
	result := Response{Decision: value.Decision, Reason: value.Reason, SystemMessage: value.SystemMessage, NonBlocking: value.NonBlocking}
	if value.Decision != "" {
		if value.Decision != "block" || mode != "pre-tool-commit" || strings.TrimSpace(value.Reason) == "" {
			return Response{}, piProtocolFailure("pi-output-decision-invalid")
		}
	} else if value.Reason != "" {
		return Response{}, piProtocolFailure("pi-output-reason-without-decision")
	}
	if value.Specific == nil {
		return result, nil
	}
	specific := *value.Specific
	if specific.HookEventName != name {
		return Response{}, piProtocolFailure("pi-output-event-mismatch")
	}
	if !utf8.ValidString(specific.AdditionalContext) || !utf8.ValidString(specific.PermissionDecisionReason) {
		return Response{}, piProtocolFailure("pi-output-text-invalid")
	}
	if mode != "pre-tool-commit" && (specific.PermissionDecision != "" || specific.PermissionDecisionReason != "") {
		return Response{}, piProtocolFailure("pi-output-permission-not-applicable")
	}
	if specific.PermissionDecision != "" && specific.PermissionDecision != "deny" {
		return Response{}, piProtocolFailure("pi-output-permission-unsupported")
	}
	if specific.PermissionDecision == "deny" && strings.TrimSpace(specific.PermissionDecisionReason) == "" || specific.PermissionDecision == "" && specific.PermissionDecisionReason != "" {
		return Response{}, piProtocolFailure("pi-output-permission-reason-invalid")
	}
	result.Specific = &specific
	return result, nil
}
