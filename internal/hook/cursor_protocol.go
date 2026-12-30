package hook

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// CursorProtocolError contains a fixed code, never callback text or paths.
type CursorProtocolError struct{ Code string }

func (e *CursorProtocolError) Error() string  { return e.Code }
func cursorProtocolFailure(code string) error { return &CursorProtocolError{Code: code} }

func cursorEventName(mode string) (native, shared string) {
	switch mode {
	case "session-start":
		return "sessionStart", "SessionStart"
	case "pre-tool-commit":
		return "beforeShellExecution", "PreToolUse"
	case "stop":
		return "stop", "Stop"
	}
	return "", ""
}

func cursorString(value any) (string, bool) {
	text, ok := value.(string)
	return text, ok && utf8.ValidString(text)
}

func cursorPath(value any) (string, bool) {
	text, ok := cursorString(value)
	if !ok || text == "" || strings.ContainsAny(text, "\x00\r\n") {
		return "", false
	}
	// Only lexical validation is performed here. Root selection, physical
	// containment and the live Store fence remain the CLI caller's job.
	abs := strings.HasPrefix(text, "/") || strings.HasPrefix(text, `\\`)
	if len(text) >= 3 && ((text[0] >= 'A' && text[0] <= 'Z') || (text[0] >= 'a' && text[0] <= 'z')) && text[1] == ':' && (text[2] == '/' || text[2] == '\\') {
		abs = true
	}
	return text, abs
}

// CursorWorkspaceRoots validates SDK workspace locators without choosing one.
// Returned paths are data, not ownership, trust, or write authorization.
func CursorWorkspaceRoots(event map[string]any) ([]string, error) {
	if event == nil {
		return nil, cursorProtocolFailure("cursor-input-object-required")
	}
	value, present := event["workspace_roots"]
	if !present {
		return nil, cursorProtocolFailure("cursor-workspace-roots-missing")
	}
	roots := []string{}
	switch values := value.(type) {
	case []any:
		for _, value := range values {
			path, valid := cursorPath(value)
			if !valid {
				return nil, cursorProtocolFailure("cursor-workspace-root-invalid")
			}
			roots = append(roots, path)
		}
	case []string:
		for _, value := range values {
			path, valid := cursorPath(value)
			if !valid {
				return nil, cursorProtocolFailure("cursor-workspace-root-invalid")
			}
			roots = append(roots, path)
		}
	default:
		return nil, cursorProtocolFailure("cursor-workspace-roots-invalid")
	}
	return roots, nil
}

// CursorWorkingDirectory selects only an unambiguous SDK locator. User hooks
// start in ~/.cursor, so the process cwd is not a project fallback. An explicit
// --path and multi-root membership must be resolved by the outer CLI instead.
func CursorWorkingDirectory(mode string, event map[string]any) (string, error) {
	native, _ := cursorEventName(mode)
	if native == "" {
		return "", cursorProtocolFailure("unsupported-cursor-hook-mode")
	}
	roots, err := CursorWorkspaceRoots(event)
	if err != nil {
		return "", err
	}
	if value, present := event["cwd"]; present {
		cwd, valid := cursorPath(value)
		if !valid {
			return "", cursorProtocolFailure("cursor-cwd-invalid")
		}
		return cwd, nil
	}
	if mode == "pre-tool-commit" {
		return "", cursorProtocolFailure("cursor-shell-cwd-missing")
	}
	if len(roots) == 1 {
		return roots[0], nil
	}
	if len(roots) > 1 {
		return "", cursorProtocolFailure("cursor-workspace-root-ambiguous")
	}
	return "", cursorProtocolFailure("cursor-project-locator-unavailable")
}

func cursorCount(value any) bool {
	var number float64
	switch value := value.(type) {
	case json.Number:
		var err error
		number, err = strconv.ParseFloat(string(value), 64)
		if err != nil {
			return false
		}
	case float64:
		number = value
	case int:
		return value >= 0
	default:
		return false
	}
	return !math.IsInf(number, 0) && !math.IsNaN(number) && number >= 0 && math.Trunc(number) == number
}

// AdaptCursorEvent maps the original three Cursor SDK events to the common
// handlers. No owner/completion aliases enter from the callback. A multi-root
// session/stop frame may omit cwd; its caller must choose and fence an explicit
// SDK workspace before invoking shared processing.
func AdaptCursorEvent(mode string, event map[string]any) (map[string]any, error) {
	native, shared := cursorEventName(mode)
	if native == "" {
		return nil, cursorProtocolFailure("unsupported-cursor-hook-mode")
	}
	if event == nil {
		return nil, cursorProtocolFailure("cursor-input-object-required")
	}
	conversation, ok := cursorString(event["conversation_id"])
	if !ok || conversation == "" {
		return nil, cursorProtocolFailure("cursor-conversation-invalid")
	}
	if name, ok := cursorString(event["hook_event_name"]); !ok || name != native {
		return nil, cursorProtocolFailure("cursor-hook-event-mismatch")
	}
	result := map[string]any{"session_id": conversation, "conversation_id": conversation, "conversation_continuity_id": conversation, "owner_id": conversation, "hook_event_name": shared}
	if value, present := event["session_id"]; present {
		session, valid := cursorString(value)
		if !valid || session == "" {
			return nil, cursorProtocolFailure("cursor-session-identity-invalid")
		}
		// The existing platform contract keeps session and conversation
		// separate. Use the canonical SDK session when supplied, even though
		// current sessionStart documentation describes equal IDs.
		result["session_id"] = session
	}
	roots, err := CursorWorkspaceRoots(event)
	if err != nil {
		return nil, err
	}
	result["workspace_roots"] = roots
	if cwd, present := event["cwd"]; present {
		path, valid := cursorPath(cwd)
		if !valid {
			return nil, cursorProtocolFailure("cursor-cwd-invalid")
		}
		result["cwd"] = path
	} else if mode == "pre-tool-commit" {
		return nil, cursorProtocolFailure("cursor-shell-cwd-missing")
	} else if len(roots) == 1 {
		result["cwd"] = roots[0]
	}
	for _, key := range []string{"generation_id", "model", "model_id", "cursor_version"} {
		if value, present := event[key]; present {
			text, valid := cursorString(value)
			if !valid {
				return nil, cursorProtocolFailure("cursor-common-string-invalid")
			}
			result[key] = text
		}
	}
	for _, key := range []string{"transcript_path", "user_email"} {
		if value, present := event[key]; present && value != nil {
			if _, valid := cursorString(value); !valid {
				return nil, cursorProtocolFailure("cursor-common-nullable-invalid")
			}
		}
	}
	if mode == "session-start" {
		if value, present := event["is_background_agent"]; present {
			if _, valid := value.(bool); !valid {
				return nil, cursorProtocolFailure("cursor-background-flag-invalid")
			}
		}
		if value, present := event["composer_mode"]; present {
			if _, valid := cursorString(value); !valid {
				return nil, cursorProtocolFailure("cursor-composer-mode-invalid")
			}
		}
	}
	if mode == "pre-tool-commit" {
		command, valid := cursorString(event["command"])
		if !valid {
			return nil, cursorProtocolFailure("cursor-shell-command-invalid")
		}
		if value, present := event["sandbox"]; present {
			if _, valid := value.(bool); !valid {
				return nil, cursorProtocolFailure("cursor-sandbox-flag-invalid")
			}
		}
		result["tool_name"], result["tool_input"] = "Bash", map[string]any{"command": command}
	}
	if mode == "stop" {
		if value, present := event["status"]; present {
			status, valid := cursorString(value)
			if !valid || (status != "completed" && status != "aborted" && status != "error") {
				return nil, cursorProtocolFailure("cursor-stop-status-invalid")
			}
		}
		if value, present := event["loop_count"]; present && !cursorCount(value) {
			return nil, cursorProtocolFailure("cursor-loop-count-invalid")
		}
		// Native loop completion is observation, not a declaration that the
		// governed task completed. In particular do not set completion_status.
	}
	return result, nil
}

// CursorResponse retains the original flat Cursor output. An informational
// Stop is empty JSON, never an automatic follow-up. Empty successful handlers
// also produce {}, which the outer CLI must actually write even when silent.
func CursorResponse(mode string, value Response) (map[string]any, error) {
	_, event := cursorEventName(mode)
	if event == "" {
		return nil, cursorProtocolFailure("unsupported-cursor-hook-mode")
	}
	if !utf8.ValidString(value.Reason) || !utf8.ValidString(value.SystemMessage) {
		return nil, cursorProtocolFailure("cursor-output-text-invalid")
	}
	if value.Decision != "" && (value.Decision != "block" || strings.TrimSpace(value.Reason) == "") || value.Decision == "" && value.Reason != "" {
		return nil, cursorProtocolFailure("cursor-output-decision-invalid")
	}
	additional, permission, reason := "", "", ""
	if specific := value.Specific; specific != nil {
		if specific.HookEventName != event {
			return nil, cursorProtocolFailure("cursor-output-event-mismatch")
		}
		additional, permission, reason = specific.AdditionalContext, specific.PermissionDecision, specific.PermissionDecisionReason
		if !utf8.ValidString(additional) || !utf8.ValidString(reason) {
			return nil, cursorProtocolFailure("cursor-output-text-invalid")
		}
		if permission != "" && (mode != "pre-tool-commit" || permission != "deny" || strings.TrimSpace(reason) == "") || permission == "" && reason != "" {
			return nil, cursorProtocolFailure("cursor-output-permission-invalid")
		}
	}
	result := map[string]any{}
	switch mode {
	case "session-start":
		if value.Decision != "" {
			return nil, cursorProtocolFailure("cursor-session-cannot-block")
		}
		if additional != "" {
			result["additional_context"] = additional
		}
	case "pre-tool-commit":
		if permission == "deny" || value.Decision == "block" {
			if reason == "" {
				reason = value.Reason
			}
			return map[string]any{"continue": true, "permission": "deny", "user_message": reason, "agent_message": reason}, nil
		}
		if additional != "" {
			return map[string]any{"continue": true, "permission": "allow", "agent_message": additional}, nil
		}
	case "stop":
		if value.NonBlocking {
			return result, nil
		}
		if value.Decision == "block" {
			result["followup_message"] = value.Reason
		} else if additional != "" {
			result["followup_message"] = additional
		}
	}
	return result, nil
}
