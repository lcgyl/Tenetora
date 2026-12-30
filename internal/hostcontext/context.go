// Package hostcontext extracts factual host identity for Hook adapters. A host
// session is never an alignment ID or evidence of user confirmation.
package hostcontext

import (
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"regexp"
	"strings"
	"time"
)

type Context struct {
	SessionID          string `json:"session_id"`
	OwnerID            string `json:"owner_id"`
	ConversationID     string `json:"conversation_id"`
	ContinuityID       string `json:"conversation_continuity_id"`
	Provider           string `json:"provider"`
	Model              string `json:"model"`
	AttemptID          string `json:"execution_attempt_id"`
	Tool               string `json:"tool"`
	HostSessionID      string `json:"host_session_id"`
	ContinuityExplicit bool   `json:"continuity_explicit"`
	IdentityPresent    bool   `json:"identity_present"`
	Source             string `json:"source"`
	CapturedAt         string `json:"captured_at"`
}

type aliases struct{ fields, environment []string }

var fields = map[string]aliases{
	"session":      {[]string{"session_id", "sessionId"}, []string{"TENETORA_HOST_SESSION_ID", "CLAUDE_SESSION_ID", "CODEX_SESSION_ID", "CURSOR_SESSION_ID", "OPENCODE_SESSION_ID", "ZCODE_SESSION_ID"}},
	"conversation": {[]string{"conversation_id", "conversationId"}, []string{"TENETORA_HOST_CONVERSATION_ID", "CLAUDE_CONVERSATION_ID", "CODEX_CONVERSATION_ID", "CURSOR_CONVERSATION_ID", "OPENCODE_CONVERSATION_ID", "ZCODE_CONVERSATION_ID"}},
	"continuity":   {[]string{"conversation_continuity_id", "conversationContinuityId"}, []string{"TENETORA_HOST_CONVERSATION_CONTINUITY_ID", "CLAUDE_CONVERSATION_CONTINUITY_ID", "CODEX_CONVERSATION_CONTINUITY_ID", "CURSOR_CONVERSATION_CONTINUITY_ID", "OPENCODE_CONVERSATION_CONTINUITY_ID", "ZCODE_CONVERSATION_CONTINUITY_ID"}},
	"owner":        {[]string{"owner_id", "ownerId"}, []string{"TENETORA_HOST_OWNER_ID", "CLAUDE_OWNER_ID", "CODEX_OWNER_ID", "CURSOR_OWNER_ID", "OPENCODE_OWNER_ID", "ZCODE_OWNER_ID"}},
	"provider":     {[]string{"provider", "model_provider", "modelProvider"}, []string{"TENETORA_HOST_PROVIDER"}},
	"model":        {[]string{"model", "model_name", "modelName"}, []string{"TENETORA_HOST_MODEL"}},
	"attempt":      {[]string{"execution_attempt_id", "executionAttemptId", "attempt_id", "attemptId"}, []string{"TENETORA_HOST_EXECUTION_ATTEMPT_ID"}},
}

var (
	sessionPattern  = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$`)
	identityPattern = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:@+/-]{3,127}$`)
	metadataPattern = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:@+/-]{0,127}$`)
	platformPattern = lazypattern.New(`^[a-z][a-z0-9-]{1,31}$`)
)

func safe(value string, pattern *regexp.Regexp) string {
	if pattern.MatchString(value) {
		return value
	}
	return ""
}
func first(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func Extract(event map[string]any, platform string, environment map[string]string, capturedAt time.Time) Context {
	containers := []map[string]any{event}
	for _, key := range []string{"session", "conversation", "execution", "metadata", "context", "host", "identity"} {
		if value, ok := event[key].(map[string]any); ok {
			containers = append(containers, value)
		}
	}
	eventUsed, environmentUsed := false, false
	lookup := func(name string) string {
		definition := fields[name]
		for _, container := range containers {
			for _, key := range definition.fields {
				value, present := container[key]
				if !present {
					continue
				}
				text, ok := value.(string)
				if !ok {
					// New Go boundary: identities are strings. Invalid explicit
					// input never falls through to a different environment owner.
					eventUsed = true
					return ""
				}
				if text = strings.TrimSpace(text); text != "" {
					eventUsed = true
					return text
				}
			}
		}
		for _, key := range definition.environment {
			if value := strings.TrimSpace(environment[key]); value != "" {
				environmentUsed = true
				return value
			}
		}
		return ""
	}
	var value Context
	value.HostSessionID = safe(lookup("session"), sessionPattern.Compiled())
	conversation := safe(lookup("conversation"), identityPattern.Compiled())
	continuity := safe(lookup("continuity"), identityPattern.Compiled())
	owner := safe(lookup("owner"), identityPattern.Compiled())
	value.SessionID = first(value.HostSessionID, conversation)
	value.ConversationID = first(conversation, value.SessionID)
	value.OwnerID = first(owner, value.ConversationID, value.SessionID)
	value.ContinuityID = first(continuity, conversation)
	value.Provider, value.Model, value.AttemptID = safe(lookup("provider"), metadataPattern.Compiled()), safe(lookup("model"), metadataPattern.Compiled()), safe(lookup("attempt"), identityPattern.Compiled())
	value.Tool = first(safe(strings.ToLower(strings.TrimSpace(platform)), platformPattern.Compiled()), "unknown")
	value.ContinuityExplicit, value.IdentityPresent = continuity != "" || conversation != "", value.SessionID != "" && value.OwnerID != ""
	value.Source = "none"
	if environmentUsed {
		value.Source = "environment"
	}
	if eventUsed {
		if environmentUsed {
			value.Source += "+event"
		} else {
			value.Source = "event"
		}
	}
	if capturedAt.IsZero() {
		capturedAt = time.Now()
	}
	value.CapturedAt = capturedAt.UTC().Format(time.RFC3339)
	return value
}
