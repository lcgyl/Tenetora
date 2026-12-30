// Package control owns bounded loop and delegation control metadata. Recording
// an active loop never starts work or a daemon and never authorizes execution.
package control

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/textpolicy"
)

var identityPattern = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:-]{3,127}$`)
var sessionPattern = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$`)
var toolPattern = lazypattern.New(`^[a-z][a-z0-9-]{1,31}$`)
var digestPattern = lazypattern.New(`^[0-9a-f]{64}$`)

type Identity struct {
	SessionID      string `json:"session_id"`
	OwnerID        string `json:"owner_id"`
	ConversationID string `json:"conversation_id"`
	ContinuityID   string `json:"conversation_continuity_id"`
	Tool           string `json:"tool"`
}

type Policy struct {
	AutoTrigger         string   `json:"auto_trigger"`
	BackgroundExecution bool     `json:"background_execution"`
	ApprovalBoundaries  []string `json:"approval_boundaries"`
	StopConditions      []string `json:"stop_conditions"`
}

type AlignmentBinding struct {
	ID              string   `json:"alignment_id"`
	GoalFingerprint string   `json:"goal_fingerprint"`
	HandoffSHA256   string   `json:"handoff_sha256"`
	AcceptedRisks   []string `json:"accepted_risks"`
	Proof           string   `json:"alignment_proof"`
}

type Transition struct {
	At         time.Time `json:"at"`
	From       string    `json:"from"`
	To         string    `json:"to"`
	GoalSHA256 string    `json:"goal_sha256"`
}

type Loop struct {
	Identity           Identity         `json:"identity"`
	Status             string           `json:"status"`
	Goal               string           `json:"current_goal"`
	ExitCriteria       []string         `json:"exit_criteria"`
	LatestStep         string           `json:"latest_step"`
	LatestVerification string           `json:"latest_verification"`
	NextPrompt         string           `json:"next_loop_prompt"`
	LastBlocker        string           `json:"last_blocker"`
	SameBlockerCount   int              `json:"same_blocker_count"`
	UpdatedAt          time.Time        `json:"updated_at"`
	Policy             Policy           `json:"policy"`
	Notes              []string         `json:"notes"`
	Alignment          AlignmentBinding `json:"alignment"`
	Transitions        []Transition     `json:"transitions"`
}

func DefaultPolicy() Policy {
	return Policy{AutoTrigger: "user-message-or-tool-routing-only", BackgroundExecution: false, ApprovalBoundaries: []string{"commits", "pushes", "destructive commands", "network access requiring approval", "secret-bearing files"}, StopConditions: []string{"goal-met", "requires-user-approval", "same-blocker-repeated", "verification-passing-no-next-step", "requires-guessing-intent-or-credentials", "unrelated-broad-refactor"}}
}
func defaultBinding() AlignmentBinding { return AlignmentBinding{AcceptedRisks: []string{}} }
func DefaultLoop() Loop {
	return Loop{Identity: Identity{Tool: "unknown"}, Status: "idle", ExitCriteria: []string{}, NextPrompt: "use tenetora-loop 继续", Policy: DefaultPolicy(), Notes: []string{}, Alignment: defaultBinding(), Transitions: []Transition{}}
}

func safe(value string, limit int) (string, error) { return textpolicy.Safe(value, limit) }
func validIdentity(identity Identity, required bool) bool {
	if identity.SessionID == "" || identity.OwnerID == "" {
		if required || identity.SessionID != "" || identity.OwnerID != "" {
			return false
		}
		if identity.Tool != "" && !textpolicy.Opaque(identity.Tool, toolPattern.Compiled()) {
			return false
		}
		for _, value := range []string{identity.ConversationID, identity.ContinuityID} {
			if value != "" && !textpolicy.Opaque(value, identityPattern.Compiled()) {
				return false
			}
		}
		return true
	}
	if !textpolicy.Opaque(identity.SessionID, sessionPattern.Compiled()) || !textpolicy.Opaque(identity.OwnerID, identityPattern.Compiled()) || !textpolicy.Opaque(identity.Tool, toolPattern.Compiled()) {
		return false
	}
	for _, value := range []string{identity.ConversationID, identity.ContinuityID} {
		if value != "" && !textpolicy.Opaque(value, identityPattern.Compiled()) {
			return false
		}
	}
	return true
}

func continuity(identity Identity) string {
	if identity.ContinuityID != "" {
		return identity.ContinuityID
	}
	return identity.ConversationID
}
func MatchKind(stored, actor Identity) string {
	if !validIdentity(actor, true) || !validIdentity(stored, true) {
		return ""
	}
	if stored.SessionID == actor.SessionID && stored.OwnerID == actor.OwnerID {
		return "exact"
	}
	if key := continuity(stored); key != "" && key == continuity(actor) && stored.Tool == actor.Tool {
		return "conversation-continuity"
	}
	return ""
}
func active(status string) bool   { return status == "active" || status == "blocked" }
func terminal(status string) bool { return status == "idle" || status == "done" }

type LoopChange struct {
	Reset              bool
	Status             string
	Goal               *string
	ExitCriteria       []string
	LatestStep         *string
	LatestVerification *string
	NextPrompt         *string
	Blocker            *string
	ClearBlocker       bool
	Notes              []string
	AlignmentID        string
	HandoffSHA256      string
	AlignmentProof     string
}

func normalizeItems(values []string) ([]string, error) {
	if len(values) > 128 {
		return nil, errors.New("loop criteria exceed bound")
	}
	seen := map[string]bool{}
	result := []string{}
	for _, value := range values {
		clean, err := safe(value, 4096)
		if err != nil {
			return nil, err
		}
		if !seen[clean] {
			result = append(result, clean)
			seen[clean] = true
		}
	}
	return result, nil
}
func criteriaDigest(values []string) string {
	copy := append([]string{}, values...)
	sort.Strings(copy)
	raw, _ := json.Marshal(copy)
	return bytesDigest(raw)
}
func bytesDigest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

func Advance(original Loop, actor Identity, change LoopChange, now time.Time) (Loop, bool, error) {
	if err := ValidateLoop(original); err != nil {
		return Loop{}, false, err
	}
	if !validIdentity(actor, true) || now.IsZero() {
		return Loop{}, false, errors.New("loop writes require valid explicit session and owner identities")
	}
	if !original.UpdatedAt.IsZero() && now.Before(original.UpdatedAt) {
		return Loop{}, false, errors.New("loop clock moved before last update")
	}
	raw, err := json.Marshal(original)
	if err != nil {
		return Loop{}, false, err
	}
	var value Loop
	if err := json.Unmarshal(raw, &value); err != nil {
		return Loop{}, false, err
	}
	match := MatchKind(original.Identity, actor)
	owned := original.Identity.OwnerID != ""
	invalidate := false
	if owned && match == "" {
		if !terminal(original.Status) || !(change.Reset || (change.Status == "active" && change.Goal != nil && strings.TrimSpace(*change.Goal) != "")) {
			return Loop{}, false, errors.New("loop belongs to another conversation; select matching identity or continuity")
		}
		value = DefaultLoop()
		invalidate = true
	}
	if match == "exact" {
		if continuity(original.Identity) != "" && continuity(actor) != "" && continuity(original.Identity) != continuity(actor) {
			return Loop{}, false, errors.New("exact session cannot overwrite another conversation continuity")
		}
		if continuity(original.Identity) == "" && continuity(actor) != "" {
			value.Identity.ConversationID = actor.ConversationID
			value.Identity.ContinuityID = actor.ContinuityID
		}
		if original.Identity.Tool != "unknown" && actor.Tool != "unknown" && original.Identity.Tool != actor.Tool {
			invalidate = true
		}
	}
	if match == "conversation-continuity" {
		invalidate = true
		value.Notes = append(value.Notes, "host session rotated; alignment and review evidence must be re-established")
	}
	if change.Reset {
		value = DefaultLoop()
		invalidate = true
	}
	value.Identity = actor
	if match == "exact" && actor.Tool == "unknown" && original.Identity.Tool != "unknown" {
		value.Identity.Tool = original.Identity.Tool
	}
	if match == "exact" && continuity(actor) == "" && continuity(original.Identity) != "" {
		value.Identity.ConversationID = original.Identity.ConversationID
		value.Identity.ContinuityID = original.Identity.ContinuityID
	}
	if owned && value.Identity != original.Identity {
		invalidate = true
	}
	if change.Status != "" {
		if !active(change.Status) && !terminal(change.Status) {
			return Loop{}, false, errors.New("invalid loop status")
		}
		value.Status = change.Status
	}
	if change.Goal != nil {
		clean, err := safe(*change.Goal, 4096)
		if err != nil {
			return Loop{}, false, err
		}
		value.Goal = clean
	}
	if change.ExitCriteria != nil {
		var err error
		value.ExitCriteria, err = normalizeItems(change.ExitCriteria)
		if err != nil {
			return Loop{}, false, err
		}
	}
	for _, update := range []struct {
		source *string
		target *string
		limit  int
	}{{change.LatestStep, &value.LatestStep, 4096}, {change.LatestVerification, &value.LatestVerification, 4096}, {change.NextPrompt, &value.NextPrompt, 4096}} {
		if update.source == nil {
			continue
		}
		clean, err := safe(*update.source, update.limit)
		if err != nil {
			return Loop{}, false, err
		}
		*update.target = clean
	}
	if change.ClearBlocker {
		value.LastBlocker = ""
		value.SameBlockerCount = 0
	}
	if change.Blocker != nil {
		clean, err := safe(*change.Blocker, 4096)
		if err != nil {
			return Loop{}, false, err
		}
		if clean == value.LastBlocker {
			value.SameBlockerCount++
		} else {
			value.SameBlockerCount = 1
		}
		value.LastBlocker = clean
	}
	for _, note := range change.Notes {
		clean, err := safe(note, 4096)
		if err != nil {
			return Loop{}, false, err
		}
		value.Notes = append(value.Notes, clean)
	}
	if len(value.Notes) > 100 {
		value.Notes = value.Notes[len(value.Notes)-100:]
	}
	contextChanged := original.Goal != value.Goal || criteriaDigest(original.ExitCriteria) != criteriaDigest(value.ExitCriteria)
	if contextChanged || invalidate {
		value.Alignment = defaultBinding()
		invalidate = true
	}
	if terminal(value.Status) {
		invalidate = true
	}
	if original.Status != value.Status {
		value.Transitions = append(value.Transitions, Transition{At: now, From: original.Status, To: value.Status, GoalSHA256: bytesDigest([]byte(value.Goal))})
		if len(value.Transitions) > 100 {
			value.Transitions = value.Transitions[len(value.Transitions)-100:]
		}
	}
	value.UpdatedAt = now
	if err := ValidateLoop(value); err != nil {
		return Loop{}, false, err
	}
	return value, invalidate, nil
}

func ValidateLoop(value Loop) error {
	if !active(value.Status) && !terminal(value.Status) {
		return errors.New("invalid loop status")
	}
	if !validIdentity(value.Identity, false) || (active(value.Status) && !validIdentity(value.Identity, true)) {
		return errors.New("invalid loop owner/session")
	}
	if active(value.Status) && value.Goal == "" {
		return errors.New("active loop requires an explicit goal")
	}
	if value.ExitCriteria == nil || len(value.ExitCriteria) > 128 || value.Notes == nil || len(value.Notes) > 100 || value.Transitions == nil || len(value.Transitions) > 100 {
		return errors.New("loop list shape or size is invalid")
	}
	for _, text := range append(append([]string{value.Goal, value.LatestStep, value.LatestVerification, value.LastBlocker}, value.ExitCriteria...), value.Notes...) {
		if text != "" {
			if clean, err := safe(text, 4096); err != nil || clean != text {
				return errors.New("unsafe loop metadata text")
			}
		}
	}
	if clean, err := safe(value.NextPrompt, 4096); err != nil || clean != value.NextPrompt {
		return errors.New("invalid loop next prompt")
	}
	if value.SameBlockerCount < 0 || value.SameBlockerCount > 1_000_000 || (value.LastBlocker == "") != (value.SameBlockerCount == 0) {
		return errors.New("invalid loop blocker count")
	}
	if raw, _ := json.Marshal(value.Policy); string(raw) != string(mustJSON(DefaultPolicy())) {
		return errors.New("loop cannot change bounded execution policy or enable background work")
	}
	binding := value.Alignment
	if binding.AcceptedRisks == nil {
		return errors.New("invalid loop alignment risks")
	}
	if binding.ID == "" {
		if binding.GoalFingerprint != "" || binding.HandoffSHA256 != "" || len(binding.AcceptedRisks) != 0 || binding.Proof != "" {
			return errors.New("partial loop alignment binding")
		}
	} else if !textpolicy.Opaque(binding.ID, sessionPattern.Compiled()) || !digestPattern.MatchString(binding.GoalFingerprint) || !digestPattern.MatchString(binding.HandoffSHA256) {
		return errors.New("invalid loop alignment binding")
	}
	if binding.Proof != "" && !regexp.MustCompile(`^aligng-proof-[0-9a-f]{64}$`).MatchString(binding.Proof) {
		return errors.New("invalid Go alignment proof binding")
	}
	for _, risk := range binding.AcceptedRisks {
		if clean, err := safe(risk, 4096); err != nil || clean != risk {
			return errors.New("unsafe loop alignment risk")
		}
	}
	for _, transition := range value.Transitions {
		if transition.At.IsZero() || transition.At.After(value.UpdatedAt) || (!active(transition.From) && !terminal(transition.From)) || (!active(transition.To) && !terminal(transition.To)) || !digestPattern.MatchString(transition.GoalSHA256) {
			return errors.New("invalid loop transition")
		}
	}
	return nil
}

func mustJSON(value any) []byte { raw, _ := json.Marshal(value); return raw }
