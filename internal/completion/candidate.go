package completion

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

// CandidateFields returns an owned schema slice for both the full claim
// decoder and the independent lifecycle/receipt reader.
func CandidateFields() []string {
	return []string{"record_id", "root_fingerprint", "identity", "claim_kind", "verification_status", "command_kind", "command_sha256", "command_length", "verification_scope", "source_present", "source_fingerprint", "source_snapshot_sha256", "task_binding", "execution_assurance", "execution_run_id", "execution_receipt", "execution_receipt_sha256", "execution_origin_event_id", "execution_origin_sequence", "created_at"}
}

// DecodeCandidateFields preserves the original required schema and accepts
// only the two optional, non-authoritative execution metadata fields. Older
// Go records remain readable; unknown keys, aliases and null still fail.
func DecodeCandidateFields(raw []byte, destination any) error {
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(raw, &fields); err != nil {
		return err
	}
	required := CandidateFields()
	for _, name := range []string{"provider", "model"} {
		if value, present := fields[name]; present {
			var text string
			if err := json.Unmarshal(value, &text); err != nil {
				return errors.New("execution metadata must be a string")
			}
			if text != "" {
				clean, err := textpolicy.Safe(text, 4096)
				if err != nil || clean != text {
					return errors.New("execution metadata is unsafe or noncanonical")
				}
			}
			required = append(required, name)
		}
	}
	return strictjson.DecodeFields(raw, destination, required...)
}

// ValidateCandidateWire checks the entire completion candidate wire contract
// without depending on alignment/claim packages (which consume this layer).
// The return value is the preparation clock bound into its immutable bytes.
func ValidateCandidateWire(raw []byte) (time.Time, error) {
	var fields map[string]json.RawMessage
	if err := DecodeCandidateFields(raw, &fields); err != nil {
		return time.Time{}, err
	}
	strings := map[string]string{}
	for _, key := range []string{"record_id", "root_fingerprint", "claim_kind", "verification_status", "command_kind", "command_sha256", "source_fingerprint", "source_snapshot_sha256", "execution_assurance", "execution_run_id", "execution_receipt", "execution_receipt_sha256", "execution_origin_event_id"} {
		var value string
		if err := json.Unmarshal(fields[key], &value); err != nil {
			return time.Time{}, err
		}
		strings[key] = value
	}
	var length int
	var scopes []string
	var present bool
	var origin uint64
	var created time.Time
	if err := json.Unmarshal(fields["command_length"], &length); err != nil {
		return created, err
	}
	if err := json.Unmarshal(fields["verification_scope"], &scopes); err != nil {
		return created, err
	}
	if err := json.Unmarshal(fields["source_present"], &present); err != nil {
		return created, err
	}
	if err := json.Unmarshal(fields["execution_origin_sequence"], &origin); err != nil {
		return created, err
	}
	if err := json.Unmarshal(fields["created_at"], &created); err != nil {
		return created, err
	}
	if !proofPattern.MatchString(strings["record_id"]) || !digestPattern.MatchString(strings["root_fingerprint"]) || strings["claim_kind"] != "completion" || strings["verification_status"] != "passed" || scopes == nil || len(scopes) != 0 || !present || length < 0 || length > 128*1024 || created.IsZero() {
		return created, errors.New("completion candidate full-scope/status/types are invalid")
	}
	for _, key := range []string{"command_sha256", "source_fingerprint", "source_snapshot_sha256"} {
		if !digestPattern.MatchString(strings[key]) {
			return created, errors.New("completion candidate digest is invalid")
		}
	}
	var actor struct {
		Owner        string `json:"owner_id"`
		Conversation string `json:"conversation_id"`
		Continuity   string `json:"conversation_continuity_id"`
		Host         string `json:"host_session_id"`
		Tool         string `json:"tool"`
	}
	if err := strictjson.DecodeFields(fields["identity"], &actor, "owner_id", "conversation_id", "conversation_continuity_id", "host_session_id", "tool"); err != nil {
		return created, err
	}
	for _, value := range []string{actor.Owner, actor.Conversation, actor.Host} {
		if !textpolicy.Opaque(value, identityPattern.Compiled()) {
			return created, errors.New("completion actor is incomplete")
		}
	}
	if !textpolicy.Opaque(actor.Tool, toolPattern.Compiled()) || actor.Tool == "unknown" || actor.Continuity != "" && !textpolicy.Opaque(actor.Continuity, identityPattern.Compiled()) {
		return created, errors.New("completion actor tool/continuity is invalid")
	}
	var task struct {
		ID            string `json:"alignment_id"`
		Goal          string `json:"goal_fingerprint"`
		Handoff       string `json:"handoff_sha256"`
		Status        string `json:"alignment_status"`
		Lifecycle     string `json:"lifecycle_status"`
		Attempt       string `json:"execution_attempt_id"`
		AttemptStatus string `json:"execution_attempt_status"`
	}
	if err := strictjson.DecodeFields(fields["task_binding"], &task, "alignment_id", "goal_fingerprint", "handoff_sha256", "alignment_status", "lifecycle_status", "execution_attempt_id", "execution_attempt_status"); err != nil {
		return created, err
	}
	if !textpolicy.Opaque(task.ID, idPattern.Compiled()) || !digestPattern.MatchString(task.Goal) || !digestPattern.MatchString(task.Handoff) || task.Status != "confirmed" && task.Status != "accepted-with-risks" || task.Lifecycle != "open" {
		return created, errors.New("completion candidate lacks an audited open task")
	}
	if task.Attempt == "" && task.AttemptStatus != "" || task.Attempt != "" && (!textpolicy.Opaque(task.Attempt, identityPattern.Compiled()) || task.AttemptStatus != "completed") {
		return created, errors.New("completion attempt is incomplete")
	}
	switch strings["execution_assurance"] {
	case "declaration":
		if strings["command_kind"] != "text" || length == 0 || origin != 0 {
			return created, errors.New("declaration command/origin mismatch")
		}
		for _, key := range []string{"execution_run_id", "execution_receipt", "execution_receipt_sha256", "execution_origin_event_id"} {
			if strings[key] != "" {
				return created, errors.New("declaration invented an observed origin")
			}
		}
	case "observed":
		run := strings["execution_run_id"]
		if strings["command_kind"] != "argv" || !runPattern.MatchString(run) || !eventPattern.MatchString(strings["execution_origin_event_id"]) || origin == 0 || strings["execution_receipt"] != stateformat.Directory+"/verification-runs/"+run+"/receipt.json" || !digestPattern.MatchString(strings["execution_receipt_sha256"]) {
			return created, errors.New("observed completion origin is invalid")
		}
	default:
		return created, errors.New("completion assurance is invalid")
	}
	return created, nil
}
