package control

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

// CompactDispatch retains the facts needed by historical review consumers.
// Full reports, assignments, raw verification commands and delta path lists
// stay out of the immutable journal.
type CompactDispatch struct {
	ID              string           `json:"dispatch_id"`
	Role            string           `json:"role"`
	Round           int              `json:"round"`
	ParentID        string           `json:"parent_dispatch_id"`
	Resolution      Resolution       `json:"resolution"`
	ResultAssurance string           `json:"result_assurance"`
	Association     string           `json:"association"`
	Status          string           `json:"status"`
	Identity        Identity         `json:"identity"`
	GoalSHA256      string           `json:"goal_sha256"`
	Subject         SubjectBinding   `json:"subject"`
	ContractSHA256  string           `json:"contract_sha256"`
	StartedAt       time.Time        `json:"started_at"`
	CompletedAt     time.Time        `json:"completed_at"`
	RebindFrom      string           `json:"rebind_from_dispatch_id"`
	DeltaSHA256     string           `json:"delta_sha256"`
	DeltaCount      int              `json:"delta_count"`
	ResolvedDebts   []DebtResolution `json:"resolved_review_debt"`
	ReportSHA256    string           `json:"report_sha256"`
	Observation     Observation      `json:"observation"`
}

func compactDispatch(value Dispatch) CompactDispatch {
	return CompactDispatch{ID: value.ID, Role: value.Role, Round: value.Round, ParentID: value.ParentID, Resolution: value.Resolution, ResultAssurance: "declared-metadata", Association: value.Association, Status: value.Status, Identity: value.Identity, GoalSHA256: value.GoalSHA256, Subject: value.Subject, ContractSHA256: value.Contract.SHA256, StartedAt: value.StartedAt, CompletedAt: value.CompletedAt, RebindFrom: value.RebindFrom, DeltaSHA256: bytesDigest(mustJSON(value.DeltaPaths)), DeltaCount: len(value.DeltaPaths), ResolvedDebts: value.ResolvedDebts, ReportSHA256: value.Report.SHA256, Observation: value.Observation}
}

func decodeCompact(raw []byte) (CompactDispatch, error) {
	var value CompactDispatch
	if err := strictjson.DecodeFields(raw, &value, "dispatch_id", "role", "round", "parent_dispatch_id", "resolution", "result_assurance", "association", "status", "identity", "goal_sha256", "subject", "contract_sha256", "started_at", "completed_at", "rebind_from_dispatch_id", "delta_sha256", "delta_count", "resolved_review_debt", "report_sha256", "observation"); err != nil {
		return value, err
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(raw, &fields)
	if err := decodeObservation(fields["observation"], &value.Observation); err != nil {
		return value, err
	}
	if err := strictjson.DecodeFields(fields["resolution"], &value.Resolution, "resolution_mode", "host_tool", "host_agent", "isolation_level", "contract_status"); err != nil {
		return value, err
	}
	if err := strictjson.DecodeFields(fields["identity"], &value.Identity, "session_id", "owner_id", "conversation_id", "conversation_continuity_id", "tool"); err != nil {
		return value, err
	}
	if err := decodeSubjectBinding(fields["subject"], &value.Subject); err != nil {
		return value, err
	}
	var resolutions []json.RawMessage
	json.Unmarshal(fields["resolved_review_debt"], &resolutions)
	for i, raw := range resolutions {
		if err := strictjson.DecodeFields(raw, &value.ResolvedDebts[i], "dispatch_id", "subject_fingerprint"); err != nil {
			return value, err
		}
	}
	if !dispatchIDPattern.MatchString(value.ID) || !validIdentity(value.Identity, true) || !digestPattern.MatchString(value.ContractSHA256) || !digestPattern.MatchString(value.DeltaSHA256) || value.DeltaCount < 0 || value.DeltaCount > 2000 || value.ResolvedDebts == nil || len(value.ResolvedDebts) > 20 || value.ResultAssurance != "declared-metadata" {
		return value, errors.New("invalid compact dispatch event")
	}
	return value, nil
}
