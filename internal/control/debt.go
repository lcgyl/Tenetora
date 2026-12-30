package control

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

type DebtResolution struct {
	DispatchID         string `json:"dispatch_id"`
	SubjectFingerprint string `json:"subject_fingerprint"`
}

// Debt outlives the smaller dispatch window and loop context. Its original
// subject/owner/contract fields never change when a replacement is recorded.
type ReviewDebt struct {
	DispatchID         string         `json:"dispatch_id"`
	Identity           Identity       `json:"identity"`
	GoalSHA256         string         `json:"goal_sha256"`
	Subject            SubjectBinding `json:"subject"`
	ContractSHA256     string         `json:"contract_sha256"`
	CompletedAt        time.Time      `json:"completed_at"`
	ResolvedBy         string         `json:"resolved_by"`
	ResolvedAt         time.Time      `json:"resolved_at"`
	ReplacementSubject string         `json:"replacement_subject"`
	ReportSHA256       string         `json:"report_sha256"`
	ResolutionKind     string         `json:"resolution_kind"`
}

func decodeDebt(raw []byte) (ReviewDebt, error) {
	var value ReviewDebt
	if err := strictjson.DecodeFields(raw, &value, "dispatch_id", "identity", "goal_sha256", "subject", "contract_sha256", "completed_at", "resolved_by", "resolved_at", "replacement_subject", "report_sha256", "resolution_kind"); err != nil {
		return value, err
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(raw, &fields)
	if err := strictjson.DecodeFields(fields["identity"], &value.Identity, "session_id", "owner_id", "conversation_id", "conversation_continuity_id", "tool"); err != nil {
		return value, err
	}
	if err := decodeSubjectBinding(fields["subject"], &value.Subject); err != nil {
		return value, err
	}
	return value, nil
}

func validateDebts(record Record) error {
	if record.Debts == nil || len(record.Debts) > 128 {
		return errors.New("invalid bounded review debt ledger")
	}
	seen := map[string]bool{}
	for _, debt := range record.Debts {
		if !dispatchIDPattern.MatchString(debt.DispatchID) || seen[debt.DispatchID] || !validIdentity(debt.Identity, true) || !digestPattern.MatchString(debt.GoalSHA256) || debt.Subject.Validate() != nil || debt.Subject.Kind == "unbound" || debt.Subject.ProjectSHA256 != record.RootFingerprint || !digestPattern.MatchString(debt.ContractSHA256) || debt.CompletedAt.IsZero() || debt.CompletedAt.After(record.UpdatedAt) {
			return errors.New("invalid original review debt")
		}
		seen[debt.DispatchID] = true
		if debt.ResolvedBy == "" {
			if !debt.ResolvedAt.IsZero() || debt.ReplacementSubject != "" || debt.ReportSHA256 != "" || debt.ResolutionKind != "" {
				return errors.New("partial review debt resolution")
			}
		} else if !dispatchIDPattern.MatchString(debt.ResolvedBy) || debt.ResolvedBy == debt.DispatchID || debt.ResolvedAt.Before(debt.CompletedAt) || debt.ResolvedAt.After(record.UpdatedAt) || !digestPattern.MatchString(debt.ReplacementSubject) || !oneOf(debt.ResolutionKind, "same-subject", "explicit-subject-delta") || (debt.ResolutionKind == "explicit-subject-delta" && !digestPattern.MatchString(debt.ReportSHA256)) || (debt.ResolutionKind == "same-subject" && debt.ReplacementSubject != debt.Subject.Fingerprint) {
			return errors.New("invalid review debt replacement")
		}
		if index := dispatchIndex(record, debt.DispatchID); index >= 0 {
			dispatch := record.Dispatches[index]
			if dispatch.Status != "unavailable" || dispatch.Association != "review-cycle" || dispatch.Identity != debt.Identity || dispatch.GoalSHA256 != debt.GoalSHA256 || dispatch.Subject != debt.Subject || dispatch.Contract.SHA256 != debt.ContractSHA256 || dispatch.CompletedAt != debt.CompletedAt {
				return errors.New("review debt changed its original dispatch binding")
			}
		}
	}
	for _, dispatch := range record.Dispatches {
		if dispatch.Association == "review-cycle" && dispatch.Subject.Kind != "unbound" && dispatch.Status == "unavailable" && !seen[dispatch.ID] {
			return errors.New("unavailable review lost its debt")
		}
	}
	return nil
}

func recordReviewDebt(record *Record, value Dispatch) error {
	if value.Subject.Kind == "unbound" {
		return nil
	}
	if value.Association != "review-cycle" || value.Status != "unavailable" {
		return errors.New("only an unavailable reviewer creates review debt")
	}
	for _, debt := range record.Debts {
		if debt.DispatchID == value.ID {
			return errors.New("review debt already exists")
		}
	}
	for len(record.Debts) >= 128 {
		index := -1
		for i, debt := range record.Debts {
			if debt.ResolvedBy != "" && dispatchIndex(*record, debt.DispatchID) < 0 {
				index = i
				break
			}
		}
		if index < 0 {
			return errors.New("review debt ledger is full; unresolved obligations are preserved")
		}
		record.Debts = append(record.Debts[:index], record.Debts[index+1:]...)
	}
	record.Debts = append(record.Debts, ReviewDebt{DispatchID: value.ID, Identity: value.Identity, GoalSHA256: value.GoalSHA256, Subject: value.Subject, ContractSHA256: value.Contract.SHA256, CompletedAt: value.CompletedAt})
	return nil
}

func debtContextMatches(debt ReviewDebt, value Dispatch) bool {
	if debt.Subject.Kind == "unbound" || value.Subject.Kind == "unbound" {
		return false
	}
	return debt.ResolvedBy == "" && debt.DispatchID != value.ID && exactReviewActor(debt.Identity, value.Identity) && debt.Identity.ConversationID != "" && debt.Identity.ConversationID == value.Identity.ConversationID && debt.GoalSHA256 == value.GoalSHA256 && debt.Subject.ProjectSHA256 == value.Subject.ProjectSHA256 && debt.Subject.GitPath == value.Subject.GitPath && debt.ContractSHA256 == value.Contract.SHA256 && !debt.CompletedAt.After(value.StartedAt)
}

func resolveReviewDebt(record *Record, value Dispatch, options FinishOptions, text string, hasReport bool, now time.Time) ([]DebtResolution, error) {
	result := []DebtResolution{}
	ids := []string{}
	seen := map[string]bool{}
	for _, id := range options.ResolveDebtIDs {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) > 20 {
		return nil, errors.New("explicit debt resolution is limited to 20 IDs")
	}
	if len(ids) != 0 && (options.Result != "passed" || value.Association != "review-cycle" || value.Subject.Kind == "unbound" || value.Subject.ScopeBound || !hasReport || strings.TrimSpace(text) == "") {
		return nil, errors.New("explicit debt resolution requires a passed full-subject review and a covering report")
	}
	for _, id := range ids {
		index := -1
		for i, debt := range record.Debts {
			if debt.DispatchID == id {
				index = i
				break
			}
		}
		if index < 0 {
			return nil, errors.New("review debt is unknown or outside retained ledger")
		}
		debt := record.Debts[index]
		if !debtContextMatches(debt, value) || debt.Identity.ConversationID == "" || value.Identity.ConversationID == "" {
			return nil, errors.New("review debt belongs to another owner, session, goal, repository or role contract")
		}
		for _, token := range []string{id, debt.Subject.Fingerprint, value.Subject.Fingerprint} {
			if !strings.Contains(text, token) {
				return nil, errors.New("debt report must identify each debt ID, original subject and current reviewed subject")
			}
		}
		result = append(result, DebtResolution{id, debt.Subject.Fingerprint})
		debt.ResolvedBy = value.ID
		debt.ResolvedAt = now
		debt.ReplacementSubject = value.Subject.Fingerprint
		debt.ReportSHA256 = bytesDigest([]byte(text))
		debt.ResolutionKind = "explicit-subject-delta"
		record.Debts[index] = debt
	}
	if options.Result == "passed" && value.Association == "review-cycle" {
		for i, debt := range record.Debts {
			if !debtContextMatches(debt, value) || debt.Subject.Fingerprint != value.Subject.Fingerprint {
				continue
			}
			if value.Subject.ScopeBound && (!debt.Subject.ScopeBound || debt.Subject.ScopeSHA256 != value.Subject.ScopeSHA256) {
				continue
			}
			debt.ResolvedBy = value.ID
			debt.ResolvedAt = now
			debt.ReplacementSubject = value.Subject.Fingerprint
			debt.ResolutionKind = "same-subject"
			record.Debts[i] = debt
		}
	}
	return result, nil
}
