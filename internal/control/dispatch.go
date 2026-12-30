package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
)

var dispatchIDPattern = lazypattern.New(`^dspg-[0-9a-f]{16}$`)
var homePrefix = lazypattern.New(`(^|[^A-Za-z0-9_.-])/(Users|home)/[^/\\\s]+`)
var windowsHomePrefix = lazypattern.New(`(?i)(^|[^A-Za-z0-9_.-])[A-Z]:\\Users\\[^\\\s]+`)

type Report struct {
	Path       string    `json:"path"`
	SHA256     string    `json:"sha256"`
	ArchivedAt time.Time `json:"archived_at"`
	ExpiredAt  time.Time `json:"expired_at"`
}

type Dispatch struct {
	ID                        string           `json:"dispatch_id"`
	Role                      string           `json:"role"`
	Trigger                   string           `json:"trigger"`
	Identity                  Identity         `json:"identity"`
	GoalSHA256                string           `json:"goal_sha256"`
	Status                    string           `json:"status"`
	Association               string           `json:"association"`
	ParentID                  string           `json:"parent_dispatch_id"`
	Round                     int              `json:"round"`
	CycleID                   string           `json:"cycle_id"`
	Subject                   SubjectBinding   `json:"subject"`
	RebindFrom                string           `json:"rebind_from_dispatch_id"`
	DeltaPaths                []string         `json:"review_delta_paths"`
	ResolvedDebts             []DebtResolution `json:"resolved_review_debt"`
	Resolution                Resolution       `json:"resolution"`
	Contract                  Contract         `json:"contract"`
	Observation               Observation      `json:"observation"`
	StartedAt                 time.Time        `json:"started_at"`
	CompletedAt               time.Time        `json:"completed_at"`
	Reason                    string           `json:"reason"`
	Report                    Report           `json:"report"`
	FindingOutcome            string           `json:"finding_outcome"`
	FixRegression             string           `json:"fix_regression"`
	VerificationStatus        string           `json:"verification_status"`
	VerificationCommandSHA256 string           `json:"verification_command_sha256"`
	VerificationCommandLength int              `json:"verification_command_length"`
}

func oneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}
func validateDispatch(value Dispatch) error {
	if !dispatchIDPattern.MatchString(value.ID) || !validIdentity(value.Identity, true) {
		return errors.New("invalid dispatch identity")
	}
	if clean, err := safe(value.Trigger, 120); err != nil || clean != value.Trigger {
		return errors.New("invalid dispatch trigger")
	}
	if value.GoalSHA256 != "" && !digestPattern.MatchString(value.GoalSHA256) {
		return errors.New("invalid dispatch goal hash")
	}
	if err := validateObservation(value.Observation, value.StartedAt); err != nil {
		return err
	}
	if value.Association == "general-observed" && value.Observation.ID == "" {
		return errors.New("observed general dispatch requires a lifecycle binding")
	}
	if value.DeltaPaths == nil || value.ResolvedDebts == nil || len(value.DeltaPaths) > 2000 || len(value.ResolvedDebts) > 20 {
		return errors.New("invalid review delta/debt collection")
	}
	if value.RebindFrom == "" {
		if len(value.DeltaPaths) != 0 {
			return errors.New("review delta has no prior dispatch")
		}
	} else if !dispatchIDPattern.MatchString(value.RebindFrom) || value.RebindFrom == value.ID || value.Association != "review-cycle" || len(value.DeltaPaths) == 0 {
		return errors.New("invalid review rebind association")
	}
	last := ""
	for _, path := range value.DeltaPaths {
		if !validReviewRelativePath(path) || path <= last {
			return errors.New("review delta paths are not safe, unique and sorted")
		}
		last = path
	}
	seenDebts := map[string]bool{}
	for _, debt := range value.ResolvedDebts {
		if !dispatchIDPattern.MatchString(debt.DispatchID) || !digestPattern.MatchString(debt.SubjectFingerprint) || seenDebts[debt.DispatchID] || value.Association != "review-cycle" || value.Status != "passed" || value.Subject.ScopeBound || value.Report.Path == "" {
			return errors.New("invalid explicit review debt resolution")
		}
		seenDebts[debt.DispatchID] = true
	}
	if oneOf(value.Association, "general", "general-observed") {
		if value.ParentID != "" || value.Round != 0 || value.CycleID != "" || value.Subject != (SubjectBinding{}) || value.Role == "implementer" {
			return errors.New("invalid general dispatch association")
		}
	} else {
		if !dispatchIDPattern.MatchString(value.CycleID) || value.Round < 1 || value.Round > 3 || value.Subject.Validate() != nil {
			return errors.New("invalid review/fix dispatch binding")
		}
		if value.Association == "review-cycle" {
			if value.Role != "code-reviewer" || value.ParentID != "" {
				return errors.New("invalid reviewer association")
			}
		} else if value.Association == "fix-cycle" {
			if value.Role != "implementer" || !dispatchIDPattern.MatchString(value.ParentID) || !oneOf(value.Resolution.Isolation, "hard", "inherited") {
				return errors.New("invalid repair association or isolation")
			}
		} else {
			return errors.New("unknown dispatch association")
		}
	}
	resolved, err := ValidateResolution(value.Role, value.Resolution)
	if err != nil || resolved != value.Resolution {
		return errors.New("invalid dispatch resolution metadata")
	}
	if value.Contract.Path != ".tenetora/templates/subagents/"+value.Role+".spec.md" || !oneOf(value.Contract.Source, "project", "package-default") || !digestPattern.MatchString(value.Contract.SHA256) {
		return errors.New("invalid dispatch role contract")
	}
	if value.StartedAt.IsZero() || !oneOf(value.Status, "started", "passed", "failed", "unavailable", "blocker") || (value.Status == "blocker" && (value.Association != "review-cycle" || value.Reason == "")) {
		return errors.New("invalid dispatch status/time")
	}
	if value.Status == "started" {
		if !value.CompletedAt.IsZero() || value.Reason != "" || value.Report != (Report{}) {
			return errors.New("started dispatch has terminal metadata")
		}
	} else if value.CompletedAt.Before(value.StartedAt) {
		return errors.New("invalid dispatch completion time")
	}
	if value.Status == "unavailable" && value.Reason == "" {
		return errors.New("unavailable dispatch requires reason")
	}
	if value.Reason != "" {
		if clean, err := safe(value.Reason, 2000); err != nil || clean != value.Reason {
			return errors.New("unsafe dispatch reason")
		}
	}
	if err := validateReport(value.Report, value.ID); err != nil {
		return err
	}
	if !oneOf(value.FindingOutcome, "confirmed", "not-confirmed", "unclear", "not-applicable", "not-recorded") || !oneOf(value.FixRegression, "passed", "failed", "blocked", "not-run", "not-applicable", "not-recorded") || !oneOf(value.VerificationStatus, "passed", "failed", "blocked", "not-run", "not-applicable", "not-recorded") {
		return errors.New("invalid dispatch feedback")
	}
	if value.VerificationCommandLength == 0 {
		if value.VerificationCommandSHA256 != "" {
			return errors.New("partial verification command metadata")
		}
	} else if value.VerificationCommandLength < 0 || value.VerificationCommandLength > 1000 || !digestPattern.MatchString(value.VerificationCommandSHA256) {
		return errors.New("invalid verification command digest")
	}
	return nil
}

func decodeDispatch(raw []byte) (Dispatch, error) {
	var value Dispatch
	if err := strictjson.DecodeFields(raw, &value, "dispatch_id", "role", "trigger", "identity", "goal_sha256", "status", "association", "parent_dispatch_id", "round", "cycle_id", "subject", "rebind_from_dispatch_id", "review_delta_paths", "resolved_review_debt", "resolution", "contract", "observation", "started_at", "completed_at", "reason", "report", "finding_outcome", "fix_regression", "verification_status", "verification_command_sha256", "verification_command_length"); err != nil {
		return value, err
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(raw, &fields)
	if err := decodeObservation(fields["observation"], &value.Observation); err != nil {
		return value, err
	}
	var resolutions []json.RawMessage
	json.Unmarshal(fields["resolved_review_debt"], &resolutions)
	for i, raw := range resolutions {
		if err := strictjson.DecodeFields(raw, &value.ResolvedDebts[i], "dispatch_id", "subject_fingerprint"); err != nil {
			return value, err
		}
	}
	if err := decodeSubjectBinding(fields["subject"], &value.Subject); err != nil {
		return value, err
	}
	if err := strictjson.DecodeFields(fields["identity"], &value.Identity, "session_id", "owner_id", "conversation_id", "conversation_continuity_id", "tool"); err != nil {
		return value, err
	}
	if err := strictjson.DecodeFields(fields["resolution"], &value.Resolution, "resolution_mode", "host_tool", "host_agent", "isolation_level", "contract_status"); err != nil {
		return value, err
	}
	if err := strictjson.DecodeFields(fields["contract"], &value.Contract, "path", "source", "sha256"); err != nil {
		return value, err
	}
	if err := decodeReport(fields["report"], &value.Report); err != nil {
		return value, err
	}
	return value, validateDispatch(value)
}

type StartOptions struct {
	Role, Trigger string
	Resolution    Resolution
}
type FinishOptions struct {
	Result, Reason                                                         string
	ReportText                                                             *string
	ReportFile                                                             string
	FindingOutcome, FixRegression, VerificationStatus, VerificationCommand string
	ResolveDebtIDs                                                         []string
}

func StartDispatch(ctx context.Context, store *safeio.Store, actor Identity, expectedRevision uint64, options StartOptions, now time.Time) (Dispatch, uint64, error) {
	value, err := prepareGeneralDispatch(store, actor, options, now)
	if err != nil {
		return Dispatch{}, 0, err
	}
	if err := requireControlProject(store); err != nil {
		return Dispatch{}, 0, err
	}
	release, err := lockControlMutation(ctx, store)
	if err != nil {
		return Dispatch{}, 0, err
	}
	defer release()
	var previous string
	current, err := loadWithDigest(ctx, store, &previous)
	if err != nil {
		return Dispatch{}, 0, err
	}
	if expectedRevision != 0 && expectedRevision != current.Revision {
		return Dispatch{}, 0, errors.New("control revision changed")
	}
	if err := makeDispatchRoom(&current); err != nil {
		return Dispatch{}, 0, err
	}
	if MatchKind(current.Loop.Identity, actor) == "exact" && current.Loop.Goal != "" {
		value.GoalSHA256 = bytesDigest([]byte(current.Loop.Goal))
	}
	current.Dispatches = append(current.Dispatches, value)
	record, err := commit(ctx, store, current, previous, actor, "dispatch-start", now, nil, value)
	if err != nil {
		if controlCommitted(err) {
			return value, record.Revision, err
		}
		return Dispatch{}, 0, err
	}
	return value, record.Revision, nil
}

func prepareGeneralDispatch(store *safeio.Store, actor Identity, options StartOptions, now time.Time) (Dispatch, error) {
	if !validIdentity(actor, true) {
		return Dispatch{}, errors.New("dispatch requires session and owner identities")
	}
	if options.Role == "implementer" {
		return Dispatch{}, errors.New("implementer requires an active authorized review cycle")
	}
	resolution, err := ValidateResolution(options.Role, options.Resolution)
	if err != nil {
		return Dispatch{}, err
	}
	trigger, err := safe(options.Trigger, 120)
	if err != nil {
		return Dispatch{}, err
	}
	contract, _, err := roleContract(store, options.Role)
	if err != nil {
		return Dispatch{}, err
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Dispatch{}, err
	}
	value := Dispatch{ID: "dspg-" + hex.EncodeToString(nonce[:]), Role: options.Role, Trigger: trigger, Identity: actor, Status: "started", Association: "general", Resolution: resolution, Contract: contract, Observation: defaultObservation(), StartedAt: now, FindingOutcome: "not-recorded", FixRegression: "not-recorded", VerificationStatus: "not-recorded", DeltaPaths: []string{}, ResolvedDebts: []DebtResolution{}}
	return value, validateDispatch(value)
}

func makeDispatchRoom(current *Record) error {
	for len(current.Dispatches) >= 50 {
		index := -1
		for i, dispatch := range current.Dispatches {
			if dispatch.Status != "started" && dispatch.Observation.Status != "running" && (current.Review.ID == "" || dispatch.CycleID != current.Review.ID) {
				index = i
				break
			}
		}
		if index < 0 {
			return errors.New("too many protected dispatch records; complete an existing attempt")
		}
		current.Dispatches = append(current.Dispatches[:index], current.Dispatches[index+1:]...)
	}
	return nil
}

func reportText(store *safeio.Store, options FinishOptions) (string, bool, error) {
	if options.ReportText != nil && options.ReportFile != "" {
		return "", false, errors.New("report text and file are mutually exclusive")
	}
	if options.ReportText == nil && options.ReportFile == "" {
		return "", false, nil
	}
	var text string
	if options.ReportFile != "" {
		raw, err := store.ReadFile(options.ReportFile, 64*1024)
		if err != nil {
			return "", false, err
		}
		text = string(raw)
	} else {
		text = *options.ReportText
	}
	if err := textpolicy.Content(text, 64*1024); err != nil {
		return "", false, err
	}
	text = homePrefix.ReplaceAllString(text, "${1}<HOME>")
	text = windowsHomePrefix.ReplaceAllString(text, "${1}<HOME>")
	text = strings.TrimRight(text, "\r\n") + "\n"
	if len([]byte(text)) > 64*1024 {
		return "", false, errors.New("normalized report exceeds bound")
	}
	return text, true, nil
}

func FinishDispatch(ctx context.Context, store *safeio.Store, actor Identity, id string, expectedRevision uint64, options FinishOptions, now time.Time) (Dispatch, uint64, error) {
	return finishDispatchWithCheckpoint(ctx, store, actor, id, expectedRevision, options, now, nil)
}
func finishDispatchWithCheckpoint(ctx context.Context, store *safeio.Store, actor Identity, id string, expectedRevision uint64, options FinishOptions, now time.Time, afterCandidate func() error) (Dispatch, uint64, error) {
	if len(options.ResolveDebtIDs) != 0 {
		return Dispatch{}, 0, errors.New("only a passed full review may explicitly resolve review debt")
	}
	if !validIdentity(actor, true) || !dispatchIDPattern.MatchString(id) {
		return Dispatch{}, 0, errors.New("valid dispatch and owner identities are required")
	}
	if !oneOf(options.Result, "passed", "failed", "unavailable") {
		return Dispatch{}, 0, errors.New("general dispatch result must be passed, failed or unavailable")
	}
	text, hasReport, err := reportText(store, options)
	if err != nil {
		return Dispatch{}, 0, err
	}
	if err := requireControlProject(store); err != nil {
		return Dispatch{}, 0, err
	}
	release, err := lockControlMutation(ctx, store)
	if err != nil {
		return Dispatch{}, 0, err
	}
	defer release()
	var previous string
	current, err := loadWithDigest(ctx, store, &previous)
	if err != nil {
		return Dispatch{}, 0, err
	}
	if expectedRevision != 0 && expectedRevision != current.Revision {
		return Dispatch{}, 0, errors.New("control revision changed")
	}
	index := -1
	for i, value := range current.Dispatches {
		if value.ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		return Dispatch{}, 0, errors.New("dispatch record not found")
	}
	value := current.Dispatches[index]
	if !oneOf(value.Association, "general", "general-observed") {
		return Dispatch{}, 0, errors.New("use the active review/fix result action for this dispatch")
	}
	if value.Identity.SessionID != actor.SessionID || value.Identity.OwnerID != actor.OwnerID {
		return Dispatch{}, 0, errors.New("dispatch belongs to another conversation")
	}
	if value.Status != "started" || now.Before(value.StartedAt) {
		return Dispatch{}, 0, errors.New("dispatch already ended or clock is invalid")
	}
	value, err = finishValue(store, value, options, text, hasReport, now)
	if err != nil {
		return Dispatch{}, 0, err
	}
	current.Dispatches[index] = value
	if err := registerReport(&current, value); err != nil {
		return Dispatch{}, 0, err
	}
	record, err := commit(ctx, store, current, previous, actor, "dispatch-finish", now, afterCandidate, value)
	if err != nil {
		if controlCommitted(err) {
			return value, record.Revision, err
		}
		return Dispatch{}, 0, err
	}
	activity, err := observeDispatch(ctx, store, record, value)
	if err != nil {
		return value, record.Revision, &observation.PostCommitError{Revision: record.Revision, Outcome: activity, Cause: err}
	}
	return value, record.Revision, nil
}

func observeDispatch(ctx context.Context, store *safeio.Store, record Record, value Dispatch) (observation.Outcome, error) {
	body, err := json.Marshal(record)
	if err != nil {
		return observation.Outcome{Status: "unconfirmed"}, err
	}
	ref, err := observation.PublishedState(store, Path, Format, "control-state", record.Revision, bytesDigest(body))
	if err != nil {
		return observation.Outcome{Status: "unconfirmed"}, err
	}
	fact := &observation.Dispatch{ID: value.ID, Status: value.Status, FindingOutcome: value.FindingOutcome, FixRegression: value.FixRegression, VerificationStatus: value.VerificationStatus, ResultAssurance: "declared-metadata"}
	return observation.Record(ctx, store, observation.Event{Type: "subagent-dispatch", Source: ref, MutationCommitted: true, Dispatch: fact})
}

func finishValue(store *safeio.Store, value Dispatch, options FinishOptions, text string, hasReport bool, now time.Time) (Dispatch, error) {
	value.Status = options.Result
	value.CompletedAt = now
	if options.Reason != "" {
		reason, err := safe(options.Reason, 2000)
		if err != nil {
			return Dispatch{}, err
		}
		value.Reason = reason
	}
	value.FindingOutcome = options.FindingOutcome
	if value.FindingOutcome == "" {
		value.FindingOutcome = "not-recorded"
	}
	value.FixRegression = options.FixRegression
	if value.FixRegression == "" {
		value.FixRegression = "not-recorded"
	}
	value.VerificationStatus = options.VerificationStatus
	if value.VerificationStatus == "" {
		value.VerificationStatus = "not-recorded"
	}
	if options.VerificationCommand != "" {
		command, err := safe(options.VerificationCommand, 1000)
		if err != nil {
			return Dispatch{}, err
		}
		value.VerificationCommandSHA256 = bytesDigest([]byte(command))
		value.VerificationCommandLength = len(command)
	}
	if hasReport {
		digest := bytesDigest([]byte(text))
		value.Report = Report{Path: ".tenetora/.cache/go-v1/subagents/" + value.ID + "-" + digest + ".md", SHA256: digest}
	}
	if err := validateDispatch(value); err != nil {
		return Dispatch{}, err
	}
	if hasReport {
		if raw, err := store.ReadFile(value.Report.Path, 64*1024); err == nil {
			if string(raw) != text {
				return Dispatch{}, errors.New("existing report was modified; preserve it")
			}
		} else if errors.Is(err, fs.ErrNotExist) {
			if err := store.PublishNew(value.Report.Path, []byte(text)); err != nil {
				return Dispatch{}, err
			}
		} else {
			return Dispatch{}, err
		}
	}
	return value, nil
}

func DispatchStatus(ctx context.Context, store *safeio.Store, actor Identity, all bool) ([]Dispatch, uint64, error) {
	value, err := DelegationStatus(ctx, store, actor, all)
	return value.Dispatches, value.Revision, err
}

type DelegationSnapshot struct {
	Dispatches []Dispatch    `json:"dispatches"`
	Review     ReviewCycle   `json:"review_cycle"`
	Revision   uint64        `json:"revision"`
	Debts      []ReviewDebt  `json:"review_debts"`
	Reports    []OwnedReport `json:"reports"`
}

func DelegationStatus(ctx context.Context, store *safeio.Store, actor Identity, all bool) (DelegationSnapshot, error) {
	if !validIdentity(actor, false) {
		return DelegationSnapshot{}, errors.New("dispatch query identity is invalid")
	}
	record, err := loadControlQuery(ctx, store, nil, nil)
	if err != nil {
		return DelegationSnapshot{}, err
	}
	result := []Dispatch{}
	for _, value := range record.Dispatches {
		if all || (value.Identity.OwnerID == actor.OwnerID && value.Identity.SessionID == actor.SessionID) {
			result = append(result, value)
		}
	}
	review := defaultReview()
	if all || exactReviewActor(record.Review.Identity, actor) {
		review = record.Review
	}
	debts := []ReviewDebt{}
	for _, debt := range record.Debts {
		if all || exactReviewActor(debt.Identity, actor) {
			debts = append(debts, debt)
		}
	}
	reports := []OwnedReport{}
	for _, entry := range record.Reports {
		if all || reportMaintenanceOwner(entry, actor) {
			reports = append(reports, entry)
		}
	}
	return DelegationSnapshot{result, review, record.Revision, debts, reports}, nil
}
