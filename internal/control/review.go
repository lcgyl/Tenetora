package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
)

type SubjectBinding struct {
	ProjectSHA256 string `json:"project_sha256"`
	GitPath       string `json:"git_path"`
	Kind          string `json:"kind"`
	Fingerprint   string `json:"fingerprint"`
	ScopeSHA256   string `json:"scope_sha256"`
	ScopeBound    bool   `json:"scope_bound"`
}

func bindingFor(value source.ReviewSubject) SubjectBinding {
	return SubjectBinding{value.ProjectSHA256, value.GitPath, value.Kind, value.Fingerprint, value.ScopeSHA256, value.ScopeBound}
}
func (value SubjectBinding) Validate() error {
	if value.Kind == "unbound" {
		if !digestPattern.MatchString(value.ProjectSHA256) || value.GitPath != "" || value.Fingerprint != "" || value.ScopeSHA256 != "" || value.ScopeBound {
			return errors.New("unbound review cannot carry bound Git evidence")
		}
		return nil
	}
	if !digestPattern.MatchString(value.ProjectSHA256) || !digestPattern.MatchString(value.Fingerprint) || !digestPattern.MatchString(value.ScopeSHA256) || !oneOf(value.Kind, "index", "head") || (value.GitPath != "." && !validReviewRelativePath(value.GitPath)) {
		return errors.New("invalid review subject binding")
	}
	return nil
}

func validReviewRelativePath(path string) bool {
	if path == "" || strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\\:") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	clean, err := safe(path, 4096)
	return err == nil && clean == path
}
func decodeSubjectBinding(raw []byte, value *SubjectBinding) error {
	return strictjson.DecodeFields(raw, value, "project_sha256", "git_path", "kind", "fingerprint", "scope_sha256", "scope_bound")
}

type ReviewCycle struct {
	ID               string               `json:"cycle_id"`
	Identity         Identity             `json:"identity"`
	GoalSHA256       string               `json:"goal_sha256"`
	CriteriaSHA256   string               `json:"criteria_sha256"`
	Status           string               `json:"status"`
	ReviewRounds     int                  `json:"review_rounds"`
	FixRounds        int                  `json:"fix_rounds"`
	ActiveDispatchID string               `json:"active_dispatch_id"`
	LastReviewID     string               `json:"last_review_id"`
	StartedAt        time.Time            `json:"started_at"`
	CompletedAt      time.Time            `json:"completed_at"`
	Subject          source.ReviewSubject `json:"subject"`
}

func defaultReview() ReviewCycle {
	return ReviewCycle{Status: "idle", Identity: Identity{Tool: "unknown"}, Subject: source.ReviewSubject{Parents: []string{}, Entries: map[string]string{}, Scope: []string{}}}
}
func decodeReview(raw []byte) (ReviewCycle, error) {
	var value ReviewCycle
	if err := strictjson.DecodeFields(raw, &value, "cycle_id", "identity", "goal_sha256", "criteria_sha256", "status", "review_rounds", "fix_rounds", "active_dispatch_id", "last_review_id", "started_at", "completed_at", "subject"); err != nil {
		return value, err
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(raw, &fields)
	if err := strictjson.DecodeFields(fields["identity"], &value.Identity, "session_id", "owner_id", "conversation_id", "conversation_continuity_id", "tool"); err != nil {
		return value, err
	}
	if err := strictjson.DecodeFields(fields["subject"], &value.Subject, "project_sha256", "git_path", "kind", "fingerprint", "parents", "entries", "scope_bound", "scope", "scope_sha256"); err != nil {
		return value, err
	}
	return value, nil
}

func exactReviewActor(stored, actor Identity) bool {
	return validIdentity(actor, true) && stored.SessionID == actor.SessionID && stored.OwnerID == actor.OwnerID && stored.Tool == actor.Tool && (continuity(stored) == "" || continuity(stored) == continuity(actor))
}

func validateReview(record Record) error {
	value := record.Review
	if value.Status == "idle" {
		if string(mustJSON(value)) != string(mustJSON(defaultReview())) {
			return errors.New("idle review contains a stale binding")
		}
		return nil
	}
	if !dispatchIDPattern.MatchString(value.ID) || !validIdentity(value.Identity, true) || value.Subject.Validate() != nil || value.Subject.ProjectSHA256 != record.RootFingerprint || value.ReviewRounds < 1 || value.ReviewRounds > 3 || value.FixRounds < 0 || value.FixRounds > 2 || value.FixRounds > value.ReviewRounds || value.StartedAt.IsZero() || value.StartedAt.After(record.UpdatedAt) || value.CompletedAt.After(record.UpdatedAt) || value.GoalSHA256 != bytesDigest([]byte(record.Loop.Goal)) || value.CriteriaSHA256 != criteriaDigest(record.Loop.ExitCriteria) {
		return errors.New("invalid review cycle context or bound")
	}
	if !oneOf(value.Status, "reviewing", "needs-fix", "fixing", "awaiting-review", "passed", "failed", "unavailable") {
		return errors.New("unknown review lifecycle")
	}
	if record.Loop.Identity.OwnerID != "" && !exactReviewActor(record.Loop.Identity, value.Identity) {
		return errors.New("review and loop owners disagree")
	}
	if value.Status == "awaiting-review" {
		if value.ActiveDispatchID != "" || !value.CompletedAt.IsZero() {
			return errors.New("invalid pending re-review")
		}
	} else {
		index := dispatchIndex(record, value.ActiveDispatchID)
		if index < 0 {
			return errors.New("review points to missing dispatch")
		}
		dispatch := record.Dispatches[index]
		if dispatch.CycleID != value.ID || !exactReviewActor(value.Identity, dispatch.Identity) || dispatch.Round != value.ReviewRounds || dispatch.GoalSHA256 != value.GoalSHA256 || dispatch.Subject != bindingFor(value.Subject) {
			return errors.New("review/dispatch binding mismatch")
		}
		expectedRole := "code-reviewer"
		if value.Status == "fixing" || dispatch.Association == "fix-cycle" {
			expectedRole = "implementer"
		}
		if dispatch.Role != expectedRole {
			return errors.New("review dispatch role mismatch")
		}
		expectedStatus := map[string]string{"reviewing": "started", "needs-fix": "blocker", "fixing": "started", "passed": "passed", "failed": "blocker", "unavailable": "unavailable"}[value.Status]
		if value.Status == "failed" && dispatch.Role == "implementer" {
			expectedStatus = "failed"
		}
		if dispatch.Status != expectedStatus {
			return errors.New("review/dispatch lifecycle mismatch")
		}
		if oneOf(value.Status, "reviewing", "fixing") {
			if !value.CompletedAt.IsZero() {
				return errors.New("active review is terminal")
			}
		} else if value.CompletedAt != dispatch.CompletedAt {
			return errors.New("review completion time mismatch")
		}
	}
	index := dispatchIndex(record, value.LastReviewID)
	if index < 0 || record.Dispatches[index].Association != "review-cycle" || record.Dispatches[index].CycleID != value.ID {
		return errors.New("last reviewer is missing from current cycle")
	}
	return nil
}

func dispatchIndex(record Record, id string) int {
	for i, value := range record.Dispatches {
		if value.ID == id {
			return i
		}
	}
	return -1
}

func requireReviewOwner(record Record, actor Identity) error {
	if !validIdentity(actor, true) {
		return errors.New("review requires explicit session and owner")
	}
	if record.Loop.Identity.OwnerID != "" && !exactReviewActor(record.Loop.Identity, actor) {
		return errors.New("review belongs to a different loop identity; explicitly rebind the loop first")
	}
	if record.Review.Status != "idle" && !exactReviewActor(record.Review.Identity, actor) {
		return errors.New("review cycle belongs to another conversation")
	}
	return nil
}

func reviewChange(ctx context.Context, store *safeio.Store, actor Identity, expected uint64, operation string, now time.Time, change func(*Record) (Dispatch, error)) (Dispatch, uint64, error) {
	if err := requireControlProject(store); err != nil {
		return Dispatch{}, 0, err
	}
	release, err := lockControlMutation(ctx, store)
	if err != nil {
		return Dispatch{}, 0, err
	}
	defer release()
	var previous string
	record, err := loadWithDigest(ctx, store, &previous)
	if err != nil {
		return Dispatch{}, 0, err
	}
	if expected != 0 && expected != record.Revision {
		return Dispatch{}, 0, errors.New("control revision changed")
	}
	if err := requireReviewOwner(record, actor); err != nil {
		return Dispatch{}, 0, err
	}
	value, err := change(&record)
	if err != nil {
		return Dispatch{}, 0, err
	}
	committed, err := commit(ctx, store, record, previous, actor, operation, now, nil, value)
	if err != nil {
		if controlCommitted(err) {
			return value, committed.Revision, err
		}
		return Dispatch{}, 0, err
	}
	if operation == "review-result" && value.Status != "started" {
		activity, err := observeDispatch(ctx, store, committed, value)
		if err != nil {
			return value, committed.Revision, &observation.PostCommitError{Revision: committed.Revision, Outcome: activity, Cause: err}
		}
	}
	return value, committed.Revision, nil
}

type ReviewOptions struct {
	ProjectRoot string
	GitPath     string
	Kind        string
	Scopes      []string
	Trigger     string
	Resolution  Resolution
}

func newCycleDispatch(store *safeio.Store, record *Record, actor Identity, role, trigger, association, parent string, resolution Resolution, now time.Time) (Dispatch, error) {
	resolved, err := ValidateResolution(role, resolution)
	if err != nil {
		return Dispatch{}, err
	}
	if role == "implementer" && (!oneOf(resolved.Isolation, "hard", "inherited") || resolved.Mode == "unspecified") {
		return Dispatch{}, errors.New("repair requires a declared enforced or inherited role boundary")
	}
	trigger, err = safe(trigger, 120)
	if err != nil {
		return Dispatch{}, err
	}
	contract, _, err := roleContract(store, role)
	if err != nil {
		return Dispatch{}, err
	}
	if err := makeDispatchRoom(record); err != nil {
		return Dispatch{}, err
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Dispatch{}, err
	}
	value := Dispatch{ID: "dspg-" + hex.EncodeToString(nonce[:]), Role: role, Trigger: trigger, Identity: actor, GoalSHA256: record.Review.GoalSHA256, Status: "started", Association: association, ParentID: parent, Round: record.Review.ReviewRounds, CycleID: record.Review.ID, Subject: bindingFor(record.Review.Subject), Resolution: resolved, Contract: contract, Observation: defaultObservation(), StartedAt: now, FindingOutcome: "not-recorded", FixRegression: "not-recorded", VerificationStatus: "not-recorded", DeltaPaths: []string{}, ResolvedDebts: []DebtResolution{}}
	if value.CycleID == "" {
		value.CycleID = value.ID
		record.Review.ID = value.ID
	}
	record.Dispatches = append(record.Dispatches, value)
	return value, nil
}

// RebindReview creates a new reviewer attempt for a path-level delta outside
// an explicitly reviewed scope. The old pass remains historical, never copied.
func RebindReview(ctx context.Context, store *safeio.Store, actor Identity, expected uint64, projectRoot, gitPath, trigger string, now time.Time) (Dispatch, uint64, error) {
	return reviewChange(ctx, store, actor, expected, "review-rebind", now, func(record *Record) (Dispatch, error) {
		previous := record.Review
		if previous.Status != "passed" || !previous.Subject.ScopeBound || previous.ReviewRounds >= 3 {
			return Dispatch{}, errors.New("review rebind requires a passed scoped review with an available round")
		}
		index := dispatchIndex(*record, previous.ActiveDispatchID)
		if index < 0 {
			return Dispatch{}, errors.New("prior reviewer is missing")
		}
		old := record.Dispatches[index]
		if old.Status != "passed" || old.Association != "review-cycle" {
			return Dispatch{}, errors.New("prior reviewer is not a passed review")
		}
		if gitPath == "" {
			gitPath = previous.Subject.GitPath
		}
		current, err := source.CaptureReview(projectRoot, gitPath, previous.Subject.Kind, scopeInput(previous.Subject))
		if err != nil {
			return Dispatch{}, err
		}
		if current.ProjectSHA256 != store.Fingerprint() || current.GitPath != previous.Subject.GitPath {
			return Dispatch{}, errors.New("review repository changed")
		}
		if current.Fingerprint == previous.Subject.Fingerprint {
			return Dispatch{}, errors.New("review rebind is unnecessary; Git subject is unchanged")
		}
		if current.ScopeSHA256 != previous.Subject.ScopeSHA256 {
			return Dispatch{}, errors.New("review scope changed; start a new review for the changed scope")
		}
		delta := []string{}
		paths := map[string]bool{}
		for path := range current.Entries {
			paths[path] = true
		}
		for path := range previous.Subject.Entries {
			paths[path] = true
		}
		for path := range paths {
			if current.Entries[path] != previous.Subject.Entries[path] {
				delta = append(delta, path)
			}
		}
		sort.Strings(delta)
		if len(delta) == 0 || len(delta) > 2000 {
			return Dispatch{}, errors.New("rebind requires a bounded path-level delta; parent-only changes require a new review")
		}
		record.Review.Subject = current
		record.Review.ReviewRounds++
		record.Review.Status = "reviewing"
		record.Review.CompletedAt = time.Time{}
		value, err := newCycleDispatch(store, record, actor, "code-reviewer", trigger, "review-cycle", "", old.Resolution, now)
		if err != nil {
			return Dispatch{}, err
		}
		value.RebindFrom = old.ID
		value.DeltaPaths = delta
		record.Dispatches[len(record.Dispatches)-1] = value
		record.Review.ActiveDispatchID = value.ID
		record.Review.LastReviewID = value.ID
		return value, nil
	})
}

func StartReview(ctx context.Context, store *safeio.Store, actor Identity, expected uint64, options ReviewOptions, now time.Time) (Dispatch, uint64, error) {
	return reviewChange(ctx, store, actor, expected, "review-start", now, func(record *Record) (Dispatch, error) {
		if !oneOf(record.Review.Status, "idle", "awaiting-review") || record.Loop.SameBlockerCount >= 2 {
			return Dispatch{}, errors.New("review cannot start from this lifecycle; a stopped cycle requires explicit loop reset or context change")
		}
		if record.Review.ReviewRounds >= 3 {
			return Dispatch{}, errors.New("review limit is three rounds")
		}
		subject, err := source.SelectReview(options.ProjectRoot, options.GitPath, options.Kind, options.Trigger, options.Scopes)
		if err != nil {
			return Dispatch{}, err
		}
		if subject.ProjectSHA256 != store.Fingerprint() {
			return Dispatch{}, errors.New("review project does not match control root")
		}
		if record.Review.Status != "idle" && (subject.GitPath != record.Review.Subject.GitPath || subject.Kind != record.Review.Subject.Kind || subject.ScopeBound != record.Review.Subject.ScopeBound || string(mustJSON(subject.Scope)) != string(mustJSON(record.Review.Subject.Scope))) {
			return Dispatch{}, errors.New("re-review cannot change repository, kind or declared scope")
		}
		if record.Review.Status == "idle" {
			record.Review = defaultReview()
			record.Review.Identity = actor
			record.Review.GoalSHA256 = bytesDigest([]byte(record.Loop.Goal))
			record.Review.CriteriaSHA256 = criteriaDigest(record.Loop.ExitCriteria)
			record.Review.StartedAt = now
		}
		record.Review.Subject = subject
		record.Review.ReviewRounds++
		record.Review.Status = "reviewing"
		record.Review.CompletedAt = time.Time{}
		value, err := newCycleDispatch(store, record, actor, "code-reviewer", options.Trigger, "review-cycle", "", options.Resolution, now)
		if err != nil {
			return Dispatch{}, err
		}
		record.Review.ActiveDispatchID = value.ID
		record.Review.LastReviewID = value.ID
		return value, nil
	})
}

func StartFix(ctx context.Context, store *safeio.Store, actor Identity, id string, expected uint64, resolution Resolution, now time.Time) (Dispatch, uint64, error) {
	return reviewChange(ctx, store, actor, expected, "fix-start", now, func(record *Record) (Dispatch, error) {
		if record.Review.Status != "needs-fix" || record.Review.ActiveDispatchID != id || record.Review.LastReviewID != id || record.Review.FixRounds >= 2 || record.Review.ReviewRounds >= 3 || record.Loop.SameBlockerCount >= 2 {
			return Dispatch{}, errors.New("repair requires the current blocker and an available repair round")
		}
		record.Review.Status = "fixing"
		record.Review.FixRounds++
		record.Review.CompletedAt = time.Time{}
		value, err := newCycleDispatch(store, record, actor, "implementer", "review-fix", "fix-cycle", id, resolution, now)
		if err != nil {
			return Dispatch{}, err
		}
		record.Review.ActiveDispatchID = value.ID
		return value, nil
	})
}

func FinishReviewCycle(ctx context.Context, store *safeio.Store, actor Identity, id string, expected uint64, projectRoot, action string, options FinishOptions, now time.Time) (Dispatch, uint64, error) {
	text, hasReport, err := reportText(store, options)
	if err != nil {
		return Dispatch{}, 0, err
	}
	return reviewChange(ctx, store, actor, expected, "review-result", now, func(record *Record) (Dispatch, error) {
		index := dispatchIndex(*record, id)
		if index < 0 || record.Review.ActiveDispatchID != id {
			return Dispatch{}, errors.New("dispatch is not the active review/fix")
		}
		value := record.Dispatches[index]
		if !exactReviewActor(value.Identity, actor) || value.Status != "started" || now.Before(value.StartedAt) {
			return Dispatch{}, errors.New("dispatch owner, time or lifecycle mismatch")
		}
		if action == "unavailable" {
			options.Result = "unavailable"
			if options.Reason == "" {
				return Dispatch{}, errors.New("unavailable requires an explicit reason")
			}
		} else if action == "review-result" {
			if record.Review.Status != "reviewing" || value.Role != "code-reviewer" || !oneOf(options.Result, "passed", "blocker") {
				return Dispatch{}, errors.New("review result requires active reviewer and passed/blocker")
			}
			if options.Result == "blocker" && options.Reason == "" {
				return Dispatch{}, errors.New("blocker result requires a stable summary")
			}
			var current source.ReviewSubject
			var err error
			if record.Review.Subject.Kind == "unbound" {
				current, err = source.CaptureUnbound(projectRoot)
			} else {
				current, err = source.CaptureReview(projectRoot, record.Review.Subject.GitPath, record.Review.Subject.Kind, scopeInput(record.Review.Subject))
			}
			if err != nil {
				return Dispatch{}, err
			}
			if current.ProjectSHA256 != store.Fingerprint() || current.Fingerprint != value.Subject.Fingerprint {
				return Dispatch{}, errors.New("review subject changed; do not record a result for different Git objects")
			}
		} else if action == "fix-complete" {
			if record.Review.Status != "fixing" || value.Role != "implementer" || !oneOf(options.Result, "passed", "failed") {
				return Dispatch{}, errors.New("fix result requires the active implementer and passed/failed")
			}
		} else {
			return Dispatch{}, errors.New("unknown review completion action")
		}
		if options.Result == "unavailable" && value.Association == "review-cycle" {
			preview := value
			preview.Status = "unavailable"
			preview.CompletedAt = now
			if err := recordReviewDebt(record, preview); err != nil {
				return Dispatch{}, err
			}
		}
		value.ResolvedDebts, err = resolveReviewDebt(record, value, options, text, hasReport, now)
		if err != nil {
			return Dispatch{}, err
		}
		value, err = finishValue(store, value, options, text, hasReport, now)
		if err != nil {
			return Dispatch{}, err
		}
		record.Dispatches[index] = value
		if err := registerReport(record, value); err != nil {
			return Dispatch{}, err
		}
		record.Review.CompletedAt = now
		switch options.Result {
		case "unavailable":
			record.Review.Status = "unavailable"
		case "passed":
			if action == "fix-complete" {
				record.Review.Status = "awaiting-review"
				record.Review.ActiveDispatchID = ""
				record.Review.CompletedAt = time.Time{}
			} else {
				record.Review.Status = "passed"
				record.Loop.LastBlocker = ""
				record.Loop.SameBlockerCount = 0
			}
		case "failed":
			record.Review.Status = "failed"
		case "blocker":
			if record.Loop.LastBlocker == value.Reason {
				record.Loop.SameBlockerCount++
			} else {
				record.Loop.LastBlocker = value.Reason
				record.Loop.SameBlockerCount = 1
			}
			record.Review.Status = "needs-fix"
			if record.Review.ReviewRounds >= 3 || record.Loop.SameBlockerCount >= 2 {
				record.Review.Status = "failed"
			}
		}
		return value, nil
	})
}

func scopeInput(subject source.ReviewSubject) []string {
	if !subject.ScopeBound {
		return nil
	}
	return subject.Scope
}

// Context changes invalidate the cycle, but retain its dispatch/report history.
func invalidateReview(record *Record, now time.Time) error {
	if index := dispatchIndex(*record, record.Review.ActiveDispatchID); index >= 0 && record.Dispatches[index].Status == "started" {
		record.Dispatches[index].Status = "unavailable"
		record.Dispatches[index].Reason = "loop context changed; start a new review"
		record.Dispatches[index].CompletedAt = now
		if record.Dispatches[index].Association == "review-cycle" {
			if err := recordReviewDebt(record, record.Dispatches[index]); err != nil {
				return err
			}
		}
	}
	record.Review = defaultReview()
	return nil
}

func ReviewStatus(ctx context.Context, store *safeio.Store, actor Identity, all bool) (ReviewCycle, error) {
	if !validIdentity(actor, false) {
		return ReviewCycle{}, errors.New("invalid review query identity")
	}
	record, err := loadControlQuery(ctx, store, nil, nil)
	if err != nil {
		return ReviewCycle{}, err
	}
	if all || exactReviewActor(record.Review.Identity, actor) {
		return record.Review, nil
	}
	return defaultReview(), nil
}
