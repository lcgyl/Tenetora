package claim

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/verificationplan"
)

func pathInPlanScope(path string, scopes []string) bool {
	if len(scopes) == 0 {
		return true
	}
	for _, scope := range scopes {
		if path == scope || strings.HasPrefix(path, scope+"/") || strings.HasPrefix(scope, path+"/") {
			return true
		}
	}
	return false
}
func planImpact(path string, facts planFacts, subject *source.GuardSubject) bool {
	before, current := facts.Before.Entries[path], facts.Current.Entries[path]
	impact := verificationplan.VerificationImpact(path) || before.Kind == "symlink" || before.Kind == "submodule" || current.Kind == "symlink" || current.Kind == "submodule" || before.Mode&0o100 != 0 || current.Mode&0o100 != 0
	if subject != nil {
		old, new := subject.PreviousObjects[path], subject.Objects[path]
		impact = impact || verificationplan.GitImpact(path, old.Kind, old.Mode, new.Kind, new.Mode)
	}
	return impact
}

// BuildVerificationPlan sits beside the private claim readers so every query
// shares their authority contracts. verificationplan holds the pure category/
// result/recommendation model; no second proof implementation exists in CLI.
func BuildVerificationPlan(ctx context.Context, root string, request verificationplan.Request) (verificationplan.Plan, error) {
	return buildVerificationPlan(ctx, root, request, nil)
}

func buildVerificationPlan(ctx context.Context, root string, request verificationplan.Request, beforeFinal func() error) (verificationplan.Plan, error) {
	return verificationPlan(ctx, root, request, nil, beforeFinal)
}

// BuildGuardVerificationPlan uses the staged content already captured by the
// guard in this invocation. It still authenticates the evidence and checks the
// live subject before returning advice.
func BuildGuardVerificationPlan(ctx context.Context, root, gitPath string, subject source.GuardSubject) (verificationplan.Plan, error) {
	return verificationPlan(ctx, root, verificationplan.Request{GitPath: gitPath, Staged: true, Subject: subject.Operation}, &subject, nil)
}

func verificationPlan(ctx context.Context, root string, request verificationplan.Request, gitSubject *source.GuardSubject, beforeFinal func() error) (verificationplan.Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	value := verificationplan.Plan{Format: "tenetora-go-verification-plan-v1", Status: "pass", Code: "verification-rerun", Decision: "rerun", Mode: "worktree", Scope: []string{}, Changed: []string{}, InScope: []string{}, External: []string{}, After: []string{}, Categories: map[string]string{}, Impact: []string{}, NonImpact: []string{}, Reuse: verificationplan.ReuseSummary{RecordIDs: []string{}, PathClaims: []verificationplan.PathReuse{}, Freshness: "unavailable", Reason: "no-passed-claim", Known: false}, Checks: []verificationplan.RequiredCheck{}, Limitations: []string{"advisory-query-no-execution-or-operation-authority", "record-id-is-not-a-fresh-proof", "strict-guard-still-compares-complete-observed-scope"}}
	scope, err := source.NormalizeContentScope(request.Scope)
	if err != nil {
		value.Status = "error"
		return value, err
	}
	value.Scope = scope
	var worktree source.PlanningWorktree
	targetRoot := root
	if request.Staged {
		if len(scope) != 0 {
			value.Status = "error"
			return value, errors.New("staged plan scope is selected by actual staged paths")
		}
		operation := request.Subject
		if operation == "" {
			operation = "commit"
		}
		if gitSubject == nil {
			subject, err := source.CapturePlanningGitSubject(ctx, root, request.GitPath, operation)
			if err != nil {
				value.Status = "error"
				return value, err
			}
			gitSubject = &subject
		}
		targetRoot = gitSubject.Root
		value.Mode = "index"
		if operation == "push" {
			value.Mode = "head"
		}
		value.Project, value.Target, value.Subject = gitSubject.ProjectSHA256, gitSubject.TargetSHA256, gitSubject.Review.Fingerprint
		value.Changed = append(value.Changed, gitSubject.Paths...)
	} else {
		worktree, err = source.CapturePlanningWorktree(ctx, root, request.GitPath)
		if err != nil {
			value.Status = "error"
			return value, err
		}
		targetRoot = worktree.Root
		value.Project, value.Target, value.Subject = worktree.ProjectSHA256, worktree.TargetSHA256, worktree.SubjectSHA256
		value.Changed = append(value.Changed, worktree.Changed...)
	}
	for _, path := range value.Changed {
		if pathInPlanScope(path, scope) {
			value.InScope = append(value.InScope, path)
		} else {
			value.External = append(value.External, path)
		}
	}
	store, canonical, err := open(root)
	if err != nil {
		value.Status = "error"
		return value, err
	}
	defer store.Close()
	journal, readErr := history.ReadRetained(ctx, store)
	evidenceProblem := ""
	if readErr != nil {
		evidenceProblem = "verification-history-invalid"
	}
	values := []Body{}
	hasRoot, hasScoped := false, false
	if evidenceProblem == "" {
		var claimErr error
		values, hasRoot, hasScoped, claimErr = planningClaims(ctx, store, journal)
		if claimErr != nil {
			evidenceProblem = "verification-claim-history-invalid"
		}
	}
	if value.Target != value.Project {
		evidenceProblem = "verification-target-scope-unavailable"
	}
	var release func() error
	if len(values) > 0 && evidenceProblem == "" {
		release, err = store.LockExisting(ctx, lockPath)
		if err != nil {
			evidenceProblem = "verification-claim-lock-unavailable"
		} else {
			defer release()
		}
	}
	factsCache := map[string]planFacts{}
	errorsCache := map[string]string{}
	load := func(body *Body) (planFacts, string) {
		if evidenceProblem != "" {
			return planFacts{}, evidenceProblem
		}
		if body == nil {
			return planFacts{}, "no-passed-claim"
		}
		if cached, ok := factsCache[body.ID]; ok {
			return cached, errorsCache[body.ID]
		}
		facts, err := authenticatePlanFacts(ctx, store, canonical, *body, journal, time.Now().UTC())
		reason := ""
		if err != nil {
			reason = "verification-claim-invalid-or-superseded"
		} else if !facts.Known {
			reason = facts.Reason
		}
		factsCache[body.ID] = facts
		errorsCache[body.ID] = reason
		return facts, reason
	}
	pathRows := []verificationplan.PathReuse{}
	afterSet, ids := map[string]bool{}, map[string]bool{}
	if request.Staged {
		pathsByClaim := map[string][]string{}
		bodiesByPath := map[string]*Body{}
		for _, path := range value.InScope {
			body := latestPlanningClaim(values, []string{path})
			bodiesByPath[path] = body
			_, problem := load(body)
			if problem == "" {
				pathsByClaim[body.ID] = append(pathsByClaim[body.ID], path)
			}
		}
		for id, paths := range pathsByClaim {
			facts := factsCache[id]
			mismatched, matchErr := source.MatchGuardContentWithChildren(ctx, canonical, *gitSubject, facts.Before, paths)
			if matchErr != nil {
				mismatched = paths
			}
			for _, path := range mismatched {
				afterSet[path] = true
			}
		}
		for _, path := range value.InScope {
			row := verificationplan.PathReuse{Path: path, Decision: "rerun", Reason: evidenceProblem, Freshness: "unavailable"}
			body := bodiesByPath[path]
			facts, problem := load(body)
			impact := planImpact(path, facts, gitSubject)
			if evidenceProblem != "" {
				problem = evidenceProblem
			}
			if body != nil {
				row.RecordID = body.ID
			}
			if problem == "" {
				_, worktreeChanged := slices.BinarySearch(facts.Changed, path)
				changed := afterSet[path] || worktreeChanged
				row.Freshness = "fresh-selected-paths"
				row.Decision = "reuse"
				row.Reason = "selected-content-unchanged"
				if changed {
					afterSet[path] = true
					row.Freshness = "stale"
					row.Decision = "rerun"
					row.Reason = "selected-content-changed"
					if !impact {
						row.Decision = "targeted"
					}
				}
				ids[body.ID] = true
			} else {
				row.Reason = problem
				if problem == "no-passed-claim" && !impact {
					row.Decision = "targeted"
				}
			}
			row.Eligible = row.Decision != "rerun"
			pathRows = append(pathRows, row)
			value.Categories[path] = verificationplan.Classify(path)
			if row.Decision == "rerun" {
				value.Impact = append(value.Impact, path)
			} else if row.Decision == "targeted" {
				value.NonImpact = append(value.NonImpact, path)
			}
		}
	} else {
		body := latestPlanningClaim(values, scope)
		facts, problem := load(body)
		if evidenceProblem != "" {
			problem = evidenceProblem
		}
		value.Reuse.Reason = problem
		value.Reuse.Known = facts.Known
		value.Reuse.Freshness = "unavailable"
		if problem == "" {
			value.Reuse.Eligible = true
			value.Reuse.Freshness = "fresh"
			value.Reuse.Reason = facts.Reason
			ids[body.ID] = true
			for _, path := range facts.Changed {
				if !pathInPlanScope(path, scope) {
					continue
				}
				afterSet[path] = true
				if planImpact(path, facts, nil) {
					value.Reuse.Eligible = false
					value.Reuse.Freshness = "stale"
				} else if value.Reuse.Freshness != "stale" {
					value.Reuse.Freshness = "stale-but-non-impacting-change"
				}
			}
		}
		pending := append([]string{}, value.InScope...)
		if facts.Known && problem == "" {
			pending = []string{}
			for _, path := range value.InScope {
				if afterSet[path] {
					pending = append(pending, path)
				}
			}
		}
		for _, path := range pending {
			value.Categories[path] = verificationplan.Classify(path)
			actual := facts
			actual.Current = worktree.Current
			if planImpact(path, actual, &source.GuardSubject{PreviousObjects: worktree.PreviousObjects}) {
				value.Impact = append(value.Impact, path)
			} else {
				value.NonImpact = append(value.NonImpact, path)
			}
		}
		if len(value.Impact) > 0 {
			value.Decision = "rerun"
		} else if evidenceProblem != "" || problem != "" && problem != "no-passed-claim" {
			value.Decision = "rerun"
		} else if len(value.InScope) == 0 && len(scope) == 0 && hasScoped && !hasRoot {
			value.Decision = "rerun"
			value.Reuse.Reason = "scoped-claims-do-not-cover-whole-project"
		} else if len(value.InScope) == 0 || value.Reuse.Eligible && len(pending) == 0 {
			value.Decision = "reuse"
		} else if len(value.NonImpact) > 0 {
			value.Decision = "targeted"
		} else {
			value.Decision = "rerun"
		}
	}
	if request.Staged {
		value.Decision = "reuse"
		for _, row := range pathRows {
			if row.Decision == "rerun" {
				value.Decision = "rerun"
				break
			}
			if row.Decision == "targeted" {
				value.Decision = "targeted"
			}
		}
		if len(pathRows) == 0 {
			if evidenceProblem != "" || len(scope) == 0 && hasScoped && !hasRoot {
				value.Decision = "rerun"
			} else {
				value.Decision = "reuse"
			}
		}
		value.Reuse.Eligible = len(ids) > 0 && value.Decision != "rerun"
		value.Reuse.PathClaims = pathRows
		value.Reuse.Known = evidenceProblem == "" && len(pathRows) > 0
		value.Reuse.Freshness, value.Reuse.Reason = "not-applicable", "no-selected-paths"
		if len(pathRows) > 0 {
			value.Reuse.Freshness, value.Reuse.Reason = "fresh-selected-paths", "selected-content-unchanged"
			for _, row := range pathRows {
				if row.Freshness == "unavailable" {
					value.Reuse.Known = false
				}
				if row.Decision == "rerun" {
					value.Reuse.Freshness, value.Reuse.Reason = row.Freshness, row.Reason
					break
				}
				if row.Decision == "targeted" {
					value.Reuse.Freshness, value.Reuse.Reason = row.Freshness, "selected-metadata-checks-required"
				}
			}
		}
	}
	for path := range afterSet {
		value.After = append(value.After, path)
	}
	sort.Strings(value.After)
	for id := range ids {
		value.Reuse.RecordIDs = append(value.Reuse.RecordIDs, id)
	}
	sort.Strings(value.Reuse.RecordIDs)
	value.Checks = verificationplan.RequiredChecks(targetRoot, value.NonImpact, value.Impact, value.Mode)
	if value.Decision == "rerun" && len(value.Impact) == 0 {
		value.Checks = append(value.Checks, verificationplan.RequiredCheck{Kind: "rerun", Paths: value.InScope, Argv: []string{}, Reason: "verification-evidence-unavailable-run-covering-project-checks"})
	}
	value.Code = "verification-" + value.Decision
	if beforeFinal != nil {
		if err := beforeFinal(); err != nil {
			return value, err
		}
	}
	// Re-read selected artifacts and scoped content after recommendation I/O.
	// This is advisory authentication only; no fresh proof is returned.
	for id, facts := range factsCache {
		if errorsCache[id] != "" {
			continue
		}
		last, authErr := authenticatePlanFacts(ctx, store, canonical, facts.Body, journal, time.Now().UTC())
		if authErr != nil || !last.Known || last.Current.Fingerprint != facts.Current.Fingerprint {
			value.Status = "error"
			return value, errors.New("verification evidence changed during plan")
		}
	}
	if request.Staged {
		if err := source.ConfirmPlanningGitSubject(ctx, root, request.GitPath, *gitSubject); err != nil {
			value.Status = "error"
			return value, errors.New("staged plan subject changed during query")
		}
	} else {
		last, err := source.CapturePlanningWorktree(ctx, root, request.GitPath)
		if err != nil || last.SubjectSHA256 != worktree.SubjectSHA256 {
			value.Status = "error"
			return value, errors.New("worktree plan subject changed during query")
		}
	}
	// Source inspection precedes the terminal log and history fences.
	for id, facts := range factsCache {
		if errorsCache[id] == "" {
			if err := validateSelectedExecutionLogs(ctx, store, facts.Body); err != nil {
				value.Status = "error"
				return value, err
			}
		}
	}
	final, err := history.ReadRetained(ctx, store)
	if err != nil || GitHistoryFingerprint(final) != GitHistoryFingerprint(journal) {
		value.Status = "error"
		return value, errors.New("verification history changed during plan")
	}
	value.Fence = GitHistoryFingerprint(final)
	return value, ctx.Err()
}

// ValidatePlanFence authenticates a read-only advisory history observation. A
// project with no Go evidence can have an empty journal and no state marker;
// unlike ValidateGitFence this never represents covering claim authority.
func ValidatePlanFence(ctx context.Context, root, fence string, records ...string) error {
	return validatePlanArtifacts(ctx, root, fence, records, false)
}

// ValidateGitArtifacts repeats selected artifact, authority and source checks
// after the final Git inventory read. It returns no proof and cannot upgrade
// a declaration or narrow a completion record.
func ValidateGitArtifacts(ctx context.Context, root, fence string, records []string) error {
	return validatePlanArtifacts(ctx, root, fence, records, true)
}

func validatePlanArtifacts(ctx context.Context, root, fence string, records []string, fresh bool) error {
	if !digest.MatchString(fence) || len(records) > 10000 {
		return errors.New("planning history fence or record count is invalid")
	}
	store, canonical, err := open(root)
	if err != nil {
		return err
	}
	defer store.Close()
	if len(records) > 0 {
		release, err := store.LockExisting(ctx, lockPath)
		if err != nil {
			return err
		}
		defer release()
	}
	journal, err := history.ReadRetained(ctx, store)
	if err != nil {
		return err
	}
	if GitHistoryFingerprint(journal) != fence {
		return errors.New("planning evidence changed during final inspection")
	}
	selected := []Body{}
	seen := map[string]bool{}
	for _, id := range records {
		if seen[id] {
			return errors.New("duplicate terminal evidence record")
		}
		seen[id] = true
		body, _, err := readRecord(store, id)
		if err != nil {
			return err
		}
		facts, err := authenticatePlanFacts(ctx, store, canonical, body, journal, time.Now().UTC())
		if err != nil || !facts.Known || fresh && !facts.Fresh {
			return errors.New("selected evidence is unavailable or changed at terminal boundary")
		}
		selected = append(selected, body)
	}
	// All source/authority reads precede the final artifact and history fence.
	for _, body := range selected {
		if err := validateSelectedExecutionLogs(ctx, store, body); err != nil {
			return err
		}
	}
	last, err := history.ReadRetained(ctx, store)
	if err != nil {
		return err
	}
	if GitHistoryFingerprint(last) != fence {
		return errors.New("verification evidence changed during terminal artifact inspection")
	}
	return ctx.Err()
}
