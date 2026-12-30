package environmentstatus

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/hookmetrics"
	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/repositoryunits"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func emptySnapshot(status string) Snapshot {
	return Snapshot{Status: status, Counts: map[string]int{}, Recent: []Activity{}, Problems: []string{}}
}
func projectSnapshots(ctx context.Context, report *Report, options Options) {
	report.Alignment = emptySnapshot("not-configured")
	report.Delegation = emptySnapshot("not-configured")
	report.Activity = emptySnapshot("not-observed")
	report.LocalEnvironment = emptySnapshot("not-configured")
	report.RepositoryUnits = emptySnapshot("not-inspected")
	report.CommitHook = CommitHookSnapshot{Snapshot: emptySnapshot("not-inspected"), Decision: "pending", DecisionSource: "missing", Hooks: []CommitHookFile{}}
	report.HookTiming = hookmetrics.Snapshot{Format: hookmetrics.Format, Status: "not-observed", WindowDays: 90, Summary: []hookmetrics.Group{}, Limitations: []string{"native-timing-only; not host-queue/model-latency"}}
	store, err := safeio.Open(options.Root)
	if err != nil {
		return
	}
	defer store.Close()
	if _, err := store.EntryKind(".tenetora"); err != nil {
		return
	}
	aligned, err := alignment.Inspect(ctx, store, options.Now)
	if err != nil {
		report.Alignment.Status = "invalid"
		addFinding(report, "alignment-state-invalid", "attention", "all", "project", "Native alignment metadata is invalid or unavailable.", []string{"alignment=invalid"}, true)
	} else if aligned.Initialized {
		report.Alignment.Status = "ready"
		if aligned.CurrentPresent {
			report.Alignment.Counts["current_handoff"] = 1
		}
	}
	timing, timingErr := hookmetrics.Read(ctx, store, 90, options.Now)
	if timingErr != nil {
		report.HookTiming.Status = "invalid"
		addFinding(report, "hook-timing-invalid", "attention", "all", "project", "Native Hook timing data is invalid or unavailable.", []string{"hook-timing=invalid"}, true)
	} else {
		report.HookTiming = timing
		if timing.OverSoftBudget > 0 {
			addFinding(report, "hook-timing-budget-exceeded", "attention", "all", "project", "Recorded Hook timing exceeded its declared soft budget.", []string{"hook-timing=over-soft-budget"}, true)
		}
	}
	actor := options.Identity
	if actor.OwnerID == "" {
		actor = control.Identity{SessionID: "status-observer", OwnerID: "status-observer", ConversationID: "status-observer", Tool: "generic"}
	}
	view, err := control.Read(ctx, store, actor, options.Now)
	if err != nil {
		report.Delegation.Status = "invalid"
		addFinding(report, "delegation-state-invalid", "attention", "all", "project", "Native loop or delegation metadata is invalid.", []string{"delegation=invalid"}, true)
	} else {
		report.Delegation.Status = view.Status
		if view.Status == "conflict" && options.Identity.OwnerID == "" {
			report.Delegation.Status = "active-other-session"
		}
		report.Delegation.Counts["revision"] = int(view.Revision)
		if view.Review != nil {
			report.Delegation.Counts["review_round"] = view.Review.ReviewRounds
		}
		if view.StopRequired {
			addFinding(report, "loop-stop-required", "attention", "all", "project", "The current bounded loop has reached its repeated-blocker stop condition.", []string{"loop=stop-required"}, true)
		}
	}
	journal, err := history.Read(ctx, store)
	if err != nil {
		report.Activity.Status = "invalid"
		addFinding(report, "governance-activity-invalid", "attention", "all", "project", "Native activity could not be authenticated.", []string{"activity=invalid"}, true)
	} else {
		report.Activity.Status = journal.Status
		bounded := journal.Events
		if len(bounded) > 50 {
			bounded = bounded[len(bounded)-50:]
		}
		report.Activity.Counts["events_considered"] = len(bounded)
		for _, event := range bounded {
			var data map[string]json.RawMessage
			_ = json.Unmarshal(event.Body.Data, &data)
			action, status := "", ""
			_ = json.Unmarshal(data["action"], &action)
			_ = json.Unmarshal(data["status"], &status)
			report.Activity.Counts[event.Body.Kind]++
			report.Activity.Recent = append(report.Activity.Recent, Activity{Type: event.Body.Kind, Action: safeMetadata(action), Status: safeMetadata(status), Timestamp: event.Body.Timestamp.UTC().Format(time.RFC3339)})
		}
		if len(report.Activity.Recent) > 5 {
			report.Activity.Recent = report.Activity.Recent[len(report.Activity.Recent)-5:]
		}
	}
	local, err := localenv.ReadSnapshot(store)
	if err != nil {
		report.LocalEnvironment.Status = "invalid"
		addFinding(report, "local-environment-invalid", "attention", "all", "project", "Local environment path registrations are invalid.", []string{"local-environment=invalid"}, true)
	} else {
		report.LocalEnvironment.Status = "ready"
		report.LocalEnvironment.Counts["registered"] = len(local.Paths)
		for _, path := range local.Paths {
			if _, err := store.EntryKind(path); errors.Is(err, fs.ErrNotExist) {
				report.LocalEnvironment.Counts["missing"]++
			} else if err != nil {
				report.LocalEnvironment.Counts["unsafe"]++
			}
		}
		if report.LocalEnvironment.Counts["missing"] > 0 {
			addFinding(report, "registered-local-environment-missing", "attention", "all", "project", "One or more registered local environment paths are missing.", []string{"registered-paths=missing"}, true)
		}
	}
	if _, err := os.Lstat(filepath.Join(options.Root, ".git")); err == nil {
		if git := executable("git", options.Environment); git != "" {
			inspected, err := repositoryunits.Inspect(ctx, options.Root, git)
			if err != nil {
				report.RepositoryUnits.Status = "unavailable"
			} else {
				report.RepositoryUnits.Status = inspected.Status
				report.RepositoryUnits.Counts["units"] = len(inspected.Units)
				report.RepositoryUnits.Problems = append([]string{}, inspected.Problems...)
			}
		}
	}
	collectCommitHooks(ctx, report, options)
}
