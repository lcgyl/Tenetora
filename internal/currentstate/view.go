package currentstate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/feature"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const Format = "tenetora-go-current-state-v1"
const Path = stateformat.Directory + "/current-state.json"
const evidencePointer = ".tenetora/state/current-evidence.json"

type Check struct {
	Status   string   `json:"status"`
	Code     string   `json:"code"`
	Message  string   `json:"message"`
	Path     string   `json:"path,omitempty"`
	Changes  []string `json:"changed_fields,omitempty"`
	Problems []string `json:"problems,omitempty"`
}

type Trail struct {
	Source  string `json:"source"`
	Events  int    `json:"events"`
	Invalid bool   `json:"invalid"`
}

type View struct {
	Format                 string                 `json:"format"`
	Version                int                    `json:"version"`
	Authority              string                 `json:"authority"`
	AuthorizationEligible  bool                   `json:"authorization_eligible"`
	LegacyExecutionIgnored bool                   `json:"legacy_execution_ignored"`
	Goal                   *string                `json:"goal"`
	GoalFingerprint        *string                `json:"goal_fingerprint"`
	Phase                  string                 `json:"phase"`
	Verification           claim.StateSummary     `json:"verification"`
	Trail                  Trail                  `json:"trail"`
	Evidence               *string                `json:"evidence"`
	Features               []feature.StateSummary `json:"features"`
	SourceFingerprints     map[string]string      `json:"source_fingerprints"`
	SourceProblems         []string               `json:"source_problems"`
	NextStep               *string                `json:"next_step"`
	UpdatedAt              time.Time              `json:"updated_at"`
}

func hash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func projectionSHA(value any) string {
	raw, _ := json.Marshal(value)
	return hash(raw)
}

func text(value string) *string {
	if value == "" {
		return nil
	}
	safe := inputguard.RedactData(value)
	return &safe
}

func build(ctx context.Context, store *safeio.Store, actor control.Identity, now time.Time) View {
	view := View{Format: Format, Version: 1, Authority: "derived diagnostic view", Phase: "planning",
		Verification: claim.StateSummary{Status: "none"}, Trail: Trail{Source: "missing"}, UpdatedAt: now,
		Features: []feature.StateSummary{}, SourceProblems: []string{}, SourceFingerprints: map[string]string{}}
	problem := func(code string) { view.SourceProblems = append(view.SourceProblems, code) }
	if marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes); err == nil {
		if stateformat.Validate(marker, store) != nil {
			problem("native-state-marker-invalid")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		problem("native-state-marker-invalid")
	}
	for _, file := range []string{"current.json", "loop-state.json", "current-alignment.json", "features.json", "governance-trail.json"} {
		if _, err := store.EntryKind(".tenetora/state/" + file); !errors.Is(err, fs.ErrNotExist) {
			view.LegacyExecutionIgnored = true
			break
		}
	}
	loop, loopDigest, err := control.ReadWithInputSHA(ctx, store, actor, now)
	view.SourceFingerprints[control.Path] = loopDigest
	if err != nil {
		problem("loop-state-invalid")
	} else if loop.Status == "conflict" || loop.SessionRebindRequired {
		problem("active-goal-conflict")
	}

	selected, alignedSHA, err := selectAlignment(ctx, store, actor, loop.Loop, now)
	view.SourceFingerprints[alignment.Directory] = alignedSHA
	if err != nil {
		problem("alignment-state-invalid-or-conflicting")
	}
	if selected.ID != "" {
		view.Goal, view.GoalFingerprint = text(selected.Goal), text(selected.GoalFingerprint)
		if alignment.EffectiveLifecycle(selected, now) == "completed" {
			view.Phase = "done"
		} else if selected.Status == "blocked" {
			view.Phase = "blocked"
		}
	}
	if active := loop.Loop; active != nil && !loop.SessionRebindRequired {
		match := selected.ID == "" || active.Alignment.ID != "" && active.Alignment.ID == selected.ID && active.Alignment.GoalFingerprint == selected.GoalFingerprint ||
			active.Alignment.ID == "" && active.Goal == selected.Goal
		if !match && (active.Status == "active" || active.Status == "blocked") {
			problem("active-goal-conflict")
		}
		if match && active.Status != "idle" {
			if view.Goal == nil {
				view.Goal = text(active.Goal)
			}
			view.NextStep = text(active.NextPrompt)
			switch active.Status {
			case "active":
				if view.Phase != "done" {
					view.Phase = "implementing"
				}
			case "done", "blocked":
				view.Phase = active.Status
			}
		}
	}

	journal, err := history.ReadRetained(ctx, store)
	if err != nil {
		view.Trail.Invalid = true
		problem("trail-invalid-or-divergent")
	} else if journal.Status != "missing" {
		view.Trail = Trail{Source: "native-journal", Events: journal.Retained}
		view.SourceFingerprints[history.Directory] = projectionSHA(journal.Events)
		view.Verification, err = claim.LatestStateSummary(ctx, store, journal, actor.OwnerID, selected.ID, now)
		if err != nil || view.Verification.Reason != "" {
			problem("verification-evidence-invalid")
		}
		if view.Phase == "planning" && view.Verification.Status != "none" {
			view.Phase = "verifying"
		}
	}
	if features, digest, err := feature.ReadStateSummary(ctx, store); err == nil {
		view.Features = features
		view.SourceFingerprints[feature.Path] = digest
	} else {
		problem("features-invalid")
	}
	evidence, fingerprint, problems := readEvidence(store)
	view.Evidence = text(evidence)
	view.SourceFingerprints[evidencePointer] = fingerprint
	view.SourceProblems = append(view.SourceProblems, problems...)
	sort.Strings(view.SourceProblems)
	view.SourceProblems = slices.Compact(view.SourceProblems)
	if len(view.SourceProblems) > 0 || view.Verification.Status != "none" && view.Verification.Status != "passed" {
		view.Phase = "blocked"
	}
	return view
}

func selectAlignment(ctx context.Context, store *safeio.Store, actor control.Identity, loop *control.Loop, now time.Time) (alignment.Session, string, error) {
	if _, err := alignment.Inspect(ctx, store, now); err != nil {
		return alignment.Session{}, "", err
	}
	summaries, err := alignment.List(ctx, store, now)
	if err != nil {
		return alignment.Session{}, "", err
	}
	fingerprint := projectionSHA(summaries)
	var selected alignment.Session
	for _, summary := range summaries {
		if loop != nil && loop.Alignment.ID != "" && summary.ID == loop.Alignment.ID {
			value, err := alignment.Load(ctx, store, summary.ID)
			if err != nil || value.Identity.OwnerID != actor.OwnerID || value.GoalFingerprint != loop.Alignment.GoalFingerprint {
				return alignment.Session{}, fingerprint, errors.New("loop alignment source changed")
			}
			return value, fingerprint, nil
		}
	}
	if loop != nil && loop.Alignment.ID != "" {
		return alignment.Session{}, fingerprint, errors.New("loop alignment is missing")
	}
	for _, summary := range summaries {
		if summary.LifecycleStatus != "open" && !slices.Contains(
			[]string{"active", "checkpoint", "paused", "blocked", "awaiting-confirmation"}, summary.Status,
		) {
			continue
		}
		if actor.OwnerID == "" || summary.OwnerID != actor.OwnerID {
			continue
		}
		value, err := alignment.Load(ctx, store, summary.ID)
		if err != nil {
			return alignment.Session{}, fingerprint, err
		}
		if value.Identity.OwnerID != actor.OwnerID || (actor.ConversationID != "" && value.Identity.ConversationID != actor.ConversationID) {
			continue
		}
		if selected.ID != "" {
			return alignment.Session{}, fingerprint, errors.New("multiple current native alignment sessions")
		}
		selected = value
	}
	return selected, fingerprint, nil
}

func readEvidence(store *safeio.Store) (string, string, []string) {
	raw, err := store.ReadFile(evidencePointer, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", nil
	}
	var pointer map[string]json.RawMessage
	if err != nil || strictjson.Decode(raw, &pointer) != nil || pointer == nil {
		return "", "", []string{"current-evidence-invalid"}
	}
	var current map[string]json.RawMessage
	if encoded, ok := pointer["current"]; ok && !bytes.Equal(encoded, []byte("null")) {
		if strictjson.Decode(encoded, &current) != nil || current == nil {
			return "", hash(raw), []string{"current-evidence-invalid"}
		}
	}
	var evidence string
	var problems []string
	for _, field := range []string{"evidence", "report"} {
		encoded, ok := current[field]
		if !ok || bytes.Equal(encoded, []byte("null")) {
			continue
		}
		var relative string
		if json.Unmarshal(encoded, &relative) != nil {
			problems = append(problems, field+"-pointer-missing-or-unsafe")
			continue
		}
		if relative == "" {
			continue
		}
		if path.Clean(relative) != relative || path.IsAbs(relative) || strings.ContainsAny(relative, "\\:") || relative == ".." || strings.HasPrefix(relative, "../") || inputguard.RedactData(relative) != relative {
			problems = append(problems, field+"-pointer-missing-or-unsafe")
			continue
		}
		mode, err := store.EntryKind(relative)
		if err != nil || !mode.IsRegular() {
			problems = append(problems, field+"-pointer-missing-or-unsafe")
			continue
		}
		if field == "evidence" {
			evidence = relative
		}
	}
	return evidence, hash(raw), problems
}

func comparable(value View) map[string]any {
	raw, _ := json.Marshal(value)
	var fields map[string]any
	_ = strictjson.Decode(raw, &fields)
	delete(fields, "updated_at")
	return fields
}

func consistency(expected View, raw []byte, readErr error) Check {
	if len(expected.SourceProblems) != 0 {
		return Check{Status: "invalid", Code: "current-state-source-conflict", Message: "Current state sources require review.", Problems: expected.SourceProblems}
	}
	if errors.Is(readErr, fs.ErrNotExist) {
		return Check{Status: "missing", Code: "current-state-missing", Message: "Derived current state has not been rebuilt.", Path: Path}
	}
	var actual map[string]any
	if readErr != nil || strictjson.Decode(raw, &actual) != nil || actual == nil {
		return Check{Status: "invalid", Code: "current-state-invalid", Message: "Derived current state cannot be read.", Path: Path}
	}
	delete(actual, "updated_at")
	want := comparable(expected)
	keys := map[string]bool{}
	for key := range want {
		keys[key] = true
	}
	for key := range actual {
		keys[key] = true
	}
	var changed []string
	for key := range keys {
		before, existsBefore := actual[key]
		after, existsAfter := want[key]
		if existsBefore != existsAfter || !reflect.DeepEqual(before, after) {
			changed = append(changed, key)
		}
	}
	sort.Strings(changed)
	if len(changed) > 0 {
		return Check{Status: "stale", Code: "current-state-stale", Message: "Derived current state is stale. Run tenetora state rebuild.", Changes: changed}
	}
	return Check{Status: "pass", Code: "current-state-consistent", Message: "Derived current state matches its sources."}
}

// Observe reads a fresh native view and checks a previously saved projection.
func Observe(ctx context.Context, store *safeio.Store, actor control.Identity, now time.Time) (View, Check) {
	view := build(ctx, store, actor, now)
	raw, err := store.ReadFile(Path, strictjson.MaxBytes)
	return view, consistency(view, raw, err)
}

func Rebuild(ctx context.Context, store *safeio.Store, actor control.Identity, now time.Time) (view View, check Check, returned error) {
	view = build(ctx, store, actor, now)
	check = consistency(view, nil, fs.ErrNotExist)
	if len(view.SourceProblems) > 0 {
		return view, check, nil
	}
	if err := stateformat.Ensure(store); err != nil {
		return view, check, err
	}
	raw, input, err := store.SelectInput(ctx, Path, strictjson.MaxBytes, safeio.InputPrivateState)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return view, check, err
	}
	if input != nil {
		defer func() { returned = errors.Join(returned, input.Close()) }()
	}
	check = consistency(view, raw, err)
	if check.Status == "pass" {
		return view, check, ctx.Err()
	}
	payload, err := json.Marshal(view)
	if err != nil {
		return view, check, err
	}
	// Source readers own short existing domain locks. Check them outside the
	// snapshot publication callback, then verify the published view again.
	current := build(ctx, store, actor, now)
	if err := ctx.Err(); err != nil {
		return view, check, err
	}
	if !reflect.DeepEqual(comparable(view), comparable(current)) {
		return view, check, errors.New("current state sources changed during rebuild")
	}
	if input == nil {
		err = store.PublishModeContext(ctx, Path, payload, 0600)
	} else {
		err = store.ReplaceInput(ctx, Path, hash(raw), 0600, input, payload, 0600, strictjson.MaxBytes)
	}
	if err != nil {
		return view, check, err
	}
	view, check = Observe(ctx, store, actor, now)
	return view, check, nil
}
