package governance

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

type OnboardingObservation struct {
	Format                string `json:"format"`
	OperationCommitted    bool   `json:"operation_committed"`
	Revision              uint64 `json:"revision"`
	Eligible              bool   `json:"eligible"`
	ShouldRemind          bool   `json:"should_remind"`
	ReminderConsumed      bool   `json:"reminder_consumed"`
	State                 string `json:"state"`
	Classification        string `json:"classification"`
	AuthorizationEligible bool   `json:"authorization_eligible"`
}
type OnboardingUserDecision struct {
	Status                string `json:"status"`
	OperationCommitted    bool   `json:"operation_committed"`
	Revision              uint64 `json:"revision"`
	Action                string `json:"action"`
	State                 string `json:"state"`
	Classification        string `json:"classification"`
	AuthorizationEligible bool   `json:"authorization_eligible"`
}
type onboardingProject struct {
	store                   *safeio.Store
	rootVersion, gitVersion *safeio.MetadataVersion
	gitKind                 string
	id, pathSHA, instance   string
	continuity              func() string
}

func (p *onboardingProject) close() {
	if p != nil {
		p.gitVersion.Close()
		p.rootVersion.Close()
		p.store.Close()
	}
}

// selectOnboardingProject takes ownership of store, including on failure.
// Both observations are retained through the consumer's final state boundary.
// A registered non-Git project is valid here; reminder eligibility is separate.
func selectOnboardingProject(ctx context.Context, store *safeio.Store, requireGit bool) (*onboardingProject, error) {
	p := &onboardingProject{store: store}
	keep := false
	defer func() {
		if !keep {
			p.close()
		}
	}()
	var err error
	p.rootVersion, err = store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return nil, err
	}
	root, err := p.rootVersion.Facts()
	if err != nil || root.Kind != "directory" {
		return nil, errors.Join(safeio.ErrChanged, err)
	}
	p.gitVersion, err = store.SelectMetadata(ctx, ".git", safeio.MetadataObserve)
	if nativeStateInputMissing(err) {
		p.gitVersion = nil
	} else if err != nil {
		return nil, err
	} else {
		marker, err := p.gitVersion.Facts()
		if err != nil {
			return nil, err
		}
		p.gitKind = marker.Kind
		p.instance, err = onboardingInstance(marker)
		if err != nil {
			return nil, err
		}
	}
	if requireGit && p.gitVersion == nil {
		return nil, p.stable(ctx)
	}
	p.pathSHA = digest([]byte(store.Path()))
	p.id = p.pathSHA[:20]
	p.continuity = sync.OnceValue(func() string { return source.LifecycleContinuity(ctx, store.Path()) })
	if err := p.stable(ctx); err != nil {
		return nil, err
	}
	keep = true
	return p, nil
}

func onboardingDerived(classification string) string {
	switch classification {
	case "canonical", "canonical-with-preserved-legacy":
		return "initialized"
	case "legacy-owned":
		return "migration-needed"
	case "absent":
		return "unseen"
	default:
		return "review-required"
	}
}
func onboardingSuppressed(manual, derived string) bool {
	return manual == "declined" && derived == "unseen" || manual == "dismissed" && (derived == "migration-needed" || derived == "review-required")
}

func onboardingExclusionRoot(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	absolute, err := filepath.Abs(raw)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err == nil {
		return resolved, nil
	}
	if nativeStateInputMissing(err) {
		return absolute, nil
	}
	return "", err
}

func openOnboardingProject(ctx context.Context, home, project, userHome, tool string) (*onboardingProject, bool, error) {
	if !onboardingToolPattern.MatchString(tool) {
		return nil, false, nil
	}
	store, err := openClassificationRoot(project)
	if err != nil {
		return nil, false, err
	}
	keep := false
	defer func() {
		if !keep {
			store.Close()
		}
	}()
	root := store.Path()
	managed, err := onboardingExclusionRoot(home)
	if err != nil {
		return nil, false, err
	}
	user, err := onboardingExclusionRoot(userHome)
	if err != nil {
		return nil, false, err
	}
	temporary, _ := filepath.EvalSymlinks(os.TempDir())
	if root == managed || userHome != "" && root == user || root == temporary {
		return nil, false, nil
	}
	parts := strings.Split(strings.ToLower(filepath.ToSlash(root)), "/")
	for _, sequence := range [][]string{{".codex", "plugins", "cache"}, {".claude", "plugins", "cache"}, {".tenetora", "releases"}} {
		for n := 0; n+len(sequence) <= len(parts); n++ {
			if slices.Equal(parts[n:n+len(sequence)], sequence) {
				return nil, false, nil
			}
		}
	}
	keep = true // The selector now owns store on both success and failure.
	result, err := selectOnboardingProject(ctx, store, true)
	return result, result != nil, err
}
func (p *onboardingProject) stable(ctx context.Context) error {
	if err := p.rootVersion.CheckDirectory(ctx, p.store, "."); err != nil {
		return err
	}
	if p.gitVersion == nil {
		if _, err := p.store.EntryKind(".git"); !nativeStateInputMissing(err) {
			return errors.Join(safeio.ErrChanged, err)
		}
	} else {
		var err error
		if p.gitKind == "directory" {
			err = p.gitVersion.CheckDirectory(ctx, p.store, ".git")
		} else {
			err = p.gitVersion.Check(ctx, p.store, ".git")
		}
		if err != nil {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	return p.rootVersion.CheckDirectory(ctx, p.store, ".")
}
func onboardingPrior(entries []OnboardingEntry, p *onboardingProject) (int, OnboardingEntry) {
	for n, entry := range entries {
		if entry.ID == p.id {
			return n, entry
		}
	}
	match := -1
	if p.instance != "" {
		for n, entry := range entries {
			if entry.Instance != p.instance {
				continue
			}
			if continuity := p.continuity(); continuity == "" || entry.Continuity == continuity {
				if match >= 0 {
					return -1, OnboardingEntry{Reminders: map[string]OnboardingReminder{}}
				}
				match = n
			}
		}
	}
	if match >= 0 {
		return match, entries[match]
	}
	return -1, OnboardingEntry{Reminders: map[string]OnboardingReminder{}}
}
func storeOnboardingEntry(value *OnboardingState, index int, entry OnboardingEntry) {
	if index >= 0 {
		value.Projects = append(value.Projects[:index], value.Projects[index+1:]...)
	}
	value.Projects = append(value.Projects, entry)
}
func onboardingEntry(p *onboardingProject, previous OnboardingEntry, classification, derived, state string) OnboardingEntry {
	return OnboardingEntry{ID: p.id, PathSHA: p.pathSHA, Continuity: p.continuity(), Instance: p.instance, State: state, Derived: derived, Classification: classification, Tools: previous.Tools, Reminders: previous.Reminders}
}

// PeekOnboarding is a readonly delivery decision. It neither creates a home or
// writer lock nor recovers pending state. The successful-output caller later
// invokes Shown or inventory-only Refresh, never consuming before emission.
func PeekOnboarding(ctx context.Context, home, project, tool, userHome string, now time.Time) (OnboardingObservation, error) {
	result := OnboardingObservation{Format: "tenetora-go-onboarding-observation-v1", State: "unseen", Classification: "ineligible"}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if home == "" {
		return result, errors.New("onboarding home is required")
	}
	for _, part := range strings.Split(filepath.ToSlash(home), "/") {
		if part == ".." {
			return result, errors.New("onboarding home contains parent traversal")
		}
	}
	tool = strings.ToLower(strings.TrimSpace(tool))
	p, eligible, err := openOnboardingProject(ctx, home, project, userHome, tool)
	if err != nil || !eligible {
		return result, err
	}
	defer p.close()
	value, err := peekOnboardingState(ctx, home)
	if err != nil {
		return result, err
	}
	classification, err := Classify(ctx, p.store.Path(), home)
	if err != nil {
		return result, err
	}
	if classification.Status == "foreign" {
		result.Classification = classification.Status
		return result, ctx.Err()
	}
	derived := onboardingDerived(classification.Status)
	_, prior := onboardingPrior(value.Projects, p)
	reminder, reminded := prior.Reminders[tool]
	suppressed := onboardingSuppressed(prior.State, derived)
	state := derived
	if suppressed {
		state = prior.State
	} else if derived == "unseen" && len(prior.Reminders) > 0 {
		state = "reminded"
	}
	if err := p.stable(ctx); err != nil {
		return result, err
	}
	result.Eligible, result.State, result.Classification, result.Revision = true, state, classification.Status, value.Revision
	result.ShouldRemind = !suppressed && derived != "initialized" && (!reminded || reminder.Classification != classification.Status)
	return result, ctx.Err()
}

func peekOnboardingState(ctx context.Context, home string) (OnboardingState, error) {
	store, err := openClassificationRoot(home)
	if nativeStateInputMissing(err) {
		return OnboardingState{Projects: []OnboardingEntry{}}, nil
	}
	if err != nil {
		return OnboardingState{}, err
	}
	defer store.Close()
	unlock, err := store.LockExisting(ctx, onboardingLockPath)
	if nativeStateInputMissing(err) {
		// A legacy-only or genuinely absent native namespace can be read without
		// creating its first lock. Recheck both names against a racing first writer.
		if _, nativeErr := store.EntryKind(onboardingPath); !nativeStateInputMissing(nativeErr) {
			return OnboardingState{}, errors.Join(errors.New("native onboarding state has no existing writer lock"), nativeErr)
		}
		value, _, _, _, readErr := readOnboardingState(ctx, store)
		if readErr != nil {
			return value, readErr
		}
		for _, path := range []string{onboardingPath, onboardingLockPath} {
			if _, checkErr := store.EntryKind(path); !nativeStateInputMissing(checkErr) {
				return OnboardingState{}, errors.Join(safeio.ErrChanged, checkErr)
			}
		}
		return value, ctx.Err()
	}
	if err != nil {
		return OnboardingState{}, err
	}
	defer unlock()
	value, _, _, _, err := readOnboardingState(ctx, store)
	return value, err
}

// ObserveOnboarding consumes at most one reminder per tool/classification. All
// persisted identities are opaque and no project files are written.
func ObserveOnboarding(ctx context.Context, home, project, tool, userHome string, now time.Time) (OnboardingObservation, error) {
	return observeOnboarding(ctx, home, project, tool, userHome, now, nil)
}
func observeOnboarding(ctx context.Context, home, project, tool, userHome string, now time.Time, beforeWrite func() error) (OnboardingObservation, error) {
	return updateOnboarding(ctx, home, project, tool, userHome, now, beforeWrite, "consume", "")
}

// RefreshOnboarding updates ordinary classification/inventory and recovers an
// earlier write under the original domain lock. It never consumes a reminder.
func RefreshOnboarding(ctx context.Context, home, project, tool, userHome string, now time.Time) (OnboardingObservation, error) {
	return updateOnboarding(ctx, home, project, tool, userHome, now, nil, "inventory", "")
}

// ObserveOnboardingShown is called only after the exact reminder was emitted.
// A changed classification or a later user decision cannot consume a different
// reminder. This is ordinary preference bookkeeping, never task authorization.
func ObserveOnboardingShown(ctx context.Context, home, project, tool, userHome, expectedClassification string, now time.Time) (OnboardingObservation, error) {
	if !validOnboardingClassification(expectedClassification) {
		return OnboardingObservation{}, errors.New("shown onboarding classification is invalid")
	}
	return updateOnboarding(ctx, home, project, tool, userHome, now, nil, "shown", expectedClassification)
}

func updateOnboarding(ctx context.Context, home, project, tool, userHome string, now time.Time, beforeWrite func() error, operation, expectedClassification string) (OnboardingObservation, error) {
	result := OnboardingObservation{Format: "tenetora-go-onboarding-observation-v1", State: "unseen", Classification: "ineligible"}
	tool = strings.ToLower(strings.TrimSpace(tool))
	p, eligible, err := openOnboardingProject(ctx, home, project, userHome, tool)
	if err != nil || !eligible {
		return result, err
	}
	defer p.close()
	// The Git lookup is read-only. Let it run during state preparation.
	// The existing memoized calls wait for the result before using it.
	continuityReady := make(chan struct{})
	go func() {
		defer close(continuityReady)
		p.continuity()
	}()
	defer func() { <-continuityReady }()
	if operation == "shown" {
		classification, err := Classify(ctx, p.store.Path(), home)
		if err != nil {
			return result, err
		}
		if classification.Status != expectedClassification {
			return result, errors.New("onboarding classification changed after reminder output")
		}
	}
	store, err := openMigrationBackupHome(ctx, home)
	if err != nil {
		return result, err
	}
	defer store.Close()
	unlock, err := store.Lock(ctx, onboardingLockPath)
	if err != nil {
		return result, err
	}
	defer unlock()
	if err := p.stable(ctx); err != nil {
		return result, err
	}
	if _, err := store.RecoverFixed(ctx, onboardingPath); err != nil {
		return result, err
	}
	input, err := readOnboardingInput(ctx, store)
	defer input.close()
	if err != nil {
		return result, err
	}
	value := input.value
	classification, err := Classify(ctx, p.store.Path(), home)
	if err != nil {
		return result, err
	}
	if classification.Status == "foreign" {
		result.Classification = classification.Status
		return result, ctx.Err()
	}
	if operation == "shown" && classification.Status != expectedClassification {
		return result, errors.New("onboarding classification changed after reminder output")
	}
	derived := onboardingDerived(classification.Status)
	index, prior := onboardingPrior(value.Projects, p)
	reminder, reminded := prior.Reminders[tool]
	suppressed := onboardingSuppressed(prior.State, derived)
	remind := operation != "inventory" && !suppressed && derived != "initialized" && (!reminded || reminder.Classification != classification.Status)
	if remind {
		if now.IsZero() {
			return result, errors.New("onboarding observation time is missing")
		}
		if !reminded && len(prior.Reminders) >= maxOnboardingReminders {
			return result, errors.New("onboarding tool reminder bound exceeded")
		}
		prior.Reminders[tool] = OnboardingReminder{classification.Status, now.UTC().Truncate(time.Second).Format(time.RFC3339)}
	}
	state := derived
	if suppressed {
		state = prior.State
	} else if derived == "unseen" && len(prior.Reminders) > 0 {
		state = "reminded"
	}
	entry := onboardingEntry(p, prior, classification.Status, derived, state)
	unchanged := operation == "inventory" && input.exists && index >= 0 && bytes.Equal(jsonDocument(entry), jsonDocument(prior))
	if beforeWrite != nil {
		if err := beforeWrite(); err != nil {
			return result, err
		}
	}
	if !unchanged || beforeWrite != nil {
		if err := p.stable(ctx); err != nil {
			return result, err
		}
		current, err := Classify(ctx, p.store.Path(), home)
		if err != nil || current.Status != classification.Status {
			return result, errors.New("onboarding governance changed before reminder consumption")
		}
		if err := p.stable(ctx); err != nil {
			return result, err
		}
	}
	if unchanged {
		// An identical entry needs only the selected inventory and project
		// fences. The write path rechecks the governance classification.
		if err := input.version.Check(ctx, store, onboardingPath); err != nil {
			return result, err
		}
		if err := p.stable(ctx); err != nil {
			return result, err
		}
		result.Eligible, result.State, result.Classification, result.Revision = true, state, classification.Status, input.value.Revision
		return result, ctx.Err()
	}
	storeOnboardingEntry(&value, index, entry)
	written, committed, err := writeOnboardingState(ctx, store, value, input)
	if !committed {
		return result, err
	}
	result.Eligible, result.ShouldRemind, result.State, result.Classification = true, remind, state, classification.Status
	result.ReminderConsumed = remind
	result.OperationCommitted, result.Revision = true, written.Revision
	return result, err
}
func SetOnboardingDecision(ctx context.Context, home, project, tool, userHome, action string, now time.Time) (OnboardingUserDecision, error) {
	result := OnboardingUserDecision{Status: "error"}
	if action != "declined" && action != "dismissed" {
		return result, errors.New("unsupported onboarding decision")
	}
	tool = strings.ToLower(strings.TrimSpace(tool))
	p, eligible, err := openOnboardingProject(ctx, home, project, userHome, tool)
	if err != nil {
		return result, err
	}
	if !eligible {
		return result, errors.New("project is not eligible for onboarding decisions")
	}
	defer p.close()
	p.continuity()
	classification, err := Classify(ctx, p.store.Path(), home)
	if err != nil {
		return result, err
	}
	derived := onboardingDerived(classification.Status)
	if action == "declined" && derived != "unseen" || action == "dismissed" && derived != "migration-needed" && derived != "review-required" {
		return result, errors.New("onboarding decision does not apply to current governance")
	}
	store, err := openMigrationBackupHome(ctx, home)
	if err != nil {
		return result, err
	}
	defer store.Close()
	unlock, err := store.Lock(ctx, onboardingLockPath)
	if err != nil {
		return result, err
	}
	defer unlock()
	if err := p.stable(ctx); err != nil {
		return result, err
	}
	if _, err := store.RecoverFixed(ctx, onboardingPath); err != nil {
		return result, err
	}
	input, err := readOnboardingInput(ctx, store)
	defer input.close()
	if err != nil {
		return result, err
	}
	value := input.value
	index, prior := onboardingPrior(value.Projects, p)
	// Recheck live classification after waiting for the shared home lock.
	current, err := Classify(ctx, p.store.Path(), home)
	if err != nil || current.Status != classification.Status {
		return result, errors.New("onboarding governance changed during decision")
	}
	storeOnboardingEntry(&value, index, onboardingEntry(p, prior, classification.Status, derived, action))
	if err := p.stable(ctx); err != nil {
		return result, err
	}
	written, committed, err := writeOnboardingState(ctx, store, value, input)
	if !committed {
		return result, err
	}
	result = OnboardingUserDecision{Status: "pass", OperationCommitted: true, Revision: written.Revision, Action: action, State: action, Classification: derived}
	if err != nil {
		result.Status = "committed-reported-error"
	}
	return result, err
}
