package governance

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const onboardingPath = "state/go-v1/project-onboarding.json"
const onboardingLockPath = "state/go-v1/.project-onboarding.lock"
const legacyOnboardingPath = "state/project-onboarding.json"
const maxOnboardingProjects = 2048
const maxOnboardingReminders = 16

var onboardingToolPattern = lazypattern.New(`^[a-z][a-z0-9-]{0,31}$`)
var onboardingIDPattern = lazypattern.New(`^[0-9a-f]{20}$`)

type OnboardingReminder struct {
	Classification string `json:"classification"`
	RemindedAt     string `json:"reminded_at"`
}
type OnboardingEntry struct {
	ID             string                        `json:"project_id"`
	PathSHA        string                        `json:"path_fingerprint,omitempty"`
	Continuity     string                        `json:"continuity_fingerprint,omitempty"`
	Instance       string                        `json:"instance_fingerprint,omitempty"`
	GovernanceSHA  string                        `json:"governance_fingerprint,omitempty"`
	State          string                        `json:"state,omitempty"`
	Derived        string                        `json:"derived_state,omitempty"`
	Classification string                        `json:"classification,omitempty"`
	Tools          []string                      `json:"tools,omitempty"`
	Reminders      map[string]OnboardingReminder `json:"reminders"`
}
type OnboardingState struct {
	Format                    string            `json:"format"`
	Version                   int               `json:"version"`
	Revision                  uint64            `json:"revision"`
	HomeSHA                   string            `json:"home_sha256"`
	Projects                  []OnboardingEntry `json:"projects"`
	LegacyPreferencesImported bool              `json:"legacy_preferences_imported,omitempty"`
	AuthorizationEligible     bool              `json:"authorization_eligible"`
}

func validOnboardingState(value string) bool {
	return slices.Contains([]string{"unseen", "reminded", "deferred", "initialized", "migration-needed", "review-required", "declined", "dismissed"}, value)
}
func validOnboardingClassification(value string) bool {
	return slices.Contains([]string{"absent", "canonical", "canonical-invalid", "canonical-with-foreign", "canonical-with-preserved-legacy", "coexistence", "foreign", "legacy-ambiguous", "legacy-mixed", "legacy-owned", "unsafe"}, value)
}
func normalizeOnboardingEntry(fields map[string]json.RawMessage) (OnboardingEntry, bool) {
	entry := OnboardingEntry{Reminders: map[string]OnboardingReminder{}}
	_ = json.Unmarshal(fields["project_id"], &entry.ID)
	if !onboardingIDPattern.MatchString(entry.ID) {
		return entry, false
	}
	for key, destination := range map[string]*string{"path_fingerprint": &entry.PathSHA, "continuity_fingerprint": &entry.Continuity, "instance_fingerprint": &entry.Instance, "governance_fingerprint": &entry.GovernanceSHA} {
		var value string
		if json.Unmarshal(fields[key], &value) == nil && migrationDigestPattern.MatchString(value) {
			*destination = value
		}
	}
	for key, destination := range map[string]*string{"state": &entry.State, "derived_state": &entry.Derived} {
		var value string
		if json.Unmarshal(fields[key], &value) == nil && validOnboardingState(value) {
			*destination = value
		}
	}
	var classification string
	if json.Unmarshal(fields["classification"], &classification) == nil && validOnboardingClassification(classification) {
		entry.Classification = classification
	}
	var tools []string
	if json.Unmarshal(fields["tools"], &tools) == nil {
		for _, tool := range tools {
			if onboardingToolPattern.MatchString(tool) {
				entry.Tools = append(entry.Tools, tool)
			}
		}
		slices.Sort(entry.Tools)
		entry.Tools = slices.Compact(entry.Tools)
		if len(entry.Tools) > 64 {
			entry.Tools = entry.Tools[:64]
		}
	}
	var reminders map[string]json.RawMessage
	if json.Unmarshal(fields["reminders"], &reminders) == nil {
		names := []string{}
		for tool := range reminders {
			names = append(names, tool)
		}
		slices.Sort(names)
		for _, tool := range names {
			if !onboardingToolPattern.MatchString(tool) {
				continue
			}
			var reminder OnboardingReminder
			var fields map[string]json.RawMessage
			if strictjson.Decode(reminders[tool], &fields) != nil || json.Unmarshal(fields["classification"], &reminder.Classification) != nil || json.Unmarshal(fields["reminded_at"], &reminder.RemindedAt) != nil || !validOnboardingClassification(reminder.Classification) {
				continue
			}
			if _, err := time.Parse(time.RFC3339, reminder.RemindedAt); err != nil {
				continue
			}
			entry.Reminders[tool] = reminder
			if len(entry.Reminders) == maxOnboardingReminders {
				break
			}
		}
	}
	return entry, true
}

type onboardingInput struct {
	value   OnboardingState
	raw     []byte
	mode    fs.FileMode
	exists  bool
	version *safeio.InputVersion
}

func (input *onboardingInput) close() {
	if input != nil && input.version != nil {
		input.version.Close()
	}
}

// A vanished original namespace can carry both ErrChanged and NotExist. It is
// not a genuinely unselected absence and must never reset native preferences
// or replace an advisory journal with a new empty view.
func nativeStateInputMissing(err error) bool {
	if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	for _, strong := range []error{safeio.ErrChanged, safeio.ErrFixedPending, safeio.ErrFixedConflict, safeio.ErrFixedBusy, safeio.ErrFixedFinalizerRequired, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, strong) {
			return false
		}
	}
	return true
}

func selectedStateReplacementError(err error) error {
	// This branch already owns a present original version. Namespace loss
	// while the transaction prepares its parent is changed input, not a new
	// record. Joining retains any genuine FixedOutcome/committed facts.
	if errors.Is(err, fs.ErrNotExist) {
		return errors.Join(safeio.ErrChanged, err)
	}
	return err
}

// A mutator retains the loaded inode as well as its bytes/mode until publication.
// Reading never creates a home/lock or recovers a pending fixed transaction.
func readOnboardingInput(ctx context.Context, store *safeio.Store) (*onboardingInput, error) {
	input := &onboardingInput{}
	// decodeOnboardingState uses strictjson.Decode, whose existing effective
	// protocol cap is one MiB. Capture under that same bound so typed replace
	// preserves the original valid-input and publication limits.
	raw, version, err := store.SelectInput(ctx, onboardingPath, strictjson.MaxBytes, safeio.InputPrivateState)
	if nativeStateInputMissing(err) {
		input.value, err = decodeOnboardingState(store, nil, false)
		if err == nil {
			err = ctx.Err()
		}
		return input, err
	}
	if err != nil {
		return input, err
	}
	input.version, input.raw = version, raw
	facts, err := version.Facts()
	if err != nil {
		return input, err
	}
	input.exists, input.mode = true, facts.Mode.Perm()
	input.value, err = decodeOnboardingState(store, input.raw, true)
	if err == nil {
		err = version.Check(ctx, store, onboardingPath)
	}
	return input, err
}

func readOnboardingState(ctx context.Context, store *safeio.Store) (OnboardingState, []byte, fs.FileMode, bool, error) {
	input, err := readOnboardingInput(ctx, store)
	defer input.close()
	return input.value, input.raw, input.mode, input.exists, err
}

func decodeOnboardingState(store *safeio.Store, raw []byte, exists bool) (OnboardingState, error) {
	value := OnboardingState{Format: "tenetora-go-onboarding-v1", Version: 1, HomeSHA: store.Fingerprint(), Projects: []OnboardingEntry{}}
	if exists {
		value = OnboardingState{}
		if strictjson.Decode(raw, &value) != nil || value.Format != "tenetora-go-onboarding-v1" || value.Version != 1 || value.HomeSHA != store.Fingerprint() || value.AuthorizationEligible || value.Projects == nil || len(value.Projects) > maxOnboardingProjects {
			return value, errors.New("invalid or foreign native onboarding state")
		}
		var fields map[string]json.RawMessage
		if strictjson.Decode(raw, &fields) != nil {
			return value, errors.New("invalid native onboarding object")
		}
		for _, key := range []string{"format", "version", "revision", "home_sha256", "projects", "authorization_eligible"} {
			if len(fields[key]) == 0 || string(fields[key]) == "null" {
				return value, errors.New("native onboarding required field missing or null")
			}
		}
		if err := validateOnboardingEntries(value.Projects); err != nil {
			return value, err
		}
		return value, nil
	}
	legacy, err := store.ReadFile(legacyOnboardingPath, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return value, nil
	}
	if err != nil {
		return value, err
	}
	var old struct {
		Version  int                          `json:"version"`
		Revision uint64                       `json:"revision"`
		Projects []map[string]json.RawMessage `json:"projects"`
	}
	// Legacy preferences are ordinary user decisions, not execution state.
	var fields map[string]json.RawMessage
	if strictjson.Decode(legacy, &fields) != nil || json.Unmarshal(fields["version"], &old.Version) != nil || old.Version != 1 || string(fields["revision"]) == "null" || json.Unmarshal(fields["revision"], &old.Revision) != nil || json.Unmarshal(fields["projects"], &old.Projects) != nil || old.Projects == nil || len(old.Projects) > maxOnboardingProjects {
		return value, errors.New("invalid legacy onboarding preferences preserved")
	}
	for _, entry := range old.Projects {
		if normalized, ok := normalizeOnboardingEntry(entry); ok {
			value.Projects = append(value.Projects, normalized)
		}
	}
	slices.SortFunc(value.Projects, func(a, b OnboardingEntry) int { return strings.Compare(a.ID, b.ID) })
	if err := validateOnboardingEntries(value.Projects); err != nil {
		return value, err
	}
	value.Revision = old.Revision
	value.LegacyPreferencesImported = true
	return value, nil
}
func validateOnboardingEntries(entries []OnboardingEntry) error {
	seen := map[string]bool{}
	for _, entry := range entries {
		if !onboardingIDPattern.MatchString(entry.ID) || seen[entry.ID] || entry.Reminders == nil || len(entry.Reminders) > maxOnboardingReminders || len(entry.Tools) > 64 {
			return errors.New("invalid onboarding entry identity or bounds")
		}
		seen[entry.ID] = true
		for _, hash := range []string{entry.PathSHA, entry.Continuity, entry.Instance, entry.GovernanceSHA} {
			if hash != "" && !migrationDigestPattern.MatchString(hash) {
				return errors.New("invalid opaque onboarding identity")
			}
		}
		if entry.State != "" && !validOnboardingState(entry.State) || entry.Derived != "" && !validOnboardingState(entry.Derived) || entry.Classification != "" && !validOnboardingClassification(entry.Classification) {
			return errors.New("invalid onboarding state value")
		}
		for _, tool := range entry.Tools {
			if !onboardingToolPattern.MatchString(tool) {
				return errors.New("invalid onboarding tool")
			}
		}
		for tool, reminder := range entry.Reminders {
			if !onboardingToolPattern.MatchString(tool) || !validOnboardingClassification(reminder.Classification) {
				return errors.New("invalid onboarding reminder")
			}
			if _, err := time.Parse(time.RFC3339, reminder.RemindedAt); err != nil {
				return errors.New("invalid onboarding reminder timestamp")
			}
		}
	}
	return nil
}

// Committed means the protocol decision took effect; Durable is independent.
// A typed postpublication error must not erase the resulting preference value.
func writeOnboardingState(ctx context.Context, store *safeio.Store, value OnboardingState, input *onboardingInput) (OnboardingState, bool, error) {
	if value.Revision == ^uint64(0) {
		return OnboardingState{}, false, errors.New("onboarding revision exhausted")
	}
	value.Revision++
	slices.SortFunc(value.Projects, func(a, b OnboardingEntry) int { return strings.Compare(a.ID, b.ID) })
	if len(value.Projects) > maxOnboardingProjects {
		return OnboardingState{}, false, errors.New("onboarding project bound exceeded")
	}
	if err := validateOnboardingEntries(value.Projects); err != nil {
		return OnboardingState{}, false, err
	}
	raw := jsonDocument(value)
	if len(raw) > strictjson.MaxBytes {
		return OnboardingState{}, false, errors.New("onboarding state byte bound exceeded")
	}
	var err error
	if input.exists {
		if err := input.version.Check(ctx, store, onboardingPath); err != nil {
			return OnboardingState{}, false, err
		}
		err = store.ReplaceInput(ctx, onboardingPath, digest(input.raw), input.mode, input.version, raw, input.mode, strictjson.MaxBytes)
		err = selectedStateReplacementError(err)
	} else {
		err = store.PublishModeContext(ctx, onboardingPath, raw, 0600)
	}
	committed := err == nil
	if outcome, typed := safeio.FixedOutcomeFromError(err); typed {
		committed = outcome.Committed
	}
	if !committed {
		return OnboardingState{}, false, err
	}
	return value, true, err
}
