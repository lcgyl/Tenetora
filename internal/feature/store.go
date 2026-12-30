package feature

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/statepublication"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
)

type stateWire struct {
	Format  string          `json:"format"`
	Body    json.RawMessage `json:"body"`
	SHA256  string          `json:"sha256"`
	EventID string          `json:"event_id"`
}
type stateEvent struct {
	Revision    uint64              `json:"revision"`
	StateSHA256 string              `json:"state_sha256"`
	Action      string              `json:"action"`
	Feature     string              `json:"feature"`
	Task        string              `json:"task"`
	ResetEpoch  uint64              `json:"reset_epoch,omitempty"`
	Documents   *documentGeneration `json:"document_generation,omitempty"`
}

func publicationConfig() statepublication.Config {
	config, _ := statepublication.ConfigForDomain("feature")
	return config
}

func loadedState(store *safeio.Store, loaded statepublication.Loaded) (State, error) {
	value := State{Root: store.Fingerprint(), Features: []Feature{}, Documents: []DocumentPlan{}}
	if !loaded.Present {
		return value, nil
	}
	marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err != nil || stateformat.Validate(marker, store) != nil {
		return value, errors.New("native feature marker is invalid")
	}
	if strictjson.Decode(loaded.Body, &value) != nil || !bytes.Equal(marshal(value), loaded.Body) || value.Revision != loaded.Revision || value.UpdatedAt.IsZero() || validateState(value, store.Fingerprint()) != nil {
		return value, errors.New("native feature state is invalid")
	}
	for _, f := range value.Features {
		for _, task := range f.Tasks {
			if task.Epoch == 0 {
				if task.ResetSequence != 0 {
					return value, errors.New("feature reset sequence differs from its committed effect")
				}
				continue
			}
			var matched history.Event
			for _, event := range loaded.Journal.Events {
				if event.Body.Sequence == task.ResetSequence {
					matched = event
					break
				}
			}
			var facts struct {
				Revision uint64 `json:"revision"`
				SHA      string `json:"state_sha256"`
				Action   string `json:"action"`
				Feature  string `json:"feature"`
				Task     string `json:"task"`
				Epoch    uint64 `json:"reset_epoch"`
				Intent   string `json:"publication_intent_sha256"`
			}
			if strictjson.DecodeFields(matched.Body.Data, &facts, "revision", "state_sha256", "action", "feature", "task", "reset_epoch", "publication_intent_sha256") != nil || facts.Action != "task-contract-reset" || facts.Feature != f.ID || facts.Task != task.ID || facts.Epoch != task.Epoch {
				return value, errors.New("feature reset has no exact committed effect")
			}
			if _, err := statepublication.ValidateCommittedCandidate(loaded.Journal, publicationConfig(), matched.Body.EventID, facts.Revision, facts.SHA); err != nil {
				return value, err
			}
		}
	}
	return value, nil
}
func loadPublication(ctx context.Context, store *safeio.Store) (State, statepublication.Loaded, error) {
	loaded, err := statepublication.LoadLocked(ctx, store, publicationConfig(), nil)
	if err != nil {
		return State{}, loaded, err
	}
	value, err := loadedState(store, loaded)
	return value, loaded, err
}
func load(ctx context.Context, store *safeio.Store) (State, string, error) {
	value, loaded, err := loadPublication(ctx, store)
	digest := ""
	if loaded.Present {
		digest = hash(loaded.Raw)
	}
	return value, digest, err
}
func readState(ctx context.Context, store *safeio.Store) (State, string, error) {
	loaded, err := statepublication.Read(ctx, store, publicationConfig())
	if err != nil {
		return State{}, "", err
	}
	value, err := loadedState(store, loaded)
	digest := ""
	if loaded.Present {
		digest = hash(loaded.Raw)
	}
	return value, digest, err
}
func beginMutation(ctx context.Context, store *safeio.Store) (func() error, error) {
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return nil, err
	}
	if err = statepublication.Recover(ctx, store, publicationConfig()); err != nil {
		release()
		return nil, err
	}
	return release, nil
}
func loadForMutation(ctx context.Context, store *safeio.Store) (State, string, error) {
	release, err := beginMutation(ctx, store)
	if err != nil {
		return State{}, "", err
	}
	defer release()
	return load(ctx, store)
}

func commit(ctx context.Context, store *safeio.Store, original State, previous string, updated State, actor alignment.Identity, action, featureID, taskID string, now time.Time) (State, error) {
	return commitChecked(ctx, store, original, previous, updated, actor, action, featureID, taskID, now, nil)
}

func publicationFailure(value Result, err error, featureID, taskID string) Result {
	published, ok := statepublication.ResultFromError(err)
	if !ok || !published.Publication.Committed {
		return value
	}
	var actual State
	if strictjson.Decode(published.Body, &actual) != nil {
		return value
	}
	value.Status, value.Code, value.Revision = "committed-unconfirmed", "feature-publication-unconfirmed", actual.Revision
	if f, _ := selectFeature(&actual, featureID); f != nil {
		value.Feature = f
		if taskID != "" {
			_, value.Task, _ = selectTask(&actual, featureID, taskID)
		}
	}
	value.Warnings = append(value.Warnings, "native-publication-finalization-unconfirmed")
	return value
}
func commitChecked(ctx context.Context, store *safeio.Store, original State, previous string, updated State, actor alignment.Identity, action, featureID, taskID string, now time.Time, validate func(history.Snapshot) error, afterCandidate ...func() error) (State, error) {
	if len(afterCandidate) > 1 {
		return original, errors.New("at most one feature candidate boundary is supported")
	}
	if now.IsZero() || !original.UpdatedAt.IsZero() && now.Before(original.UpdatedAt) || !slugPattern.MatchString(featureID) || taskID != "" && !taskPattern.MatchString(taskID) {
		return original, errors.New("feature mutation identity or time is invalid")
	}
	current, prior, err := loadPublication(ctx, store)
	digest := ""
	if prior.Present {
		digest = hash(prior.Raw)
	}
	if err != nil || digest != previous || current.Revision != original.Revision || !reflect.DeepEqual(current, original) {
		return original, errors.New("feature state changed during operation")
	}
	updated.Root, updated.Revision, updated.Actor, updated.UpdatedAt = store.Fingerprint(), original.Revision+1, actor, now
	for i := range updated.Features {
		updated.Features[i].Status = AggregateStatus(updated.Features[i].Tasks)
	}
	if err := stateformat.Ensure(store); err != nil {
		return original, err
	}
	var checkpoint func() error
	if len(afterCandidate) == 1 {
		checkpoint = afterCandidate[0]
	}
	published, err := statepublication.Commit(ctx, store, publicationConfig(), prior, actor.OwnerID, actor.HostSessionID, func(sequence uint64) (statepublication.Draft, error) {
		epoch := uint64(0)
		if action == "task-contract-reset" {
			_, task, err := selectTask(&updated, featureID, taskID)
			if err != nil {
				return statepublication.Draft{}, err
			}
			task.ResetSequence = sequence
			epoch = task.Epoch
		}
		if err := validateState(updated, store.Fingerprint()); err != nil {
			return statepublication.Draft{}, err
		}
		body := marshal(updated)
		if len(body) > strictjson.MaxBytes-1024 {
			return statepublication.Draft{}, errors.New("feature state exceeds supported byte limit")
		}
		generation, err := addedGeneration(original, updated)
		if err != nil {
			return statepublication.Draft{}, err
		}
		data := marshal(stateEvent{updated.Revision, hash(body), action, featureID, taskID, epoch, generation})
		return statepublication.Draft{Body: body, Metadata: data}, nil
	}, validate, checkpoint)
	if err != nil && !published.Publication.Committed {
		return original, err
	}
	return updated, err
}

func observeDelivery(ctx context.Context, store *safeio.Store, committed State, action, featureID, taskID string, run *CheckRun, planAtStart ...*observation.Plan) (observation.Outcome, error) {
	ref, err := observation.PublishedState(store, Path, Format, "feature-state", committed.Revision, hash(marshal(committed)))
	if err != nil {
		return observation.Outcome{Status: "unconfirmed"}, err
	}
	_, task, err := selectTask(&committed, featureID, taskID)
	if err != nil {
		return observation.Outcome{Status: "unconfirmed"}, err
	}
	fact := &observation.Feature{Action: action, FeatureID: featureID, TaskID: taskID, Outcome: task.Outcome, DurationBasis: "unavailable", ExecutionRunIDs: []string{}, DecisionAtStart: "unknown"}
	if run != nil {
		duration := run.DurationMS
		fact.DurationMS, fact.DurationBasis, fact.CheckRunID = &duration, "native-check-wall-time", run.ID
		if run.Main.RunID != "" {
			fact.ExecutionRunIDs = append(fact.ExecutionRunIDs, run.Main.RunID)
		}
		for _, criterion := range run.Criteria {
			if criterion.Execution != nil && criterion.Execution.RunID != "" {
				fact.ExecutionRunIDs = append(fact.ExecutionRunIDs, criterion.Execution.RunID)
			}
		}
		slices.Sort(fact.ExecutionRunIDs)
		fact.ExecutionRunIDs = slices.Compact(fact.ExecutionRunIDs)
	}
	if len(planAtStart) == 1 && planAtStart[0] != nil {
		fact.DecisionAtStart, fact.PlanAtStartSHA256 = planAtStart[0].Decision, planAtStart[0].ID
	}
	return observation.Record(ctx, store, observation.Event{Type: "feature-delivery", Source: ref, MutationCommitted: true, Feature: fact})
}
func attachDeliveryObservation(ctx context.Context, store *safeio.Store, committed State, action, featureID, taskID string, run *CheckRun, result *Result, planAtStart ...*observation.Plan) {
	activity, err := observeDelivery(ctx, store, committed, action, featureID, taskID, run, planAtStart...)
	result.Activity = &activity
	if err != nil {
		result.Warnings = append(result.Warnings, "feature-mutation-committed-activity-unconfirmed")
	}
}
func open(root string) (*safeio.Store, error) {
	store, err := safeio.Open(root)
	if err != nil {
		return nil, err
	}
	kind, err := store.EntryKind(".tenetora")
	if err != nil || !kind.IsDir() {
		store.Close()
		return nil, errors.New("feature delivery requires existing project governance")
	}
	return store, nil
}
func clone(value State) State {
	var result State
	json.Unmarshal(marshal(value), &result)
	return result
}
func selectFeature(state *State, featureID string) (*Feature, error) {
	if !slugPattern.MatchString(featureID) {
		return nil, errors.New("feature id is invalid")
	}
	for i := range state.Features {
		feature := &state.Features[i]
		if feature.ID == featureID {
			return feature, nil
		}
	}
	return nil, errors.New("feature does not exist")
}
func selectTask(state *State, featureID, taskID string) (*Feature, *Task, error) {
	if !taskPattern.MatchString(taskID) {
		return nil, nil, errors.New("a nonempty task id is required")
	}
	feature, err := selectFeature(state, featureID)
	if err != nil {
		return nil, nil, err
	}
	for i := range feature.Tasks {
		if feature.Tasks[i].ID == taskID {
			return feature, &feature.Tasks[i], nil
		}
	}
	return feature, nil, errors.New("feature task does not exist")
}
