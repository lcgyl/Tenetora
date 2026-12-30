package governance

import (
	"context"
	"errors"
	"slices"
	"time"
)

// OnboardingRegistryProject is the existing registration consumer boundary.
// T32 supplies current native registry objects; it is not execution evidence.
type OnboardingRegistryProject struct {
	Root  string
	Tools []string
}

func DeriveOnboarding(ctx context.Context, home string, projects []OnboardingRegistryProject, now time.Time) (OnboardingState, error) {
	return deriveOnboarding(ctx, home, projects, now, nil)
}

// beforeLock is a bounded fixture seam after input selection. It cannot replace
// any original observation or grant a state write.
func deriveOnboarding(ctx context.Context, home string, projects []OnboardingRegistryProject, now time.Time, beforeLock func() error) (OnboardingState, error) {
	var empty OnboardingState
	if len(projects) > maxOnboardingProjects {
		return empty, errors.New("onboarding registry project bound exceeded")
	}
	type fact struct {
		entry   OnboardingEntry
		project *onboardingProject
	}
	facts := []fact{}
	defer func() {
		for _, fact := range facts {
			fact.project.close()
		}
	}()
	seen := map[string]bool{}
	for _, registered := range projects {
		store, err := openClassificationRoot(registered.Root)
		if err != nil {
			return empty, err
		}
		project, err := selectOnboardingProject(ctx, store, false)
		if err != nil {
			return empty, err
		}
		facts = append(facts, fact{project: project})
		continuity := project.continuity()
		if seen[project.id] {
			return empty, errors.New("duplicate onboarding registry project")
		}
		seen[project.id] = true
		classification, err := Classify(ctx, project.store.Path(), home)
		if err != nil {
			return empty, err
		}
		tools := slices.Clone(registered.Tools)
		slices.Sort(tools)
		tools = slices.Compact(tools)
		if len(tools) > 64 {
			return empty, errors.New("onboarding registry tool bound exceeded")
		}
		for _, tool := range tools {
			if !onboardingToolPattern.MatchString(tool) {
				return empty, errors.New("invalid registry onboarding tool")
			}
		}
		if err := project.stable(ctx); err != nil {
			return empty, err
		}
		entry := OnboardingEntry{ID: project.id, PathSHA: project.pathSHA, Continuity: continuity, Instance: project.instance, State: onboardingDerived(classification.Status), Derived: onboardingDerived(classification.Status), Classification: classification.Status, Tools: tools, Reminders: map[string]OnboardingReminder{}, GovernanceSHA: digest(jsonDocument(classification))}
		facts[len(facts)-1].entry = entry
	}
	for _, fact := range facts {
		if err := fact.project.stable(ctx); err != nil {
			return empty, err
		}
	}
	store, err := openMigrationBackupHome(ctx, home)
	if err != nil {
		return empty, err
	}
	defer store.Close()
	if beforeLock != nil {
		if err := beforeLock(); err != nil {
			return empty, err
		}
	}
	unlock, err := store.Lock(ctx, onboardingLockPath)
	if err != nil {
		return empty, err
	}
	defer unlock()
	for _, fact := range facts {
		if err := fact.project.stable(ctx); err != nil {
			return empty, err
		}
	}
	if _, err := store.RecoverFixed(ctx, onboardingPath); err != nil {
		return empty, err
	}
	input, err := readOnboardingInput(ctx, store)
	defer input.close()
	if err != nil {
		return empty, err
	}
	value := input.value
	prior := value.Projects
	next := []OnboardingEntry{}
	consumed := map[string]bool{}
	instances := map[string]int{}
	for _, fact := range facts {
		if fact.entry.Instance != "" {
			instances[fact.entry.Instance]++
		}
	}
	for _, fact := range facts {
		entry := fact.entry
		index := -1
		for n, candidate := range prior {
			if candidate.ID == entry.ID {
				index = n
				break
			}
		}
		if index < 0 && entry.Instance != "" && instances[entry.Instance] == 1 {
			for n, candidate := range prior {
				if candidate.Instance == entry.Instance && (entry.Continuity == "" || candidate.Continuity == entry.Continuity) {
					if index >= 0 {
						index = -1
						break
					}
					index = n
				}
			}
		}
		if index >= 0 {
			previous := prior[index]
			entry.Reminders = previous.Reminders
			if onboardingSuppressed(previous.State, entry.Derived) {
				entry.State = previous.State
			} else if entry.Derived == "unseen" && slices.Contains([]string{"deferred", "reminded"}, previous.State) {
				entry.State = previous.State
			}
			consumed[previous.ID] = true
		}
		if err := fact.project.stable(ctx); err != nil {
			return empty, err
		}
		current, err := Classify(ctx, fact.project.store.Path(), home)
		if err != nil || current.Status != entry.Classification {
			return empty, errors.New("registered onboarding governance changed")
		}
		if err := fact.project.stable(ctx); err != nil {
			return empty, err
		}
		next = append(next, entry)
	}
	for _, entry := range prior {
		if !seen[entry.ID] && !consumed[entry.ID] && (len(entry.Reminders) > 0 || entry.State == "declined" || entry.State == "dismissed") {
			next = append(next, entry)
		}
	}
	value.Projects = next
	for _, fact := range facts {
		if err := fact.project.stable(ctx); err != nil {
			return empty, err
		}
	}
	written, committed, err := writeOnboardingState(ctx, store, value, input)
	if !committed {
		return empty, err
	}
	return written, err
}
