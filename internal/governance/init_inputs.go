package governance

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/localenv"
)

// CheckInitializationInputs binds generated facts/import snapshots through the
// writer boundary. Known files written by this transaction may match their
// planned new bytes; unrelated additions, content and safety changes refuse.
func CheckInitializationInputs(ctx context.Context, project InitProjectPreview, options InitOptions, ownChanges map[string]string) error {
	store, err := openClassificationRoot(project.root)
	if err != nil {
		return err
	}
	defer store.Close()
	currentRoot, err := os.Stat(project.root)
	if err != nil || project.rootInfo == nil || !os.SameFile(project.rootInfo, currentRoot) {
		return errors.New("initialization selected root instance changed")
	}
	if project.RootSHA256 != store.Fingerprint() || project.Facts.inputRoot != store.Fingerprint() {
		return errors.New("initialization source belongs to another root")
	}
	facts := project.Facts
	if err := localenv.ValidateSnapshot(store, facts.inputProtection); err != nil {
		return err
	}
	for relative, expected := range project.metadataInputs {
		if planned, own := ownChanges[relative]; own {
			expected = planned
		}
		limit := int64(1024 * 1024)
		if selected := project.metadataLimits[relative]; selected > 0 {
			limit = selected
		}
		raw, err := store.ReadFile(relative, limit)
		if expected == "" {
			if !errors.Is(err, fs.ErrNotExist) {
				return errors.New("initialization metadata appeared or changed")
			}
		} else if err != nil || digest(raw) != expected {
			return errors.New("initialization metadata changed")
		}
	}
	if project.rulePaths != nil {
		entries, err := store.ReadDirBounded(ctx, Canonical+"/rules", 1000)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		current := []string{}
		for _, entry := range entries {
			relative := Canonical + "/rules/" + entry.Name()
			if strings.HasSuffix(entry.Name(), ".md") {
				mode, err := store.EntryKind(relative)
				if err != nil || !mode.IsRegular() {
					return errors.New("rule inventory gained an unsafe source")
				}
				if _, own := ownChanges[relative]; !own {
					current = append(current, relative)
				}
			}
		}
		before := []string{}
		for _, relative := range project.rulePaths {
			if _, own := ownChanges[relative]; !own {
				before = append(before, relative)
			}
		}
		if !slices.Equal(before, current) {
			return errors.New("rule ownership inventory changed before publication")
		}
	}
	if facts.inputPaths != nil {
		if err := localenv.ValidateSnapshot(store, facts.inputProtection); err != nil {
			return err
		}
		current, err := inventoryProject(ctx, project.root, store)
		if err != nil {
			return err
		}
		before, after := []string{}, []string{}
		for _, path := range facts.inputPaths {
			if _, own := ownChanges[path]; !own {
				before = append(before, path)
			}
		}
		for _, path := range current.Files {
			if _, own := ownChanges[path]; !own {
				after = append(after, path)
			}
		}
		if !slices.Equal(before, after) || !slices.Equal(current.Units, facts.Units) {
			return errors.New("initialization project inventory changed")
		}
		for relative, expected := range facts.inputs {
			if err := ctx.Err(); err != nil {
				return err
			}
			if planned, own := ownChanges[relative]; own {
				expected = planned
			}
			raw, err := store.ReadFile(relative, maxFactParseBytes)
			if err != nil || digest(raw) != expected {
				return errors.New("initialization fact input changed")
			}
		}
	} else {
		units, err := repositoryFactUnits(ctx, project.root, store)
		if err != nil {
			return err
		}
		if !slices.Equal(units, facts.Units) {
			return errors.New("initialization repository scope changed")
		}
	}
	for _, candidate := range project.Sources {
		if err := ctx.Err(); err != nil {
			return err
		}
		selected := store
		if candidate.Scope == "global" {
			if !options.IncludeGlobal || options.SkipGlobal || options.UserHome == "" {
				return errors.New("global source scope no longer selected")
			}
			home, err := openClassificationRoot(options.UserHome)
			if err != nil {
				return err
			}
			selected = home
		}
		verify := func() error {
			if selected.Fingerprint() != candidate.rootKey {
				return errors.New("migration source root changed")
			}
			if candidate.sourceInfo != nil {
				current, err := selected.StatWithinRoot(candidate.relative)
				if err != nil || !os.SameFile(current, candidate.sourceInfo) {
					return errors.New("skill pointer source identity changed")
				}
			}
			if candidate.SourceSHA256 != "" {
				expected := candidate.SourceSHA256
				if candidate.Scope == "project" {
					if planned, own := ownChanges[candidate.relative]; own {
						expected = planned
					}
				}
				limit := int64(MaxRuleImportBytes)
				if candidate.Kind == "tool-config" {
					limit = 1024 * 1024
				}
				raw, err := selected.ReadFile(candidate.relative, limit)
				if err != nil || digest(raw) != expected {
					return errors.New("migration source bytes changed")
				}
			}
			return nil
		}
		err := verify()
		if candidate.Scope == "global" {
			selected.Close()
		}
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}
