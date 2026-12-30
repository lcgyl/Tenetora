package repositoryunits

import (
	"context"
	"errors"
	"sort"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type StagedChange struct {
	source.RepositoryUnit
	EvidenceStatus string   `json:"evidence_status"`
	Assurance      string   `json:"execution_assurance"`
	Scope          []string `json:"verification_scope"`
}
type StagedResult struct {
	TargetRoot  string         `json:"-"`
	Status      string         `json:"status"`
	Code        string         `json:"code"`
	Changes     []StagedChange `json:"changes"`
	Problems    []string       `json:"problems"`
	RegistrySHA string         `json:"-"`
	TargetSHA   string         `json:"-"`
	GitPath     string         `json:"-"`
	References  []Registration `json:"-"`
}

func CheckStaged(ctx context.Context, root, gitPath string) (StagedResult, error) {
	return checkStaged(ctx, root, gitPath, nil)
}
func checkStaged(ctx context.Context, root, gitPath string, afterReferences func() error) (StagedResult, error) {
	value := StagedResult{Status: "pass", Code: "no-staged-gitlink-changes", Changes: []StagedChange{}, Problems: []string{}, GitPath: gitPath}
	snapshot, err := source.CaptureRepositoryUnits(ctx, root, gitPath)
	if err != nil {
		return value, err
	}
	value.TargetSHA, value.TargetRoot = snapshot.TargetSHA256, snapshot.Root
	store, err := safeio.Open(snapshot.Root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	registry, sha, _, err := load(store)
	value.RegistrySHA = sha
	if err != nil {
		value.Status, value.Code = "fail", "repository-unit-registry-invalid"
		value.Problems = []string{"repository-unit-registry-invalid"}
		return value, nil
	}
	entries := map[string]Registration{}
	for _, entry := range registry.Units {
		entries[entry.Path] = entry
	}
	current := map[string]bool{}
	deleted := map[string]bool{}
	for _, unit := range snapshot.Units {
		if unit.Pointer != "" {
			current[unit.Path] = true
		}
		if unit.PreviousMode == "160000" && unit.IndexedMode != "160000" {
			deleted[unit.Path] = true
		}
	}
	for path := range entries {
		if !current[path] && !deleted[path] {
			value.Problems = append(value.Problems, "repository-unit-registration-orphan")
		}
	}
	if len(snapshot.Conflicts) > 0 {
		value.Problems = append(value.Problems, "repository-unit-index-conflict")
	}
	for _, unit := range snapshot.Units {
		if unit.Change == "unchanged" {
			continue
		}
		row := StagedChange{RepositoryUnit: unit, EvidenceStatus: "missing", Assurance: "unavailable", Scope: []string{}}
		entry, exists := entries[unit.Path]
		if !exists {
			row.Problems = append(row.Problems, "repository-unit-registration-missing")
		} else {
			row.Assurance, row.Scope = entry.Assurance, append([]string{}, entry.Scope...)
			expected := unit.Pointer
			if expected == "" {
				expected = unit.Previous
			}
			if entry.Head != expected {
				row.Problems = append(row.Problems, "verification-evidence-head-mismatch")
				row.EvidenceStatus = "stale"
			} else {
				candidate := unit
				candidate.Pointer = expected
				removal := unit.PreviousMode == "160000" && unit.IndexedMode != "160000"
				switch {
				case removal && (!unit.Initialized || unit.IndexedMode != ""):
					if unit.IndexedMode != "" {
						row.Problems = without(row.Problems, "child-worktree-unsafe")
					}

					// The child is no longer in the proposed tree. Keep the recorded
					// old-pointer reference explicit; do not call it fresh child evidence.
					row.Problems = without(row.Problems, "child-worktree-missing")
					if entry.ReferenceKind == "native-claim" {
						row.Problems = append(row.Problems, "removed-child-native-reference-unavailable")
					}
					if entry.ReferenceKind == "file-declaration" {
						raw, err := store.ReadFile(entry.Reference, strictjson.MaxBytes)
						if err != nil || hash(raw) != entry.ReferenceSHA256 {
							row.Problems = append(row.Problems, "removed-child-reference-unavailable")
						}
					}
					row.EvidenceStatus = "recorded-for-removed-child"
				default:
					if removal {
						row.Problems = without(row.Problems, "child-worktree-dirty")
					}
					if err := checkReference(ctx, store, candidate, entry, false); err != nil {
						row.Problems = append(row.Problems, "child-verification-evidence-unavailable-or-stale")
						row.EvidenceStatus = "stale"
					} else {
						row.EvidenceStatus = "fresh"
					}
				}
			}
			value.References = append(value.References, entry)
		}
		row.Problems = sortedProblems(row.Problems)
		value.Problems = append(value.Problems, row.Problems...)
		value.Changes = append(value.Changes, row)
	}
	value.Problems = sortedProblems(value.Problems)
	if len(value.Problems) > 0 {
		value.Status, value.Code = "fail", "repository-unit-invalid"
	} else if len(value.Changes) > 0 {
		value.Code = "repository-units-validated"
	}
	if afterReferences != nil {
		if err := afterReferences(); err != nil {
			return value, err
		}
	}
	if value.Status == "pass" {
		// Reference authentication may read substantial claim/source/log data.
		// Re-sample the actual changed-unit subject after that I/O, including
		// child HEAD (a clean empty commit does not change source fingerprints).
		if len(value.Changes) > 0 {
			last, err := source.CaptureRepositoryUnits(ctx, root, gitPath)
			if err != nil || last.TargetSHA256 != snapshot.TargetSHA256 || last.CommonSHA256 != snapshot.CommonSHA256 || string(marshal(changedUnits(last))) != string(marshal(changedUnits(snapshot))) || string(marshal(last.Conflicts)) != string(marshal(snapshot.Conflicts)) {
				return value, errors.New("staged child/index subject changed after reference authentication")
			}
		}
		if err := ValidateStagedArtifacts(ctx, value); err != nil {
			return value, err
		}
	}
	return value, ctx.Err()
}
func hasProblem(unit source.RepositoryUnit, code string) bool {
	for _, problem := range unit.Problems {
		if problem == code {
			return true
		}
	}
	return false
}
func without(values []string, code string) []string {
	result := []string{}
	for _, value := range values {
		if value != code {
			result = append(result, value)
		}
	}
	return result
}
func sortedProblems(values []string) []string {
	seen := map[string]bool{}
	for _, value := range values {
		seen[value] = true
	}
	result := []string{}
	for value := range seen {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

// ValidateStaged rechecks the actual staged units and reference artifacts after
// other guard I/O. It is a fence only; it never certifies parent verification.
func ValidateStaged(ctx context.Context, root string, expected StagedResult) error {
	if expected.Status != "pass" {
		return errors.New("staged repository unit check did not pass")
	}
	current, err := CheckStaged(ctx, root, expected.GitPath)
	if err != nil || current.Status != "pass" || current.RegistrySHA != expected.RegistrySHA || current.TargetSHA != expected.TargetSHA || string(marshal(current.Changes)) != string(marshal(expected.Changes)) {
		return errors.New("staged repository units or references changed during guard")
	}
	return ctx.Err()
}

func ValidateStagedArtifacts(ctx context.Context, expected StagedResult) error {
	if expected.Status != "pass" {
		return errors.New("staged units did not pass")
	}
	store, err := safeio.Open(expected.TargetRoot)
	if err != nil {
		return err
	}
	defer store.Close()
	if store.Fingerprint() != expected.TargetSHA {
		return errors.New("staged unit target root changed")
	}
	_, sha, _, err := load(store)
	if err != nil || sha != expected.RegistrySHA {
		return errors.New("staged unit registry changed")
	}
	for _, entry := range expected.References {
		var selected *StagedChange
		for i := range expected.Changes {
			if expected.Changes[i].Path == entry.Path {
				selected = &expected.Changes[i]
			}
		}
		if selected == nil {
			return errors.New("terminal unit reference is outside staged selection")
		}
		if selected.EvidenceStatus == "recorded-for-removed-child" {
			if entry.ReferenceKind != "file-declaration" {
				return errors.New("removed native child cannot be authenticated")
			}
			raw, err := store.ReadFile(entry.Reference, strictjson.MaxBytes)
			if err != nil || hash(raw) != entry.ReferenceSHA256 {
				return errors.New("removed child declaration changed")
			}
		} else if err := checkReferenceArtifacts(ctx, store, selected.RepositoryUnit, entry); err != nil {
			return err
		}
	}
	_, last, _, err := load(store)
	if err != nil || last != sha {
		return errors.New("unit registry changed during terminal references")
	}
	return ctx.Err()
}

func changedUnits(snapshot source.RepositoryUnitsSnapshot) []source.RepositoryUnit {
	result := []source.RepositoryUnit{}
	for _, unit := range snapshot.Units {
		if unit.Change != "unchanged" {
			result = append(result, unit)
		}
	}
	return result
}
