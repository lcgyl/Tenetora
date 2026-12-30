package repositoryunits

import (
	"context"
	"errors"
	"sort"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

// Inspect reports live Git units and fresh reference status without writing or
// running verification. File declarations remain explicitly weaker evidence.
func Inspect(ctx context.Context, root, gitPath string) (Inspection, error) {
	return inspect(ctx, root, gitPath, nil)
}
func inspect(ctx context.Context, root, gitPath string, beforeFinal func() error) (Inspection, error) {
	value := Inspection{Format: registryFormat, Status: "pass", Code: "repository-units-healthy", Units: []Unit{}, Conflicts: []string{}, Problems: []string{}, Limitations: []string{"registration-is-not-operation-authority", "child-verification-scope-is-preserved", "file-declaration-is-not-observed-verification"}}
	snapshot, err := source.CaptureRepositoryUnits(ctx, root, gitPath)
	if err != nil {
		return value, err
	}
	governance, err := safeio.Open(root)
	if err != nil {
		return value, err
	}
	kind, kindErr := governance.EntryKind(".tenetora")
	governance.Close()
	if kindErr != nil || !kind.IsDir() {
		return value, errors.New("governed repository entry is missing or unsafe")
	}
	value.Subject, value.Conflicts = snapshot.SubjectSHA256, snapshot.Conflicts
	store, err := safeio.Open(snapshot.Root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	registry, initialSHA, present, loadErr := load(store)
	value.RegistryPresent = present
	value.RegistrySHA, value.RegistryReferences, value.TargetSHA = initialSHA, registry.Units, snapshot.TargetSHA256
	problems := map[string]bool{}
	if loadErr != nil {
		problems["repository-unit-registry-invalid"] = true
	}
	entries := map[string]Registration{}
	for _, entry := range registry.Units {
		entries[entry.Path] = entry
	}
	seen := map[string]bool{}
	for _, unit := range snapshot.Units {
		seen[unit.Path] = true
		row := Unit{RepositoryUnit: unit, EvidenceStatus: "missing", Assurance: "unavailable", Scope: []string{}}
		entry, ok := entries[unit.Path]
		if loadErr != nil {
			row.EvidenceStatus = "invalid"
			row.Problems = append(row.Problems, "repository-unit-registry-invalid")
		} else if !ok {
			row.Problems = append(row.Problems, "repository-unit-registration-missing")
		} else {
			row.Assurance, row.Scope = entry.Assurance, append([]string{}, entry.Scope...)
			expected := unit.Pointer
			if expected == "" {
				expected = unit.Previous
			}
			candidate := unit
			candidate.Pointer = expected
			switch {
			case loadErr != nil:
				row.EvidenceStatus = "invalid"
				row.Problems = append(row.Problems, "repository-unit-registry-invalid")
			case entry.Head != expected:
				row.EvidenceStatus = "stale"
				row.Problems = append(row.Problems, "verification-evidence-head-mismatch")
			case !unit.Initialized:
				row.EvidenceStatus = "unavailable"
				row.Problems = append(row.Problems, "child-proof-root-unavailable")
			default:
				if err := checkReference(ctx, store, candidate, entry, false); err != nil {
					row.EvidenceStatus = "stale"
					row.Problems = append(row.Problems, "child-verification-evidence-unavailable-or-stale")
				} else {
					row.EvidenceStatus = "fresh"
				}
			}
		}
		sort.Strings(row.Problems)
		value.Units = append(value.Units, row)
		for _, code := range row.Problems {
			problems[code] = true
		}
	}
	for path := range entries {
		if !seen[path] {
			problems["repository-unit-registration-orphan"] = true
		}
	}
	if len(snapshot.Conflicts) > 0 {
		problems["repository-unit-index-conflict"] = true
	}

	// Re-authenticate references after all child/source traversal. Do not turn
	// a stale/corrupt registry into missing evidence or adopt another target's data.
	for _, row := range value.Units {
		if row.EvidenceStatus != "fresh" {
			continue
		}
		entry := entries[row.Path]
		candidate := row.RepositoryUnit
		if candidate.Pointer == "" {
			candidate.Pointer = candidate.Previous
		}
		if err := checkReference(ctx, store, candidate, entry, false); err != nil {
			return value, errors.New("repository evidence changed during inspection")
		}
	}
	if beforeFinal != nil {
		if err := beforeFinal(); err != nil {
			return value, err
		}
	}
	last, err := source.CaptureRepositoryUnits(ctx, root, gitPath)
	if err != nil || last.SubjectSHA256 != snapshot.SubjectSHA256 {
		return value, errors.New("repository units changed during reference inspection")
	}
	for _, row := range value.Units {
		if row.EvidenceStatus != "fresh" {
			continue
		}
		if err := checkReferenceArtifacts(ctx, store, row.RepositoryUnit, entries[row.Path]); err != nil {
			return value, errors.New("repository reference artifacts changed at terminal boundary")
		}
	}
	_, finalSHA, _, finalErr := load(store)
	if loadErr == nil && (finalErr != nil || finalSHA != initialSHA) {
		return value, errors.New("repository registry changed during inspection")
	}
	for code := range problems {
		value.Problems = append(value.Problems, code)
	}
	sort.Strings(value.Problems)
	if len(value.Problems) > 0 {
		value.Status, value.Code = "attention", "repository-units-attention"
	}
	return value, ctx.Err()
}

// ValidateInspectionArtifacts fences the already-inspected target's registry
// and reference artifacts without executing checks or traversing live Git.
// It does not replace Inspect/fresh source validation and returns no proof.
func ValidateInspectionArtifacts(ctx context.Context, root string, expected Inspection) error {
	if expected.Status != "pass" {
		return errors.New("repository inspection did not pass")
	}
	store, err := safeio.Open(root)
	if err != nil {
		return err
	}
	defer store.Close()
	if store.Fingerprint() != expected.TargetSHA {
		return errors.New("repository inspection target changed")
	}
	_, sha, present, err := load(store)
	if err != nil || present != expected.RegistryPresent || sha != expected.RegistrySHA {
		return errors.New("participating repository registry changed")
	}
	for _, entry := range expected.RegistryReferences {
		var selected *source.RepositoryUnit
		for i := range expected.Units {
			if expected.Units[i].Path == entry.Path {
				selected = &expected.Units[i].RepositoryUnit
			}
		}
		if selected == nil {
			return errors.New("registry reference is outside inspected unit set")
		}
		if err := checkReferenceArtifacts(ctx, store, *selected, entry); err != nil {
			return err
		}
	}
	_, last, present, err := load(store)
	if err != nil || present != expected.RegistryPresent || last != sha {
		return errors.New("repository registry changed during terminal reference inspection")
	}
	return ctx.Err()
}
