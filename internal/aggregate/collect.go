package aggregate

import (
	"context"
	"errors"
	"reflect"

	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/repositoryunits"
	"github.com/lcgyl/tenetora/internal/source"
)

func links(snapshot source.RepositoryUnitsSnapshot) ([]Link, error) {
	if len(snapshot.Conflicts) > 0 {
		return nil, errors.New("aggregate parent gitlink index is conflicted")
	}
	values := []Link{}
	for _, unit := range snapshot.Units {
		if unit.Pointer == "" {
			continue
		}
		if !unit.Initialized || !unit.Reachable || unit.Head != unit.Pointer || len(unit.Problems) > 0 || len(unit.Dirty) > 0 {
			return nil, errors.New("aggregate child root, HEAD or clean state is unavailable")
		}
		values = append(values, Link{Path: unit.Path, Pointer: unit.Pointer, Head: unit.Head, RootSHA256: unit.ChildSHA256})
	}
	return values, nil
}

type collectionHooks struct{ BeforeFinal, AfterSlowReads func() error }

func collect(ctx context.Context, root string, proofs map[string]string, known []string, beforeFinal func() error) (Snapshot, error) {
	return collectWithHooks(ctx, root, proofs, known, collectionHooks{BeforeFinal: beforeFinal})
}
func collectWithHooks(ctx context.Context, root string, proofs map[string]string, known []string, hooks collectionHooks) (Snapshot, error) {
	value := Snapshot{Links: []Link{}, Children: []Child{}}
	units, err := source.CaptureRepositoryUnits(ctx, root, "")
	if err != nil {
		return value, err
	}
	actual, err := links(units)
	if err != nil {
		return value, err
	}
	if len(actual) != len(proofs) {
		return value, errors.New("aggregate requires exactly one native proof for every indexed gitlink")
	}
	value.Project, value.Links = units.ProjectSHA256, actual
	if len(units.Parents) > 0 {
		value.ParentHead = units.Parents[0]
	}
	for _, link := range actual {
		id, ok := proofs[link.Path]
		if !ok || !record(id) {
			return value, errors.New("indexed child proof missing or invalid")
		}
		var unit source.RepositoryUnit
		for _, candidate := range units.Units {
			if candidate.Path == link.Path {
				unit = candidate
			}
		}
		evidence, err := claim.ReadAggregateEvidence(ctx, unit.Root, id)
		if err != nil || evidence.RootSHA256 != link.RootSHA256 {
			return value, errors.New("aggregate child proof is stale, missing or belongs to another root")
		}
		value.Children = append(value.Children, Child{Path: link.Path, Evidence: evidence})
	}
	registered, err := repositoryunits.Inspect(ctx, root, "")
	if err != nil || registered.Status != "pass" {
		return value, errors.New("aggregate repository-unit registration is invalid or stale")
	}
	initialSubject, err := captureParentSubject(ctx, units.Root, known)
	if err != nil {
		return value, err
	}
	parent := initialSubject.Content
	if !subjectMatches(initialSubject, parent, value.Links) {
		return value, errors.New("aggregate initial parent/indexed-link subject differs")
	}
	value.Parent = parent
	if hooks.BeforeFinal != nil {
		if err := hooks.BeforeFinal(); err != nil {
			return value, err
		}
	}
	// Recheck each original proof, preserving its complete original source scope.
	// This is deliberately the fresh API, never advisory facts-only planning.
	for i, child := range value.Children {
		var unit source.RepositoryUnit
		for _, candidate := range units.Units {
			if candidate.Path == child.Path {
				unit = candidate
			}
		}
		current, err := claim.ReadAggregateEvidence(ctx, unit.Root, child.Evidence.RecordID)
		if err != nil || current.EvidenceSHA256 != child.Evidence.EvidenceSHA256 || current.SourceSHA256 != child.Evidence.SourceSHA256 || !reflect.DeepEqual(current.Scope, child.Evidence.Scope) {
			return value, errors.New("aggregate child evidence changed during parent inspection")
		}
		value.Children[i].Evidence = current
	}

	finalUnits, err := source.CaptureRepositoryUnits(ctx, root, "")
	if err != nil {
		return value, err
	}
	finalLinks, err := links(finalUnits)
	if err != nil || !reflect.DeepEqual(finalLinks, value.Links) || finalUnits.ProjectSHA256 != value.Project || finalUnits.TargetSHA256 != units.TargetSHA256 || finalUnits.CommonSHA256 != units.CommonSHA256 {
		return value, errors.New("aggregate child Git subject changed during collection")
	}
	for _, child := range value.Children {
		var unit source.RepositoryUnit
		for _, candidate := range finalUnits.Units {
			if candidate.Path == child.Path {
				unit = candidate
			}
		}
		if err := claim.ValidateRepositoryArtifacts(ctx, unit.Root, child.Evidence.RecordID, child.Evidence.EvidenceSHA256); err != nil {
			return value, err
		}
	}
	if hooks.AfterSlowReads != nil {
		if err := hooks.AfterSlowReads(); err != nil {
			return value, err
		}
	}
	finalSubject, err := captureParentSubject(ctx, units.Root, parent.KnownPaths())
	if err != nil || !subjectMatches(finalSubject, parent, value.Links) {
		return value, errors.New("aggregate combined parent/indexed-link subject changed")
	}

	if err := repositoryunits.ValidateInspectionArtifacts(ctx, root, registered); err != nil {
		return value, err
	}
	for _, child := range value.Children {
		for _, unit := range finalUnits.Units {
			if unit.Path == child.Path {
				if err := claim.ValidateRepositoryArtifacts(ctx, unit.Root, child.Evidence.RecordID, child.Evidence.EvidenceSHA256); err != nil {
					return value, err
				}
			}
		}
	}
	return value, ctx.Err()
}
