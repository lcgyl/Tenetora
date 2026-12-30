package source

import (
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// matchSubmoduleContent checks real safe child source and clean HEAD against
// the indexed/committed pointer. An OID by itself never proves child bytes.
func matchSubmoduleContent(ctx context.Context, target, path string, actual GuardObject, expected ContentEntry) bool {
	return matchSubmoduleContentWithCheckpoint(ctx, target, path, actual, expected, nil)
}
func matchSubmoduleContentWithCheckpoint(ctx context.Context, target, path string, actual GuardObject, expected ContentEntry, afterInspect func()) bool {
	if actual.Kind != "submodule" || actual.Mode != "160000" || !repositoryPointer(actual.OID) || expected.Kind != "submodule" || !reviewDigest.MatchString(expected.SHA256) {
		return false
	}
	store, err := safeio.Open(target)
	if err != nil {
		return false
	}
	defer store.Close()
	unit := inspectRepositoryChild(ctx, target, store, RepositoryUnit{Path: path, Pointer: actual.OID})
	if !unit.Initialized || unit.Head != actual.OID || !unit.Reachable || len(unit.Problems) > 0 || len(unit.Dirty) > 0 {
		return false
	}
	if afterInspect != nil {
		afterInspect()
	}
	current, err := captureContentEntryContext(ctx, target, store, path, actual.OID, 0, &captureBudget{})
	return err == nil && current == expected && ctx.Err() == nil
}

// MatchGuardContentWithChildren adds actual child-source inspection to the
// pure object matcher. It is not child-claim or completion authorization;
// callers must independently validate the parent claim and repository units.
func MatchGuardContentWithChildren(ctx context.Context, project string, subject GuardSubject, verified ContentSnapshot, selected []string) ([]string, error) {
	mismatched, err := MatchGuardContent(subject, verified, selected)
	if err != nil {
		return nil, err
	}
	if len(mismatched) == 0 {
		return mismatched, ctx.Err()
	}
	_, target, common, err := guardRoots(ctx, project, subject.Root)
	if err != nil || reviewHash([]byte(target)) != subject.TargetSHA256 || reviewHash([]byte(common)) != subject.CommonSHA256 {
		return nil, errors.New("child-source guard repository boundary changed")
	}
	result := []string{}
	for _, path := range mismatched {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		actual := subject.Objects[path]
		expected, covered := verified.Entries[path]
		if !covered || subject.Review.Entries[path] != reviewHash([]byte(actual.Mode+" "+actual.OID+"\t"+path+"\x00")) || !matchSubmoduleContent(ctx, target, path, actual, expected) {
			result = append(result, path)
		}
	}
	return result, ctx.Err()
}
