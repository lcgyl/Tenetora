package source

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sort"
	"strings"
)

func scopeContainsPath(scopes []string, path string) bool {
	if len(scopes) == 0 {
		return true
	}
	for _, scope := range scopes {
		if path == scope || strings.HasPrefix(path, scope+"/") {
			return true
		}
	}
	return false
}

// MatchGuardScope compares the complete tested code scope with the final Git
// inventory, including dependencies unchanged from HEAD and verified absences.
// The caller classifies non-code metadata. Only capture-owned observations
// carry Inventory; serialized/fabricated subjects cannot supply this check.
func MatchGuardScope(ctx context.Context, project string, subject GuardSubject, verified ContentSnapshot, required func(string, ContentEntry, GuardObject) bool) ([]string, error) {
	if err := verified.Validate(); err != nil {
		return nil, err
	}
	if subject.Inventory == nil || subject.Format != GuardFormat || subject.Review.Validate() != nil || subject.TargetSHA256 != verified.ProjectSHA256 || required == nil {
		return nil, errors.New("full Git inventory/source scope is unavailable")
	}
	_, target, common, err := guardRoots(ctx, project, "")
	if err != nil || reviewHash([]byte(target)) != subject.TargetSHA256 || reviewHash([]byte(common)) != subject.CommonSHA256 {
		return nil, errors.New("observed Git scope repository changed")
	}
	kind := map[string]string{"commit": "index", "push": "head"}[subject.Operation]
	if kind == "" || subject.Review.Kind != kind {
		return nil, errors.New("Git scope operation/subject mismatch")
	}
	paths := map[string]bool{}
	for path := range verified.Entries {
		paths[path] = true
	}
	for path := range subject.Inventory {
		if contentPath(path) && scopeContainsPath(verified.Scope, path) {
			paths[path] = true
		}
	}
	ordered := []string{}
	for path := range paths {
		ordered = append(ordered, path)
	}
	sort.Strings(ordered)
	if len(ordered) > 20000 {
		return nil, errors.New("observed Git scope union exceeds bound")
	}
	changed := []string{}
	blobChecks := map[string][]string{}
	for _, path := range ordered {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if nestedUnderIndexedSubmodule(path, subject.Inventory) {
			// A parent inventory contains the gitlink, not the child's paths.
			// The top-level submodule entry has already been checked through
			// matchSubmoduleContent, so treating nested child files as missing
			// parent entries would reject valid parent/child evidence.
			continue
		}
		expected, covered := verified.Entries[path]
		actual, exists := subject.Inventory[path]
		if !exists {
			actual = GuardObject{Kind: "missing"}
		}
		if !required(path, expected, actual) {
			continue
		}
		match := covered && expected.Kind == actual.Kind
		switch actual.Kind {
		case "missing":
			match = match && subject.Review.Entries[path] == ""
		case "file", "symlink":
			if !objectID.MatchString(actual.OID) || subject.Review.Entries[path] != reviewHash([]byte(actual.Mode+" "+actual.OID+"\t"+path+"\x00")) {
				return nil, errors.New("full Git inventory differs from its captured review subject")
			}
			if actual.Kind == "symlink" {
				match = match && actual.Mode == "120000"
			} else {
				mode := "100644"
				if expected.Mode&0o100 != 0 {
					mode = "100755"
				}
				match = match && actual.Mode == mode
			}
			// Read even mismatches to retain the missing-object and byte-limit
			// checks for the complete verified scope.
			if _, seen := blobChecks[actual.OID]; !seen {
				blobChecks[actual.OID] = nil
			}
			if match {
				blobChecks[actual.OID] = append(blobChecks[actual.OID], path)
			}
		case "submodule":
			match = match && subject.Review.Entries[path] == reviewHash([]byte(actual.Mode+" "+actual.OID+"\t"+path+"\x00")) && matchSubmoduleContent(ctx, target, path, actual, expected)
		default:
			match = false
		}
		if !match {
			changed = append(changed, path)
		}
	}
	ids := slices.Sorted(maps.Keys(blobChecks))
	if _, err := readGitBlobStream(ctx, target, ids, maxGuardBytes, func(string) int { return 1 }, func(oid string, raw []byte) {
		digest := contentHash(raw)
		for _, path := range blobChecks[oid] {
			if verified.Entries[path].SHA256 != digest {
				changed = append(changed, path)
			}
		}
	}); err != nil {
		return nil, err
	}
	sort.Strings(changed)
	final, _, err := guardInventory(ctx, target, kind)
	if err != nil || final.Fingerprint != subject.Review.Fingerprint {
		return nil, errors.New("Git scope changed during complete observed comparison")
	}
	return changed, ctx.Err()
}

func nestedUnderIndexedSubmodule(path string, inventory map[string]GuardObject) bool {
	parts := strings.Split(path, "/")
	for index := 1; index < len(parts); index++ {
		ancestor := strings.Join(parts[:index], "/")
		if object, ok := inventory[ancestor]; ok && object.Kind == "submodule" {
			return true
		}
	}
	return false
}
