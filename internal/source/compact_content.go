package source

import (
	"context"
	"errors"
	"maps"
	"runtime"
	"runtime/debug"
	"slices"
)

// compactContentScan stores sorted names and fixed-size entry facts for the
// first digest-only pass. The second pass compares independently read facts
// against the same positions, including missing entries.
type compactContentScan struct {
	names   []string
	facts   []regularContentFact
	compare bool
}

func (scan *compactContentScan) start(ordered []string) (changed bool) {
	if scan.compare {
		return !slices.Equal(ordered, scan.names)
	}
	scan.names = ordered
	scan.facts = make([]regularContentFact, len(ordered))
	return false
}

func (scan *compactContentScan) record(index int, name string, fact regularContentFact) (changed bool) {
	if scan.compare {
		return index >= len(scan.facts) || name != scan.names[index] || fact != scan.facts[index]
	}
	scan.facts[index] = fact
	return false
}

func (scan *compactContentScan) entries(yield func(string, ContentEntry) bool) {
	for index, path := range scan.names {
		fact := scan.facts[index]
		if fact.kind != missingContent && !yield(path, fact.entry()) {
			return
		}
	}
}

func captureWorktreeDigest(ctx context.Context, canonical, head string) (string, error) {
	if !objectID.MatchString(head) {
		return "", errors.New("invalid worktree HEAD")
	}
	if root, err := canonicalDirectory(canonical); err != nil || root != canonical {
		return "", errors.New("worktree root changed during fingerprint observation")
	}
	// The caller rechecks this HEAD at the end. The immutable tree is shared
	// by the two passes, each of which observes the live index and files.
	tree, err := gitContext(ctx, canonical, "ls-tree", "-r", "-z", "--full-tree", head)
	if err != nil {
		return "", err
	}
	scopes := []string{}
	firstCatalog, err := readContentCatalogWithTree(ctx, canonical, nil, tree)
	if err != nil {
		return "", err
	}
	firstBudget := &captureBudget{fileLimit: maxInventoryFiles}
	var first ContentSnapshot
	var compact compactContentScan
	if firstCatalog.independentPaths(ctx) {
		first, err = scanContentCatalog(ctx, canonical, scopes, nil, 0, firstBudget, firstCatalog, nil, &compact)
	} else {
		first, err = captureContentCatalog(ctx, canonical, scopes, nil, 0, firstBudget, firstCatalog, nil)
	}
	if err != nil {
		return "", err
	}
	// Small Linux worktrees can return idle pages from the first inventory
	// scan before collecting the second. Larger inventories reuse those pages.
	if runtime.GOOS == "linux" && first.Entries == nil && len(tree) <= 128*1024 {
		debug.FreeOSMemory()
	}
	secondCatalog, err := readContentCatalogWithTree(ctx, canonical, nil, tree)
	if err != nil {
		return "", err
	}
	secondBudget := &captureBudget{fileLimit: maxInventoryFiles}
	if first.Entries == nil && secondCatalog.independentPaths(ctx) {
		compact.compare = true
		second, err := scanContentCatalog(ctx, canonical, scopes, nil, 0, secondBudget, secondCatalog, nil, &compact)
		if err != nil {
			return "", err
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return contentFingerprint(second, compact.entries), ctx.Err()
	}
	if first.Entries == nil {
		// A path overlap or Gitlink appeared in the second catalog. Restore
		// the exact first observation, including tombstones, for comparison.
		first.Entries = make(map[string]ContentEntry, len(compact.names))
		for index, path := range compact.names {
			first.Entries[path] = compact.facts[index].entry()
		}
	}
	second, err := captureContentCatalog(ctx, canonical, scopes, nil, 0, secondBudget, secondCatalog, nil)
	if err != nil {
		return "", err
	}
	if !maps.Equal(first.Entries, second.Entries) {
		return "", errors.New("content source changed during capture")
	}
	return second.fingerprint(), ctx.Err()
}
