package maintenance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const projectCache = ".tenetora/.cache"
const maxCacheEntries = 100000
const maxCacheDirectory = 10000
const maxReferenceBytes = 4 * 1024 * 1024

type CacheEntry struct {
	Path              string   `json:"path"`
	Generator         string   `json:"generator"`
	Disposition       string   `json:"disposition"`
	KeepReasons       []string `json:"keep_reasons"`
	Referenced        bool     `json:"referenced"`
	Worktrees         int      `json:"worktrees"`
	LogicalBytes      int64    `json:"logical_bytes"`
	AllocatedBytes    *int64   `json:"allocated_bytes"`
	RegularFiles      int      `json:"regular_files"`
	RedirectedEntries int      `json:"redirected_entries"`
	Complete          bool     `json:"complete"`
	VisitedEntries    int      `json:"visited_entries"`
}

type CacheCandidate struct {
	Path           string `json:"path"`
	Reason         string `json:"reason"`
	Bytes          int64  `json:"bytes"`
	ReviewRequired bool   `json:"review_required"`
}

type CachePlan struct {
	Version                    int              `json:"version"`
	Status                     string           `json:"status"`
	Operation                  string           `json:"operation"`
	Scope                      string           `json:"scope"`
	ReadOnly                   bool             `json:"read_only"`
	Entries                    []CacheEntry     `json:"entries"`
	Candidates                 []CacheCandidate `json:"candidates"`
	Remove                     []string         `json:"remove"`
	ReferenceInventoryComplete bool             `json:"reference_inventory_complete"`
	LogicalBytes               int64            `json:"logical_bytes"`
	Limitations                []string         `json:"limitations"`
}

type cacheWorktree struct {
	root     string
	prunable bool
}

var reportArchiveName = lazypattern.New("^\\d{8}T\\d{6}Z-(code-reviewer|codebase-scout|security-auditor|implementer)-[0-9a-f]{16}\\.md$")

func InspectCache(ctx context.Context, root, home string, now time.Time) (CachePlan, error) {
	store, err := safeio.OpenInput(root)
	if err != nil {
		return CachePlan{}, err
	}
	defer store.Close()
	directory, err := store.ReadDirBounded(ctx, projectCache, maxCacheDirectory)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return CachePlan{}, err
	}
	plan := CachePlan{Version: 1, Status: "planned", Operation: "cleanup", Scope: "project-cache",
		ReadOnly: true, Entries: []CacheEntry{}, Candidates: []CacheCandidate{}, Remove: []string{},
		Limitations: []string{"incomplete sizes are lower bounds", "candidates require human review", "unknown, referenced, redirected and Git worktree resources are preserved"}}
	refs, referencesComplete := cacheReferences(ctx, store, home)
	worktrees, treesComplete := cacheWorktrees(ctx, store.Path())
	plan.ReferenceInventoryComplete = referencesComplete && treesComplete
	walkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	remaining := maxCacheEntries
	for _, child := range directory {
		name := path.Join(projectCache, child.Name())
		row := CacheEntry{Path: name, Generator: "unknown", Disposition: "preserve", Complete: true}
		switch child.Name() {
		case "hook-timing":
			row.Generator = "hook-timing"
		case "subagents":
			row.Generator = "delegation"
		}
		walkCache(walkCtx, store, name, child, &row, &remaining)
		if row.RedirectedEntries != 0 {
			row.KeepReasons = append(row.KeepReasons, "redirected-entry; target was not followed")
		}
		for _, tree := range worktrees {
			if !coversCachePath(filepath.Join(store.Path(), filepath.FromSlash(name)), tree.root) {
				continue
			}
			row.Worktrees++
			if tree.prunable {
				row.KeepReasons = append(row.KeepReasons, "prunable-worktree-registration; explicit Git review required")
				continue
			}
			status, err := cacheGit(walkCtx, tree.root, "status", "--porcelain=v1", "--untracked-files=all")
			if err != nil || len(bytes.TrimSpace(status)) != 0 {
				row.KeepReasons = append(row.KeepReasons, "git-worktree-dirty")
			} else {
				row.KeepReasons = append(row.KeepReasons, "git-worktree; preserve until explicit lifecycle review")
			}
		}
		row.Referenced = cachePathReferenced(name, refs)
		if row.Referenced {
			row.KeepReasons = append(row.KeepReasons, "referenced-by-governance-state; validity is not inferred from a label")
		}
		if !plan.ReferenceInventoryComplete {
			row.KeepReasons = append(row.KeepReasons, "reference-inventory-incomplete")
		}
		if row.Generator == "delegation" && row.Worktrees == 0 && row.Complete && plan.ReferenceInventoryComplete {
			plan.Candidates = append(plan.Candidates, cacheArchiveCandidates(walkCtx, store, name, refs, now)...)
		}
		if len(row.KeepReasons) == 0 {
			row.KeepReasons = []string{"ownership-or-terminal-lifecycle-not-proven; preserve"}
		}
		plan.LogicalBytes += row.LogicalBytes
		plan.Entries = append(plan.Entries, row)
	}
	if err := ctx.Err(); err != nil {
		return CachePlan{}, err
	}
	return plan, nil
}

func walkCache(ctx context.Context, store *safeio.Store, name string, entry fs.DirEntry, row *CacheEntry, remaining *int) {
	if *remaining == 0 || ctx.Err() != nil {
		row.Complete = false
		return
	}
	*remaining = *remaining - 1
	row.VisitedEntries++
	mode, err := store.EntryMode(ctx, name)
	if err != nil {
		row.Complete = false
		return
	}
	info, err := entry.Info()
	if err != nil {
		row.Complete = false
		return
	}
	row.LogicalBytes += info.Size()
	if allocated, ok := cacheAllocated(info); ok {
		if row.AllocatedBytes == nil {
			row.AllocatedBytes = new(int64)
		}
		*row.AllocatedBytes += allocated
	}
	switch {
	case mode&fs.ModeSymlink != 0:
		row.RedirectedEntries++
	case mode.IsDir():
		children, err := store.ReadDirBounded(ctx, name, min(*remaining, maxCacheDirectory))
		if err != nil {
			row.Complete = false
			return
		}
		for _, child := range children {
			walkCache(ctx, store, path.Join(name, child.Name()), child, row, remaining)
		}
	case mode.IsRegular():
		if _, err := store.EntryKind(name); err != nil {
			row.Complete = false
			return
		}
		row.RegularFiles++
	default:
		row.Complete = false
	}
}

func coversCachePath(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func cachePathReferenced(name string, refs map[string]bool) bool {
	if runtime.GOOS == "windows" {
		name = strings.ToLower(name)
	}
	for ref := range refs {
		if name == ref || strings.HasPrefix(name, ref+"/") || strings.HasPrefix(ref, name+"/") {
			return true
		}
	}
	return false
}

func cacheReferences(ctx context.Context, store *safeio.Store, home string) (map[string]bool, bool) {
	refs := map[string]bool{}
	complete := true
	add := func(value string) {
		value = strings.ReplaceAll(value, "\\", "/")
		root := filepath.ToSlash(store.Path()) + "/"
		if runtime.GOOS == "windows" {
			value, root = strings.ToLower(value), strings.ToLower(root)
		}
		value = path.Clean(strings.TrimPrefix(value, root))
		if value == projectCache || strings.HasPrefix(value, projectCache+"/") {
			refs[value] = true
		}
	}
	var walk func(any)
	walk = func(value any) {
		switch typed := value.(type) {
		case string:
			add(typed)
		case []any:
			for _, item := range typed {
				walk(item)
			}
		case map[string]any:
			for _, item := range typed {
				walk(item)
			}
		}
	}
	decode := func(raw []byte) {
		var record map[string]any
		if err := strictjson.DecodeBounded(raw, &record, maxReferenceBytes); err != nil || record == nil {
			complete = false
			return
		}
		walk(record)
	}
	for _, name := range []string{
		".tenetora/state/loop-state.json", ".tenetora/state/current-evidence.json",
		".tenetora/state/current-alignment.json", ".tenetora/state/aggregate-claim.json",
		".tenetora/state/features.json", ".tenetora/state/delegation-state.json",
		".tenetora/state/go-v1/control.json", ".tenetora/state/go-v1/alignment/current.json",
		".tenetora/state/go-v1/features/state.json", ".tenetora/state/go-v1/aggregate-binding/state.json",
	} {
		raw, err := store.ReadFile(name, maxReferenceBytes)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			complete = false
			continue
		}
		decode(raw)
	}
	if !legacyCacheHistory(ctx, store, walk) {
		complete = false
	}
	retained, err := history.ReadRetained(ctx, store)
	if err != nil || retained.Status == "invalid" {
		complete = false
	} else {
		for _, event := range retained.Events {
			raw, err := json.Marshal(event)
			if err != nil {
				complete = false
				break
			}
			decode(raw)
		}
	}
	if home != "" {
		add(home)
		if !cacheRuntimeReferences(ctx, home, add) {
			complete = false
		}
	}
	return refs, complete
}

func cacheRuntimeReferences(ctx context.Context, home string, add func(string)) bool {
	store, err := safeio.OpenInput(home)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	defer store.Close()
	add(store.Path())
	complete := true
	for _, name := range []string{"current", "source", "source/tenetora", "runtime/python"} {
		if name == "source/tenetora" {
			// POSIX Go uses a top-level source link and Windows Go uses a
			// source record. Only the legacy ordinary directory has this leaf.
			kind, err := store.EntryMode(ctx, "source")
			if err != nil || !kind.IsDir() {
				continue
			}
		}
		mode, err := store.EntryMode(ctx, name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			complete = false
		case mode&fs.ModeSymlink != 0:
			link, err := store.ReadLink(name)
			if err != nil {
				complete = false
				continue
			}
			if !filepath.IsAbs(link) {
				link = filepath.Join(store.Path(), filepath.Dir(name), link)
			}
			add(link)
			target, err := filepath.EvalSymlinks(link)
			if err != nil {
				complete = false
				continue
			}
			add(target)
		case mode.IsRegular():
			raw, err := store.ReadFile(name, 4096)
			if err != nil {
				complete = false
				continue
			}
			if name == "runtime/python" {
				value := strings.TrimSpace(string(raw))
				if !filepath.IsAbs(value) {
					complete = false
					continue
				}
				add(value)
				target, err := filepath.EvalSymlinks(value)
				if err != nil {
					complete = false
					continue
				}
				add(target)
			} else if _, err := nativeinstall.DecodeStoreCurrent(raw); err != nil {
				complete = false
			}
		default:
			if _, err := store.EntryKind(name); err != nil || name == "runtime/python" {
				complete = false
			}
		}
	}
	return complete
}

func cacheArchiveCandidates(ctx context.Context, store *safeio.Store, name string, refs map[string]bool, now time.Time) []CacheCandidate {
	archive := name + "/archive"
	entries, err := store.ReadDirBounded(ctx, archive, maxCacheDirectory)
	if err != nil {
		return nil
	}
	var result []CacheCandidate
	cutoff := now.Add(-7 * 24 * time.Hour)
	for _, entry := range entries {
		if !reportArchiveName.MatchString(entry.Name()) || !entry.Type().IsRegular() {
			continue
		}
		name := path.Join(archive, entry.Name())
		if cachePathReferenced(name, refs) {
			continue
		}
		mode, err := store.EntryMode(ctx, name)
		if err != nil || !mode.IsRegular() {
			continue
		}
		info, err := entry.Info()
		if err == nil && info.ModTime().Before(cutoff) {
			result = append(result, CacheCandidate{name, "delegation archive exceeded existing seven-day retention", info.Size(), true})
		}
	}
	return result
}

func cacheWorktrees(ctx context.Context, root string) ([]cacheWorktree, bool) {
	raw, err := cacheGit(ctx, root, "worktree", "list", "--porcelain", "-z")
	if err != nil {
		return nil, false
	}
	var trees []cacheWorktree
	for _, field := range strings.Split(string(raw), "\x00") {
		if tree, present := strings.CutPrefix(field, "worktree "); present {
			if !filepath.IsAbs(tree) {
				return nil, false
			}
			trees = append(trees, cacheWorktree{root: filepath.Clean(tree)})
		} else if strings.HasPrefix(field, "prunable") && len(trees) != 0 {
			trees[len(trees)-1].prunable = true
		}
	}
	return trees, len(trees) != 0
}

type cacheGitOutput struct{ bytes.Buffer }

func (b *cacheGitOutput) Write(p []byte) (int, error) {
	if len(p) > maxReferenceBytes-b.Len() {
		return 0, errors.New("Git cache inventory output exceeded limit")
	}
	return b.Buffer.Write(p)
}

func cacheGit(ctx context.Context, root string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "git", append([]string{"--no-replace-objects", "--no-optional-locks", "-C", root, "-c", "core.fsmonitor=false"}, args...)...)
	command.Env = source.OfflineGitEnv(source.RepositoryEnv())
	var output cacheGitOutput
	command.Stdout = &output
	if err := command.Run(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
