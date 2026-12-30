package governance

import (
	"context"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

const changesRoot = Canonical + "/changes"
const changesIndex = changesRoot + "/INDEX.md"

var candidateDirectory = lazypattern.New(`^gup-[0-9a-f]{32}$`)
var changeGeneration = lazypattern.New(`ginit-[0-9a-f]{32}`)

type changeArtifact struct {
	Path, Category, Group, ActivePath string
	Archived                          bool
}

func changeCategory(name string) string {
	switch {
	case strings.HasSuffix(name, "-extraction-evidence.json"), strings.HasSuffix(name, "-extraction-report.md"):
		return "evidence"
	case strings.HasSuffix(name, "-update-report.md"), strings.HasSuffix(name, "-update-report.json"), strings.HasSuffix(name, "-update-diff.patch"):
		return "update"
	case strings.Contains(name, "-migration-plan") && (strings.HasSuffix(name, ".md") || strings.HasSuffix(name, ".json")):
		return "migration"
	case strings.HasSuffix(name, "-recap.md"), strings.HasSuffix(name, "-repair-report.md"):
		return "recap"
	case strings.HasSuffix(name, "-harness-bootstrap.md"):
		return "bootstrap"
	}
	return ""
}
func candidatePath(relative string) bool {
	if !validReference(relative) || !strings.HasPrefix(relative, changesRoot+"/update-candidates/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(relative, changesRoot+"/update-candidates/"), "/")
	return len(parts) >= 2 && candidateDirectory.MatchString(parts[0]) && (parts[1] == "harness" && len(parts) >= 3 || len(parts) == 2 && (parts[1] == "AGENTS.md" || parts[1] == "CLAUDE.md" || parts[1] == "CLAUDE.local.md"))
}
func classifyChange(relative string) (changeArtifact, bool) {
	info := changeArtifact{Path: relative, ActivePath: relative}
	if !validReference(relative) || !strings.HasPrefix(relative, changesRoot+"/") {
		return info, false
	}
	short := strings.TrimPrefix(relative, changesRoot+"/")
	if strings.HasPrefix(short, "archive/") {
		info.Archived = true
		short = strings.TrimPrefix(short, "archive/")
		parts := strings.SplitN(short, "/", 2)
		if len(parts) != 2 {
			return info, false
		}
		info.Category = parts[0]
		short = parts[1]
	}
	if info.Category == "update-candidates" || !info.Archived && strings.HasPrefix(short, "update-candidates/") {
		if !info.Archived {
			short = strings.TrimPrefix(short, "update-candidates/")
		}
		info.ActivePath = changesRoot + "/update-candidates/" + short
		if !candidatePath(info.ActivePath) {
			return info, false
		}
		info.Category = "update-candidates"
		info.Group = strings.SplitN(short, "/", 2)[0]
		return info, true
	}
	if strings.Contains(short, "/") {
		return info, false
	}
	category := changeCategory(short)
	if category == "" || info.Archived && category != info.Category {
		return info, false
	}
	info.Category = category
	info.ActivePath = changesRoot + "/" + short
	info.Group = changeGeneration.FindString(short)
	if info.Group == "" {
		info.Group = strings.TrimSuffix(short, path.Ext(short))
		for _, marker := range []string{"-extraction-evidence", "-extraction-report", "-update-report", "-update-diff", "-migration-plan", "-recap", "-repair-report", "-harness-bootstrap"} {
			info.Group = strings.Replace(info.Group, marker, "", 1)
		}
	}
	return info, true
}
func changeManagedPath(relative string) bool { _, ok := classifyChange(relative); return ok }

// Metadata-only, bounded inventory. Unknown files and redirected leaves are
// listed but never opened or adopted as native generated artifacts.
func inventoryChanges(ctx context.Context, store *safeio.Store) (map[string]string, error) {
	result := map[string]string{}
	pending := []string{changesRoot}
	for len(pending) > 0 {
		relative := pending[0]
		pending = pending[1:]
		entries, err := store.ReadDirBounded(ctx, relative, 10000)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if strings.HasPrefix(entry.Name(), ".tenetora-") {
				continue
			}
			child := relative + "/" + entry.Name()
			if !validReference(child) || publicFact(child) != child {
				return nil, errors.New("change inventory path is not representable safely")
			}
			if entry.IsDir() {
				if strings.Count(child, "/") > 20 {
					return nil, errors.New("change artifact inventory exceeds depth bound")
				}
				pending = append(pending, child)
				result[child] = "directory"
			} else if entry.Type().IsRegular() {
				result[child] = "file"
			} else {
				result[child] = "preserved-special"
			}
			if len(result) > 20000 {
				return nil, errors.New("change artifact inventory exceeds entry bound")
			}
		}
	}
	return result, nil
}
func archiveChangePath(info changeArtifact) string {
	if info.Category == "update-candidates" {
		return changesRoot + "/archive/update-candidates/" + strings.TrimPrefix(info.ActivePath, changesRoot+"/update-candidates/")
	}
	return changesRoot + "/archive/" + info.Category + "/" + path.Base(info.Path)
}
func renderChangeIndex(view map[string]string, owned map[string]initDerivedVersion, current map[string]bool) []byte {
	var out strings.Builder
	out.WriteString("# Harness Changes Index\n\nRead current evidence through `.tenetora/state/current-evidence.json`. Archived data is history, not execution authority.\n\n| Category | Active artifacts | Archived artifacts |\n| --- | --- | --- |\n")
	for _, category := range []string{"evidence", "update", "migration", "recap", "bootstrap", "update-candidates"} {
		active, archived := []string{}, []string{}
		for relative, kind := range view {
			if kind != "file" {
				continue
			}
			info, ok := classifyChange(relative)
			if !ok || info.Category != category {
				continue
			}
			label := sourceCodeSpan(strings.TrimPrefix(relative, changesRoot+"/"))
			if current[relative] {
				label += " (current)"
			}
			if _, ok := owned[relative]; !ok {
				label += " (preserved; no native ownership)"
			}
			if info.Archived {
				archived = append(archived, label)
			} else {
				active = append(active, label)
			}
		}
		slices.Sort(active)
		slices.Sort(archived)
		if len(active) == 0 {
			active = []string{"None"}
		}
		if len(archived) == 0 {
			archived = []string{"None"}
		}
		fmt.Fprintf(&out, "| %s | %s | %s |\n", category, strings.Join(active, ", "), strings.Join(archived, ", "))
	}
	out.WriteString("\nRecovery backups under `backups/` are preserved. Unknown or user-modified files are not automatically removed. Empty directories may remain.\n")
	return []byte(out.String())
}
