package governance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"path"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type legacyFile struct {
	Path      string
	Raw       []byte
	Mode      fs.FileMode
	Directory bool
}
type legacyTree []legacyFile

func captureLegacyTree(ctx context.Context, store *safeio.Store, directory string) (legacyTree, error) {
	// The same safety contract also applies when verifying a retired original.
	entries, err := inspectTreeAt(ctx, store, directory, false)
	if err != nil {
		return nil, err
	}
	rootMode, err := store.EntryKind(directory)
	if err != nil {
		return nil, err
	}
	result := legacyTree{{Path: "", Mode: rootMode.Perm(), Directory: true}}
	total := 0
	for _, entry := range entries {
		file := legacyFile{Path: strings.TrimPrefix(entry.Path, directory+"/"), Mode: entry.Mode.Perm(), Directory: entry.Mode.IsDir()}
		if !file.Directory {
			file.Raw, err = store.ReadFile(entry.Path, maxInitFileBytes)
			if err != nil {
				return nil, err
			}
			total += len(file.Raw)
		}
		if total > 32*1024*1024 {
			return nil, errors.New("legacy source exceeds native migration byte bound")
		}
		result = append(result, file)
	}
	return result, ctx.Err()
}
func legacyTreeDigest(tree legacyTree) string {
	var out strings.Builder
	for _, entry := range tree {
		fmt.Fprintf(&out, "%q:%o:%t:%s\n", entry.Path, entry.Mode, entry.Directory, digest(entry.Raw))
	}
	return digest([]byte(out.String()))
}
func legacyAdapterPath(relative string) bool {
	return slices.Contains(rootAdapters, relative) || sourceEntrypointPath(relative) || relative == ".git/info/exclude"
}
func legacyAdapterInputs(ctx context.Context, store *safeio.Store) ([]legacyFile, error) {
	paths := append(slices.Clone(rootAdapters), ".gitignore")
	if kind, err := store.EntryKind(".git"); err == nil && kind.IsDir() {
		paths = append(paths, ".git/info/exclude")
	}
	for _, directory := range []string{".cursor/rules", ".claude/rules"} {
		entries, err := store.ReadDirBounded(ctx, directory, 1000)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			suffix := ".md"
			if directory == ".cursor/rules" {
				suffix = ".mdc"
			}
			if strings.HasSuffix(entry.Name(), suffix) {
				paths = append(paths, directory+"/"+entry.Name())
			}
		}
	}
	slices.Sort(paths)
	result := []legacyFile{}
	for _, relative := range paths {
		raw, mode, exists, err := readInitVersion(store, relative)
		if err != nil {
			return nil, err
		}
		if !exists {
			result = append(result, legacyFile{Path: relative})
			continue
		}
		if len(raw) > 512000 {
			return nil, errors.New("legacy adapter exceeds migration bound")
		}
		result = append(result, legacyFile{Path: relative, Raw: raw, Mode: mode})
	}
	return result, ctx.Err()
}

func rewriteLegacyText(text string) string {
	updated, _ := rewriteLegacyTextReport(text, false)
	return updated
}
func preserveLegacySemantics(relative string) bool {
	for _, preserved := range []string{"manifest.json", "state/alignment-session.json", "state/alignment-sessions", "state/alignment-history", "state/alignment-lifecycle.json", "state/benchmark-history.json", "state/change-impact.json", "state/current-alignment.json", "state/completion-commits", "state/verification-runs", "state/delegation-state.json", "state/governance-trail.json", "state/loop-state.json", "state/score-history.json", "changes/archive", "changes/backups"} {
		if relative == preserved || strings.HasPrefix(relative, preserved+"/") {
			return true
		}
	}
	return strings.HasPrefix(relative, "changes/") && path.Base(relative) != "INDEX.md" && path.Base(relative) != "README.md" && !strings.Contains("/"+relative+"/", "/update-candidates/") && (strings.EqualFold(legacyTextExtension(relative), ".md") || strings.Contains(path.Base(relative), "migration-plan"))
}

// Python Path.suffix treats a single leading dot as a basename, while Go's
// path.Ext treats it as an extension. Governance dotfiles follow the baseline.
func legacyTextExtension(relative string) string {
	base := path.Base(relative)
	if strings.HasPrefix(base, ".") && strings.Count(base, ".") == 1 {
		return ""
	}
	return path.Ext(relative)
}
func rewrittenLegacyFile(file legacyFile) []byte {
	if file.Path == "state/current-alignment.json" {
		return rewriteLegacyHandoffLocator(file.Raw)
	}
	if preserveLegacySemantics(file.Path) || !utf8.Valid(file.Raw) || !slices.Contains([]string{"", ".json", ".md", ".mdc", ".py", ".sh", ".toml", ".txt", ".yaml", ".yml"}, strings.ToLower(legacyTextExtension(file.Path))) {
		return file.Raw
	}
	return []byte(rewriteLegacyText(string(file.Raw)))
}

var legacyHandoffLocator = lazypattern.New(`"handoff_relative_path"\s*:\s*("(?:\\.|[^"\\])*")`)

func rewriteLegacyHandoffLocator(raw []byte) []byte {
	var object map[string]json.RawMessage
	var original string
	if strictjson.Decode(raw, &object) != nil || object == nil || json.Unmarshal(object["handoff_relative_path"], &original) != nil {
		return raw
	}
	matches := legacyHandoffLocator.FindAllSubmatchIndex(raw, 2)
	if len(matches) != 1 {
		return raw
	}
	index := matches[0]
	var relative string
	if json.Unmarshal(raw[index[2]:index[3]], &relative) != nil || relative != original || !strings.HasPrefix(relative, Legacy+"/docs/plans/") || !strings.HasSuffix(relative, ".md") || !validReference(relative) {
		return raw
	}
	updated, _ := json.Marshal(Canonical + strings.TrimPrefix(relative, Legacy))
	out := append([]byte{}, raw[:index[2]]...)
	out = append(out, updated...)
	return append(out, raw[index[3]:]...)
}

func legacyPrivatePath(relative string) bool {
	if !strings.HasPrefix(relative, Canonical+"/") {
		return false
	}
	relative = strings.TrimPrefix(relative, Canonical+"/")
	for _, pattern := range strings.Split(strings.TrimSpace(privateInitIgnore), "\n") {
		if strings.HasSuffix(pattern, "/") {
			name := strings.TrimSuffix(pattern, "/")
			if relative == name || strings.HasPrefix(relative, name+"/") {
				return true
			}
		} else if matched, _ := path.Match(pattern, relative); matched {
			return true
		}
	}
	return false
}

// Deeper ignore files may override the root's masks. Preserve authored bytes
// and append the relevant native private patterns at each copied ancestor.
func legacyPrivateIgnore(relative string, raw []byte) []byte {
	if path.Base(relative) != ".gitignore" {
		return raw
	}
	directory := strings.TrimSuffix(relative, ".gitignore")
	var masks strings.Builder
	for _, mask := range strings.Split(strings.TrimSpace(privateInitIgnore), "\n") {
		if directory == "" {
			masks.WriteString(mask + "\n")
		} else if strings.HasPrefix(mask, directory) {
			masks.WriteString(strings.TrimPrefix(mask, directory) + "\n")
		} else if !strings.Contains(strings.TrimSuffix(mask, "/"), "/") {
			masks.WriteString(mask + "\n")
		}
	}
	if masks.Len() == 0 {
		return raw
	}
	out := append([]byte{}, raw...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return append(out, []byte(masks.String())...)
}
func legacyIgnore(text string, preserved, tracked bool) string {
	lines := strings.SplitAfter(text, "\n")
	present := false
	for _, line := range lines {
		if slices.Contains([]string{Canonical, Canonical + "/", "/" + Canonical + "/"}, strings.TrimSpace(line)) {
			present = true
		}
	}
	var out strings.Builder
	for _, line := range lines {
		stripped := strings.TrimSpace(line)
		if !slices.Contains([]string{Legacy, Legacy + "/", "/" + Legacy + "/"}, stripped) {
			out.WriteString(line)
			continue
		}
		newline := "\n"
		if strings.HasSuffix(line, "\r\n") {
			newline = "\r\n"
		}
		prefix := ""
		if strings.HasPrefix(stripped, "/") {
			prefix = "/"
		}
		if preserved || !tracked {
			if !preserved {
				suffix := ""
				if strings.HasSuffix(line, "\n") {
					suffix = newline
				}
				out.WriteString(prefix + Canonical + "/" + suffix)
			} else {
				out.WriteString(line)
				if !tracked && !present {
					if !strings.HasSuffix(line, "\n") {
						out.WriteString(newline)
					}
					out.WriteString(prefix + Canonical + "/" + newline)
					present = true
				}
			}
		}
	}
	return out.String()
}

func legacyCopyMode(original fs.FileMode) fs.FileMode {
	if runtime.GOOS == "windows" {
		// The new file uses the native private DACL. The original mode or
		// access profile is recorded separately for recovery.
		return 0600
	}
	return original
}

func legacyMigrationWrites(tree legacyTree, adapters []legacyFile, value Classification, id string, tracked bool, now time.Time) ([]initWrite, error) {
	writes := []initWrite{}
	seen := map[string]bool{}
	for _, file := range tree {
		if file.Directory || file.Path == "manifest.json" {
			continue
		}
		top := strings.Split(file.Path, "/")[0]
		if value.Status != "legacy-owned" && (!slices.Contains(knownTop, top) || top == ".cache" || top == "tmp") {
			continue
		}
		relative := file.Path
		// Historical bytes resembling Go execution state cannot become native authority.
		if relative == "state/go-v1" || strings.HasPrefix(relative, "state/go-v1/") {
			relative = "changes/backups/" + id + "/legacy-native-state/" + strings.TrimPrefix(relative, "state/")
		}
		if strings.HasPrefix(relative, "skills/agent-harness") && strings.Count(relative, "/") == 1 && strings.HasSuffix(relative, ".md") {
			candidate := strings.Replace(relative, "skills/agent-harness", "skills/tenetora", 1)
			if !slices.ContainsFunc(tree, func(other legacyFile) bool { return other.Path == candidate }) {
				relative = candidate
			}
		}
		target := Canonical + "/" + relative
		if seen[target] {
			return nil, errors.New("legacy migration target collision")
		}
		seen[target] = true
		after := rewrittenLegacyFile(file)
		if strings.HasPrefix(file.Path, "state/go-v1/") {
			after = file.Raw
		}
		if !preserveLegacySemantics(file.Path) && !strings.HasPrefix(file.Path, "state/go-v1/") {
			after = legacyPrivateIgnore(relative, after)
		}
		skillSource := ""
		if relative != file.Path && strings.HasPrefix(file.Path, "skills/agent-harness") {
			skillSource = Legacy + "/" + file.Path
		}
		writes = append(writes, initWrite{Path: target, After: after, AfterMode: legacyCopyMode(file.Mode), legacySkillSource: skillSource})
	}
	if !seen[Canonical+"/.gitignore"] {
		writes = append(writes, initWrite{Path: Canonical + "/.gitignore", After: []byte(privateInitIgnore), AfterMode: 0600})
	}
	for _, file := range adapters {
		if file.Mode == 0 && file.Raw == nil {
			continue
		}
		if !utf8.Valid(file.Raw) {
			return nil, errors.New("legacy adapter encoding is invalid")
		}
		updated := rewriteLegacyText(string(file.Raw))
		if file.Path == ".gitignore" || file.Path == ".git/info/exclude" {
			updated = legacyIgnore(string(file.Raw), value.Status != "legacy-owned", tracked)
		}
		if updated == string(file.Raw) {
			continue
		}
		writes = append(writes, initWrite{Path: file.Path, Before: file.Raw, After: []byte(updated), BeforePresent: true, BeforeMode: file.Mode, AfterMode: file.Mode, LegacyAdapter: file.Path != ".gitignore"})
	}
	manifest := map[string]any{}
	for _, file := range tree {
		if file.Path == "manifest.json" {
			_ = json.Unmarshal(file.Raw, &manifest)
			break
		}
	}
	if manifest == nil {
		manifest = map[string]any{}
	}
	manifest["schema_version"], manifest["product"], manifest["layout"], manifest["layout_version"] = 1, "tenetora", Canonical, 1
	manifest["ownership"] = map[string]string{"ecosystem": "tenetora", "project_content_policy": "preserve-project-owned"}
	projectID := value.ProjectID
	if projectID == "" {
		if existing, ok := manifest["project_id"].(string); ok && strings.TrimSpace(existing) != "" {
			projectID = existing
		}
	}
	if projectID == "" {
		projectID = "tn-" + strings.TrimPrefix(id, "ginit-")[:20]
	}
	manifest["project_id"], manifest["semantic_review_status"], manifest["updated_at"] = projectID, "required", now.UTC().Format(time.RFC3339)
	manifest["migration"] = map[string]any{"classification": value.Status, "source_fingerprint": value.SourceFingerprint, "source_layout": Legacy, "transaction_id": id, "native_version": buildinfo.Version, "historical_execution_authority": false}
	delete(manifest, "defaults_version") // no fresh semantic approval of copied defaults
	writes = append(writes, initWrite{Path: Canonical + "/manifest.json", After: jsonDocument(manifest), AfterMode: 0600})
	slices.SortStableFunc(writes, func(a, b initWrite) int {
		if a.Path == Canonical+"/manifest.json" {
			return 1
		}
		if b.Path == Canonical+"/manifest.json" {
			return -1
		}
		if a.LegacyAdapter != b.LegacyAdapter {
			if a.LegacyAdapter {
				return 1
			}
			return -1
		}
		return strings.Compare(a.Path, b.Path)
	})
	total := 0
	for _, write := range writes {
		if len(write.After) > maxInitFileBytes {
			return nil, errors.New("migration output exceeds file bound")
		}
		total += len(write.Before) + len(write.After)
	}
	if len(writes) > 512 || total > 32*1024*1024 {
		return nil, errors.New("migration exceeds native transaction resource bound")
	}
	return writes, nil
}
