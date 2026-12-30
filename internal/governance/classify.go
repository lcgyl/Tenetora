package governance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type Signal struct {
	Family string `json:"family"`
	Code   string `json:"code"`
	Path   string `json:"path"`
}
type Classification struct {
	Format                string   `json:"format"`
	Status                string   `json:"status"`
	Confidence            int      `json:"confidence"`
	Source                string   `json:"source"`
	Destination           string   `json:"destination"`
	Families              []string `json:"evidence_families"`
	Signals               []Signal `json:"signals"`
	Foreign               []Signal `json:"foreign_signals"`
	Unknown               []string `json:"unknown_top_level"`
	ProjectID             string   `json:"project_id,omitempty"`
	SourceFingerprint     string   `json:"source_fingerprint,omitempty"`
	Code                  string   `json:"code"`
	AuthorizationEligible bool     `json:"authorization_eligible"`
}

var familyWeights = map[string]int{"explicit_identity": 35, "machine_registration": 25, "state_schema": 25, "provenance": 20, "managed_content": 20, "cross_file_integrity": 15, "project_entrypoint": 15, "structure": 10}
var knownTop = []string{".cache", ".gitignore", "INDEX.md", "README.md", "agents", "automation", "changes", "docs", "guardrails", "local", "manifest.json", "profile.json", "rules", "skills", "state", "templates", "tmp", "wiki", "workflows"}
var rootAdapters = []string{"AGENTS.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", "ZCODE.md", ".github/copilot-instructions.md"}

func classification(status, code string) Classification {
	return Classification{Format: "tenetora-go-governance-classification-v1", Status: status, Code: code, Source: Legacy, Destination: Canonical, Families: []string{}, Signals: []Signal{}, Foreign: []Signal{}, Unknown: []string{}}
}
func addSignal(value *Classification, family, code, relative string) {
	value.Signals = append(value.Signals, Signal{family, code, relative})
}
func textAt(store *safeio.Store, relative string, limit int64) string {
	raw, err := store.ReadFile(relative, limit)
	if err != nil || !utf8.Valid(raw) {
		return ""
	}
	return string(raw)
}
func objectAt(store *safeio.Store, relative string) map[string]json.RawMessage {
	raw, err := store.ReadFile(relative, strictjson.MaxBytes)
	if err != nil {
		return nil
	}
	var result map[string]json.RawMessage
	if strictjson.Decode(raw, &result) != nil {
		return nil
	}
	return result
}
func stringField(value map[string]json.RawMessage, key string) string {
	var result string
	_ = json.Unmarshal(value[key], &result)
	return result
}
func objectField(value map[string]json.RawMessage, key string) map[string]json.RawMessage {
	var result map[string]json.RawMessage
	if strictjson.Decode(value[key], &result) != nil {
		return nil
	}
	return result
}
func digest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func validReference(raw string) bool {
	if raw == "" || !utf8.ValidString(raw) || strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "\\:\x00") {
		return false
	}
	for _, part := range strings.Split(raw, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}
func containsAny(text string, values ...string) bool {
	for _, value := range values {
		if strings.Contains(text, value) {
			return true
		}
	}
	return false
}

// Classify reads bounded project-owned facts. Optional home supplies only a
// path inventory ownership hint, not old execution authority. It is explicit
// so engineering callers cannot accidentally scan the real user's home.
func Classify(ctx context.Context, root, home string) (Classification, error) {
	if err := ctx.Err(); err != nil {
		return Classification{}, err
	}
	store, err := openClassificationRoot(root)
	if err != nil {
		return classification("unsafe", "project-root-unavailable"), ctx.Err()
	}
	defer store.Close()
	return classifyAtStore(ctx, store, home)
}
func classifyAtStore(ctx context.Context, store *safeio.Store, home string) (Classification, error) {
	root := store.Path()
	_, canonicalErr := store.EntryKind(Canonical)
	canonicalExists := !errors.Is(canonicalErr, fs.ErrNotExist)
	if canonicalExists {
		if _, err := inspectTree(ctx, store, Canonical, true); err != nil {
			return classification("canonical-invalid", "canonical-tree-unsafe"), ctx.Err()
		}
		raw, err := store.ReadFile(Canonical+"/manifest.json", strictjson.MaxBytes)
		if err != nil {
			return classification("canonical-invalid", "canonical-manifest-missing"), ctx.Err()
		}
		manifest, err := ParseManifest(raw)
		if err != nil {
			return classification("canonical-invalid", "canonical-manifest-invalid"), ctx.Err()
		}
		if _, err := store.EntryKind(Legacy); errors.Is(err, fs.ErrNotExist) {
			value := classification("canonical", "canonical-ready")
			value.Source = Canonical
			value.Confidence = 100
			value.ProjectID = manifest.ProjectID
			return value, ctx.Err()
		}
		legacy, err := classifyLegacy(ctx, store, root, home)
		if err != nil {
			return legacy, err
		}
		legacy.Confidence = 100
		legacy.ProjectID = manifest.ProjectID
		if legacy.Status == "foreign" {
			legacy.Status = "canonical-with-foreign"
			legacy.Code = "unrelated-legacy-preserved"
		} else if slices.Contains([]string{"legacy-mixed", "legacy-ambiguous"}, manifest.MigrationClass) && manifest.SourceFingerprint != "" && manifest.SourceFingerprint == legacy.SourceFingerprint {
			legacy.Status = "canonical-with-preserved-legacy"
			legacy.Code = "reviewed-legacy-unchanged"
		} else {
			legacy.Status = "coexistence"
			legacy.Code = "owned-or-changed-legacy-conflict"
		}
		return legacy, ctx.Err()
	}
	if _, err := store.EntryKind(Legacy); errors.Is(err, fs.ErrNotExist) {
		return classification("absent", "no-governance"), ctx.Err()
	}
	return classifyLegacy(ctx, store, root, home)
}
func classifyLegacy(ctx context.Context, store *safeio.Store, root, home string) (Classification, error) {
	value := classification("foreign", "no-recognized-legacy-evidence")
	mode, err := store.EntryKind(Legacy)
	if err != nil {
		return classification("unsafe", "legacy-root-unsafe"), ctx.Err()
	}
	if !mode.IsDir() {
		value.Code = "legacy-root-is-not-directory"
		return value, ctx.Err()
	}
	entries, err := inspectTree(ctx, store, Legacy, false)
	if err != nil {
		return classification("unsafe", "legacy-tree-unsafe"), ctx.Err()
	}
	material := sha256.New()
	total := 0
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return value, err
		}
		relative := strings.TrimPrefix(entry.Path, Legacy+"/")
		if !strings.Contains(relative, "/") && !slices.Contains(knownTop, relative) {
			value.Unknown = append(value.Unknown, relative)
		}
		if entry.Mode.IsDir() {
			continue
		}
		raw, err := store.ReadFile(entry.Path, 8*1024*1024)
		if err != nil {
			return classification("unsafe", "legacy-source-unreadable-or-oversized"), ctx.Err()
		}
		total += len(raw)
		if total > 64*1024*1024 {
			return classification("unsafe", "legacy-source-byte-bound-exceeded"), nil
		}
		material.Write([]byte(relative))
		material.Write([]byte{0})
		material.Write([]byte(digest(raw)))
		material.Write([]byte{'\n'})
	}
	value.SourceFingerprint = hex.EncodeToString(material.Sum(nil))
	for _, name := range []string{"manifest.json", ".harness-manifest.json", "owner.json", ".owner.json"} {
		payload := objectAt(store, Legacy+"/"+name)
		identity := []string{}
		for _, key := range []string{"product", "product_name", "owner", "provider", "tool", "name"} {
			if text := stringField(payload, key); text != "" {
				identity = append(identity, strings.ToLower(strings.TrimSpace(text)))
			}
		}
		combined := strings.Join(identity, " ")
		if containsAny(combined, "tenetora", "agent harness", "agent-harness") {
			addSignal(&value, "explicit_identity", "recognized-owner", Legacy+"/"+name)
		} else if combined != "" {
			value.Foreign = append(value.Foreign, Signal{"foreign_ownership", "foreign-owner", Legacy + "/" + name})
		}
	}
	inspectRegistration(ctx, store, root, home, &value)
	if err := ctx.Err(); err != nil {
		return value, err
	}
	inspectLegacyState(store, &value)
	for _, suffix := range []string{"harness-bootstrap.md", "update-report.md", "repair-report.md", "extraction-evidence.json"} {
		examined := 0
		found := false
		for _, entry := range entries {
			if !strings.HasPrefix(entry.Path, Legacy+"/changes/") || strings.Count(entry.Path, "/") != 2 || entry.Mode.IsDir() || !strings.HasSuffix(path.Base(entry.Path), suffix) {
				continue
			}
			examined++
			if examined > 3 {
				break
			}
			if containsAny(textAt(store, entry.Path, 512000), "Harness Bootstrap", "Harness Refresh", "Agent Harness", "Tenetora", `"source_hash"`) {
				addSignal(&value, "provenance", "recognized-change-artifact", entry.Path)
				found = true
				break
			}
		}
		if found {
			break
		}
	}

	inspectEntrypoints(ctx, store, &value)
	count := 0
	for _, name := range []string{"agents", "rules", "workflows", "wiki", "guardrails", "changes", "state"} {
		if kind, err := store.EntryKind(Legacy + "/" + name); err == nil && kind.IsDir() {
			count++
		}
	}
	if count >= 4 {
		addSignal(&value, "structure", "recognized-layout", Legacy)
	}
	for _, signal := range value.Signals {
		if _, ok := familyWeights[signal.Family]; ok && !slices.Contains(value.Families, signal.Family) {
			value.Families = append(value.Families, signal.Family)
			value.Confidence += familyWeights[signal.Family]
		}
	}
	slices.Sort(value.Families)
	slices.Sort(value.Unknown)
	if value.Confidence > 100 {
		value.Confidence = 100
	}
	strong := false
	for _, family := range []string{"explicit_identity", "machine_registration", "state_schema", "provenance", "managed_content"} {
		strong = strong || slices.Contains(value.Families, family)
	}
	owned := value.Confidence >= 55 && len(value.Families) >= 3 && strong
	if owned && (len(value.Foreign) > 0 || len(value.Unknown) > 0) {
		value.Status = "legacy-mixed"
		value.Code = "owned-with-foreign-content"
	} else if owned {
		value.Status = "legacy-owned"
		value.Code = "independent-ownership-fingerprints"
	} else if len(value.Foreign) > 0 && !strong {
		value.Status = "foreign"
		value.Code = "explicit-foreign-owner"
	} else if len(value.Signals) > 0 {
		value.Status = "legacy-ambiguous"
		value.Code = "ownership-review-required"
	}
	return value, ctx.Err()
}
func inspectRegistration(ctx context.Context, store *safeio.Store, root, home string, value *Classification) {
	if home != "" {
		if registryStore, err := safeio.Open(home); err == nil {
			registry := objectAt(registryStore, "state/installations.json")
			registryStore.Close()
			var projects []map[string]json.RawMessage
			_ = json.Unmarshal(registry["projects"], &projects)
			canonical, _ := filepath.EvalSymlinks(root)
			canonical, _ = filepath.Abs(canonical)
			for _, project := range projects {
				if ctx.Err() != nil {
					return
				}
				raw := stringField(project, "path")
				if !filepath.IsAbs(raw) {
					continue
				}
				candidate, err := filepath.EvalSymlinks(raw)
				if err != nil {
					continue
				}
				candidate, _ = filepath.Abs(candidate)
				if candidate == canonical {
					addSignal(value, "machine_registration", "installation-registry", "<installation-registry>")
					value.ProjectID = stringField(project, "project_id")
					return
				}
			}
		}
	}
	for _, tool := range []string{".agents", ".codex", ".claude", ".cursor", ".opencode", ".pi", ".zcode"} {
		for _, skill := range []string{"tenetora", "agent-harness"} {
			relative := tool + "/skills/" + skill + "/SKILL.md"
			if containsAny(textAt(store, relative, 128000), "Tenetora", "Agent Harness", "agent-harness") {
				addSignal(value, "machine_registration", "project-lifecycle-skill", relative)
				return
			}
		}
	}
}
func inspectLegacyState(store *safeio.Store, value *Classification) {
	pointer := objectAt(store, Legacy+"/state/current-evidence.json")
	current := objectField(pointer, "current")
	if stringField(current, "evidence") != "" && stringField(current, "report") != "" {
		addSignal(value, "state_schema", "current-evidence-schema", Legacy+"/state/current-evidence.json")
	}
	inventory := objectAt(store, Legacy+"/state/rules-inventory.json")
	policy := objectField(inventory, "policy")
	var rules []map[string]json.RawMessage
	if json.Unmarshal(inventory["rules"], &rules) == nil && policy != nil {
		_, old := policy["agent_harness_managed_only_when_exact_default"]
		_, now := policy["tenetora_managed_only_when_exact_default"]
		if old || now {
			addSignal(value, "state_schema", "rules-inventory-schema", Legacy+"/state/rules-inventory.json")
		}
		for _, rule := range rules {
			var managed, prior bool
			_ = json.Unmarshal(rule["managed_by_tenetora"], &managed)
			_ = json.Unmarshal(rule["managed_by_agent_harness"], &prior)
			relative := stringField(rule, "path")
			// Only governance inputs can establish managed ownership;
			// never hash arbitrary private files merely because an inventory names them.
			selected := strings.HasPrefix(relative, Legacy+"/")
			if (managed || prior) && selected && validReference(relative) {
				raw, err := store.ReadFile(relative, 2*1024*1024)
				if err == nil && digest(raw) == stringField(rule, "sha256") {
					addSignal(value, "managed_content", "managed-rule-hash", relative)
					break
				}
			}
		}
	}
	for _, name := range []string{"governance-trail.json", "loop-state.json", "delegation-state.json", "change-impact.json"} {
		payload := objectAt(store, Legacy+"/state/"+name)
		var version int
		if json.Unmarshal(payload["version"], &version) == nil && payload["version"] != nil && string(payload["version"]) != "null" {
			addSignal(value, "state_schema", "governance-state-schema", Legacy+"/state/"+name)
			break
		}
	}
	trail := objectAt(store, Legacy+"/state/governance-trail.json")
	var events []map[string]json.RawMessage
	_ = json.Unmarshal(trail["events"], &events)
	for _, event := range events {
		if source := stringField(event, "source"); (strings.HasPrefix(source, "tenetora ") || strings.HasPrefix(source, "agent-harness ")) && stringField(event, "type") != "" && stringField(event, "status") != "" {
			addSignal(value, "provenance", "governance-trail-source", Legacy+"/state/governance-trail.json")
			break
		}
	}
	resolved := 0
	for _, key := range []string{"evidence", "report"} {
		relative := stringField(current, key)
		for _, prefix := range []string{Legacy + "/", Canonical + "/"} {
			relative = strings.TrimPrefix(relative, prefix)
		}
		if validReference(relative) {
			if mode, err := store.EntryKind(Legacy + "/" + relative); err == nil && mode.IsRegular() {
				resolved++
			}
		}
	}
	if resolved == 2 {
		addSignal(value, "cross_file_integrity", "evidence-pointers-resolve", Legacy+"/state/current-evidence.json")
	}
	impact := objectAt(store, Legacy+"/state/change-impact.json")
	id := stringField(impact, "preflight_id")
	if strings.HasPrefix(id, "ah-impact-") {
		for _, event := range events {
			if stringField(event, "preflight_id") == id && stringField(event, "type") == "change-impact-preflight" && stringField(event, "status") == "pass" {
				addSignal(value, "cross_file_integrity", "change-impact-trail-match", Legacy+"/state/change-impact.json")
				break
			}
		}
	}
}
func inspectEntrypoints(ctx context.Context, store *safeio.Store, value *Classification) {
	candidates := slices.Clone(rootAdapters)
	for _, directory := range []string{".claude/rules", ".cursor/rules"} {
		if entries, err := store.ReadDirBounded(ctx, directory, 1000); err == nil {
			for _, entry := range entries {
				if directory == ".claude/rules" && strings.HasSuffix(entry.Name(), ".md") || directory == ".cursor/rules" && strings.HasSuffix(entry.Name(), ".mdc") {
					candidates = append(candidates, directory+"/"+entry.Name())
				}
			}
		}
	}
	for _, relative := range candidates {
		text := textAt(store, relative, 256000)
		if strings.Contains(text, Legacy) && containsAny(text, "agent-harness", "Tenetora", "Agent Harness") {
			addSignal(value, "project_entrypoint", "legacy-project-router", relative)
			return
		}
	}
}
