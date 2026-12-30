package codexassessment

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

func object(path string) map[string]any {
	raw, err := readFile(path, 1024*1024)
	if err != nil {
		return nil
	}
	var value map[string]any
	if strictjson.Decode(raw, &value) != nil {
		return nil
	}
	return value
}

// OwnsLegacyCache verifies the legacy payload markers at a selected cache
// path. A caller must also check its authenticated parent and native identity.
func OwnsLegacyCache(path string) bool { return managedPayload(path, "") }

func managedPayload(path string, version string) bool {
	path, err := safePath(path)
	if err != nil {
		return false
	}
	store, err := openSafeRoot(path)
	if err != nil {
		return false
	}
	defer store.Close()
	raw, err := store.ReadFile(".codex-plugin/plugin.json", 1024*1024)
	var manifest map[string]any
	if err != nil || strictjson.Decode(raw, &manifest) != nil {
		return false
	}
	if manifest["name"] != "agent-harness" || version != "" && manifest["version"] != version {
		return false
	}
	markers := 0
	for _, relative := range []string{"hooks/run-hook", "hooks/agent_harness_hook.py", "skills/agent-harness/SKILL.md", "cli/tenetora/cli.py"} {
		if kind, err := store.EntryKind(relative); err == nil && kind.IsRegular() {
			markers++
		}
	}
	return markers >= 2 && stableRoot(store) == nil
}

func migrationEvidence(source, legacy, canonical string) []string {
	marker := object(filepath.Join(canonical, "state/machine-home-migration.json"))
	if marker == nil {
		return nil
	}
	recorded, ok := marker["legacy_home"].(string)
	if !ok {
		return nil
	}
	recordedLegacy, err := safePath(recorded)
	if err != nil || recordedLegacy != legacy || filepath.Dir(source) != filepath.Join(legacy, "releases") {
		return nil
	}
	evidence := []string{}
	if items, ok := marker["legacy_fingerprints"].([]any); ok && len(items) <= 2048 {
		unique := map[string]bool{}
		for _, item := range items {
			if identity, supported := fingerprintIdentity(item); supported {
				unique[identity] = true
			}
		}
		if len(unique) >= 2 {
			evidence = append(evidence, "managed-machine-home-migration")
		}
	}
	recorded, ok = marker["canonical_home"].(string)
	recordedCanonical, canonicalErr := safePath(recorded)
	status, _ := marker["status"].(string)
	if ok && canonicalErr == nil && recordedCanonical == canonical && (status == "migrated" || status == "merged" || status == "normalized") {
		if _, err := os.Lstat(source); os.IsNotExist(err) && managedPayload(filepath.Join(canonical, "releases", filepath.Base(source)), filepath.Base(source)) {
			evidence = append(evidence, "managed-canonical-legacy-release")
		}
	}
	return evidence
}

func cacheCandidates(ctx context.Context, codex, version string) ([]string, error) {
	base, err := safePath(filepath.Join(codex, "plugins/cache", legacyMarketplace, "agent-harness"))
	if err != nil {
		return nil, nil // An unowned/redirected cache is never selected.
	}
	result := []string{filepath.Join(base, version)}
	store, err := openSafeRoot(base)
	if os.IsNotExist(err) {
		return result, nil
	}
	if err != nil {
		return nil, nil
	}
	defer store.Close()
	entries, err := store.ReadRootDirBounded(ctx, 512)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if entry.Name() == version {
			continue
		}
		kind, err := store.EntryKind(entry.Name())
		if err == nil && kind.IsDir() && kind&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
			result = append(result, filepath.Join(base, entry.Name()))
		}
	}
	sort.Strings(result[1:])
	return result, nil
}

func distinct(values []string) []string {
	sort.Strings(values)
	result := []string{}
	for _, value := range values {
		if len(result) == 0 || result[len(result)-1] != value {
			result = append(result, value)
		}
	}
	return result
}

func managedHook(value string) bool {
	parts := strings.Split(value, ":")
	if len(parts) == 0 || len(parts) > 3 {
		return false
	}
	switch parts[0] {
	case "pre_tool_use", "session_start", "stop", "subagent_start", "subagent_stop", "user_prompt_submit":
	default:
		return false
	}
	for _, part := range parts[1:] {
		if part == "" {
			return false
		}
		for _, char := range part {
			if char < '0' || char > '9' {
				return false
			}
		}
	}
	return true
}
