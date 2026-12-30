// Package tenetora embeds canonical runtime resources into native artifacts.
package tenetora

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

// Keep the existing canonical file as the single resource source during the
// migration. go:embed copies its bytes into the executable at build time.
//
//go:embed cli/tenetora/platform-contracts.json
var platformContracts []byte

//go:embed skills/tenetora/defaults/templates/subagents/*.spec.md
var roleContracts embed.FS

// Optional project defaults keep their canonical manifest/content as the
// resource source. Generated native core files are separate from this pack.
//
//go:embed skills/tenetora/defaults
var projectDefaults embed.FS

func ProjectDefaultPack() (int, map[string][]byte, error) {
	raw, err := projectDefaults.ReadFile("skills/tenetora/defaults/manifest.json")
	if err != nil {
		return 0, nil, err
	}
	var manifest struct {
		Version int `json:"version"`
		Items   []struct {
			Target string `json:"target"`
			Source string `json:"source"`
		} `json:"items"`
	}
	if err := strictjson.Decode(raw, &manifest); err != nil {
		return 0, nil, err
	}
	if manifest.Version < 1 || len(manifest.Items) > 256 {
		return 0, nil, errors.New("invalid embedded default pack")
	}
	result := map[string][]byte{}
	for _, item := range manifest.Items {
		if !strings.HasPrefix(item.Target, ".tenetora/") || strings.ContainsAny(item.Target, "\\:") || strings.ContainsAny(item.Source, "\\:") {
			return 0, nil, errors.New("invalid embedded default locator")
		}
		for _, locator := range []string{item.Target, item.Source} {
			for _, part := range strings.Split(locator, "/") {
				if part == "" || part == "." || part == ".." {
					return 0, nil, errors.New("noncanonical embedded default locator")
				}
			}
		}
		if _, exists := result[item.Target]; exists {
			return 0, nil, errors.New("duplicate embedded default target")
		}
		content, err := projectDefaults.ReadFile("skills/tenetora/defaults/" + item.Source)
		if err != nil || len(content) > 256*1024 || !utf8.Valid(content) {
			return 0, nil, errors.New("invalid embedded default content")
		}
		result[item.Target] = append([]byte{}, content...)
	}
	return manifest.Version, result, nil
}

// Native runtime-only packages have no loose skill tree. Their current
// package instructions are explicit embedded resources, never a CWD lookup.
// Final Go bootstrap wording is migrated with skills/default generation T54.
//
//go:embed skills/tenetora/SKILL.md skills/tenetora-init/SKILL.md skills/tenetora-update/SKILL.md skills/tenetora-audit/SKILL.md skills/tenetora-align/SKILL.md skills/tenetora-plan/SKILL.md skills/tenetora-decision-interview/SKILL.md skills/tenetora-loop/SKILL.md skills/tenetora-prompt-guard/SKILL.md
var lifecycleInstructions embed.FS

func LifecycleSkills() []string {
	return []string{"tenetora", "tenetora-init", "tenetora-update", "tenetora-audit", "tenetora-align", "tenetora-plan", "tenetora-decision-interview", "tenetora-loop", "tenetora-prompt-guard"}
}
func LifecycleInstruction(skill string) ([]byte, error) {
	known := false
	for _, name := range LifecycleSkills() {
		known = known || name == skill
	}
	if !known {
		return nil, errors.New("unknown lifecycle skill")
	}
	raw, err := lifecycleInstructions.ReadFile("skills/" + skill + "/SKILL.md")
	if err != nil {
		return nil, err
	}
	return append([]byte{}, raw...), nil
}

func DefaultRoleContract(role string) ([]byte, error) {
	switch role {
	case "code-reviewer", "security-auditor", "codebase-scout", "implementer":
	default:
		return nil, errors.New("unknown portable role")
	}
	raw, err := roleContracts.ReadFile("skills/tenetora/defaults/templates/subagents/" + role + ".spec.md")
	if err != nil {
		return nil, err
	}
	return append([]byte{}, raw...), nil
}

// PlatformResource returns immutable content identity plus the real platform
// names. A platform appearing here is not a claim of native Go integration.
func PlatformResource() (string, []string, error) {
	return readPlatformResource(platformContracts)
}

// PlatformContractBytes supplies the same embedded capabilities to native
// readers without allowing a consumer to mutate the canonical resource.
func PlatformContractBytes() []byte { return append([]byte{}, platformContracts...) }

func readPlatformResource(content []byte) (string, []string, error) {
	var value struct {
		SchemaVersion int                        `json:"schema_version"`
		Platforms     map[string]json.RawMessage `json:"platforms"`
	}
	if err := strictjson.DecodeFields(content, &value, "schema_version", "platforms"); err != nil {
		return "", nil, err
	}
	if value.SchemaVersion != 1 {
		return "", nil, errors.New("unsupported embedded platform schema version")
	}
	platforms := value.Platforms
	names := []string{"agents", "claude", "codex", "cursor", "dsh", "opencode", "pi", "zcode"}
	if len(platforms) != len(names) {
		return "", nil, errors.New("invalid embedded platform contract inventory")
	}
	for _, name := range names {
		raw, ok := platforms[name]
		if !ok {
			return "", nil, errors.New("missing embedded platform contract")
		}
		var descriptor map[string]json.RawMessage
		if err := strictjson.Decode(raw, &descriptor); err != nil || descriptor == nil {
			return "", nil, errors.New("invalid embedded platform descriptor")
		}
		var adapter, capability, kind string
		if err := strictjson.Decode(descriptor["adapter_id"], &adapter); err != nil || adapter == "" {
			return "", nil, errors.New("platform adapter identity is missing")
		}
		if err := strictjson.Decode(descriptor["maximum_capability"], &capability); err != nil {
			return "", nil, err
		}
		if capability != "ACTIVE" && capability != "ACTIVE_PARTIAL" && capability != "SKILLS_ONLY" {
			return "", nil, errors.New("unknown platform capability bound")
		}
		if err := strictjson.Decode(descriptor["runtime_kind"], &kind); err != nil {
			return "", nil, err
		}
		known := map[string]bool{"none": true, "command": true, "hooks-json": true, "javascript-plugin": true, "typescript-extension": true, "process": true, "cordis-plugin": true}
		if !known[kind] {
			return "", nil, errors.New("unknown platform runtime kind")
		}
		for _, field := range []string{"events", "execution_identity"} {
			var object map[string]json.RawMessage
			if err := strictjson.Decode(descriptor[field], &object); err != nil || object == nil {
				return "", nil, errors.New("platform event or identity contract is missing")
			}
		}
	}
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:]), names, nil
}
