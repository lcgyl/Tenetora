package control

import (
	"errors"
	"io/fs"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

type Role struct {
	Name              string `json:"role"`
	Description       string `json:"description"`
	Mode              string `json:"mode"`
	PromptOnlyAllowed bool   `json:"prompt_only_allowed"`
}

var roles = []Role{
	{"code-reviewer", "Independent correctness and regression review", "read-only", true},
	{"security-auditor", "Independent security and external-input review", "strict-read-only-no-shell-network", false},
	{"codebase-scout", "Bounded codebase investigation", "read-only", true},
	{"implementer", "Bounded repair inside an authorized review cycle", "bounded-write", false},
}

func Roles() []Role { return append([]Role{}, roles...) }
func roleFor(name string) (Role, error) {
	for _, role := range roles {
		if role.Name == name {
			return role, nil
		}
	}
	return Role{}, errors.New("unknown portable role")
}

type Resolution struct {
	Mode           string `json:"resolution_mode"`
	HostTool       string `json:"host_tool"`
	HostAgent      string `json:"host_agent"`
	Isolation      string `json:"isolation_level"`
	ContractStatus string `json:"contract_status"`
}

func ValidateResolution(role string, value Resolution) (Resolution, error) {
	contract, err := roleFor(role)
	if err != nil {
		return value, err
	}
	if value.Mode == "" {
		value.Mode = "unspecified"
	}
	if value.HostTool == "" {
		value.HostTool = "unknown"
	}
	if value.Isolation == "" {
		value.Isolation = "unknown"
	}
	knownTool := false
	for _, tool := range []string{"codex", "claude", "cursor", "opencode", "pi", "dsh", "zcode", "agents", "unknown"} {
		knownTool = knownTool || tool == value.HostTool
	}
	if !knownTool {
		return value, errors.New("unknown host tool")
	}
	switch value.Isolation {
	case "hard":
		value.ContractStatus = "enforced"
	case "inherited":
		value.ContractStatus = "inherited"
	case "prompt-only":
		value.ContractStatus = "soft-boundary"
	case "unknown":
		value.ContractStatus = "unknown"
	default:
		return value, errors.New("unknown isolation declaration")
	}
	if value.Mode == "unspecified" {
		if value.HostTool != "unknown" || value.HostAgent != "" || value.Isolation != "unknown" {
			return value, errors.New("resolution metadata requires an explicit carrier mode")
		}
	} else {
		if value.Mode != "dedicated" && value.Mode != "builtin-role-injection" {
			return value, errors.New("unknown resolution mode")
		}
		if value.HostTool == "unknown" || value.HostAgent == "" || value.Isolation == "unknown" {
			return value, errors.New("explicit resolution requires host tool, agent and isolation")
		}
	}
	if value.HostAgent != "" {
		clean, err := safe(value.HostAgent, 120)
		if err != nil {
			return value, err
		}
		value.HostAgent = clean
	}
	if value.Isolation == "prompt-only" && !contract.PromptOnlyAllowed {
		return value, errors.New("role does not allow prompt-only enforcement")
	}
	return value, nil
}

type Contract struct {
	Path   string `json:"path"`
	Source string `json:"source"`
	SHA256 string `json:"sha256"`
}

func roleContract(store *safeio.Store, role string) (Contract, string, error) {
	if _, err := roleFor(role); err != nil {
		return Contract{}, "", err
	}
	path := ".tenetora/templates/subagents/" + role + ".spec.md"
	source := "project"
	raw, err := store.ReadFile(path, 32*1024)
	if errors.Is(err, fs.ErrNotExist) {
		raw, err = tenetora.DefaultRoleContract(role)
		source = "package-default"
	}
	if err != nil {
		return Contract{}, "", err
	}
	if err := textpolicy.Content(string(raw), 32*1024); err != nil {
		return Contract{}, "", err
	}
	content := strings.TrimSpace(string(raw))
	if content == "" {
		return Contract{}, "", errors.New("empty role contract")
	}
	for _, marker := range []string{"<role-contract", "</role-contract", "<bounded-assignment", "</bounded-assignment"} {
		if strings.Contains(strings.ToLower(content), marker) {
			return Contract{}, "", errors.New("role contract contains reserved prompt boundaries")
		}
	}
	return Contract{Path: path, Source: source, SHA256: bytesDigest(raw)}, content, nil
}

type RenderedRole struct {
	Role         string     `json:"role"`
	Resolution   Resolution `json:"resolution"`
	Contract     Contract   `json:"contract"`
	SpawnsAgents bool       `json:"spawns_agents"`
	Prompt       string     `json:"prompt"`
}

func RenderRole(store *safeio.Store, role, assignment string, resolution Resolution) (RenderedRole, error) {
	resolution.Mode = "builtin-role-injection"
	resolved, err := ValidateResolution(role, resolution)
	if err != nil {
		return RenderedRole{}, err
	}
	clean, err := safe(assignment, 2000)
	if err != nil {
		return RenderedRole{}, err
	}
	for _, marker := range []string{"<role-contract", "</role-contract", "<bounded-assignment", "</bounded-assignment"} {
		if strings.Contains(strings.ToLower(clean), marker) {
			return RenderedRole{}, errors.New("assignment contains reserved prompt boundaries")
		}
	}
	contract, content, err := roleContract(store, role)
	if err != nil {
		return RenderedRole{}, err
	}
	prompt := "Act as the Tenetora portable role `" + role + "` for one bounded assignment.\nHost carrier: " + resolved.HostTool + "/" + resolved.HostAgent + ".\nIsolation declaration: " + resolved.Isolation + " (" + resolved.ContractStatus + ").\nThe host/model performs dispatch. Tenetora does not spawn or permission-isolate agents.\n\n<role-contract>\n" + content + "\n</role-contract>\n\n<bounded-assignment>\n" + clean + "\n</bounded-assignment>\n\nReturn only the bounded result required by the role contract."
	return RenderedRole{Role: role, Resolution: resolved, Contract: contract, SpawnsAgents: false, Prompt: prompt}, nil
}
