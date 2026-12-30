package environmentstatus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/hook"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

var versionPattern = lazypattern.New(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$`)
var observationFingerprintPattern = lazypattern.New(`^[a-f0-9]{64}$`)

var metadataPattern = lazypattern.New(`^[A-Za-z0-9_.:+-]*$`)

func safeMetadata(value string) string {
	if len(value) > 128 || !metadataPattern.MatchString(value) || inputguard.RedactData(value) != value {
		return "unknown"
	}
	return value
}

func skill(path, name, user string) SkillInstall {
	item := SkillInstall{Name: name, Path: path, State: "missing", Mode: "missing"}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return item
	}
	if err != nil {
		item.State = "unreadable"
		return item
	}
	selected := path
	item.Mode = "copy"
	if info.Mode()&os.ModeSymlink != 0 {
		selected, err = filepath.EvalSymlinks(path)
		item.Mode = "symlink"
		if err != nil {
			item.State = "conflict"
			return item
		}
	} else if !info.IsDir() {
		item.State = "conflict"
		return item
	}
	raw, err := readAbsolute(filepath.Join(selected, "SKILL.md"), user, 512*1024)
	if err != nil {
		item.State = "conflict"
		return item
	}
	item.Fingerprint = digest(raw)
	expected, expectedErr := tenetora.LifecycleInstruction(name)
	if expectedErr != nil || !bytes.Equal(raw, expected) {
		item.State = "stale"
	} else {
		item.State = "ok"
	}
	version, versionErr := readAbsolute(filepath.Join(selected, "VERSION"), user, 256)
	if versionErr == nil {
		candidate := strings.TrimSpace(string(version))
		if versionPattern.MatchString(candidate) {
			item.Version = candidate
		} else {
			item.State = "conflict"
		}
	}
	return item
}
func describeTool(ctx context.Context, name, scope string, cap contract, options Options, runtime Runtime) ToolInstall {
	home := toolHome(name, scope, options.Root, options.Homes, options.Environment)
	base := filepath.Join(home, "skills")
	if name == "agents" && scope == "global" {
		base = envPath(options.Environment, "AGENT_SKILLS_HOME", base, options.Homes.UserHome)
	}
	command := name
	if name == "agents" {
		command = ""
	}
	if name == "claude" && executable("claude", options.Environment) == "" {
		command = "claude-code"
	}
	row := ToolInstall{Tool: name, Scope: scope, InstallRoot: base, Path: filepath.Join(base, "tenetora"), State: "missing", Mode: "skills-only", Command: command, CommandAvailable: executable(command, options.Environment) != "", Skills: []SkillInstall{}, PluginState: "not-applicable", HooksState: "not-applicable", ActivationState: "not-applicable", RegistrationState: "not-applicable", RuntimeState: "skills-only", HookMode: "skills-only", Delegation: cap.Delegation, MaximumCapability: cap.MaximumCapability, Observation: Observation{Status: "not-observed"}, Source: SourceBinding{Platform: name, Scope: scope, Kind: "missing"}}
	row.Delegation.Modes = append([]string{}, row.Delegation.Modes...)
	if name == "dsh" {
		return describeDSH(row, home, options, runtime)
	}
	present, conflict, stale := 0, false, false
	for _, name := range tenetora.LifecycleSkills() {
		value := skill(filepath.Join(base, name), name, options.Homes.UserHome)
		row.Skills = append(row.Skills, value)
		if value.State != "missing" {
			present++
		}
		conflict = conflict || value.State == "conflict" || value.State == "unreadable"
		stale = stale || value.State == "stale"
	}
	switch {
	case conflict:
		row.State = "conflict"
	case stale:
		row.State = "stale"
	case present == len(row.Skills):
		row.State = "ok"
	case present > 0:
		row.State = "incomplete"
	}
	packageParts := []string{row.State, base}
	for _, item := range row.Skills {
		packageParts = append(packageParts, item.Name, item.Path, item.State, item.Fingerprint, item.Version)
	}
	row.PackageFingerprint = digest([]byte(strings.Join(packageParts, "\n")))
	if name == "agents" {
		if present > 0 {
			row.Source = SourceBinding{Platform: name, Scope: scope, Kind: "skills-only", Present: true, Version: row.Skills[0].Version, Fingerprint: row.PackageFingerprint}
		}
		return row
	}
	if name == "codex" && scope == "project" {
		describeCodexProject(ctx, &row, options, runtime)
		return row
	}
	if slices.Contains([]string{"claude", "zcode"}, name) && scope == "project" {
		row.PluginState = "scope-unsupported"
		return row
	}
	if name == "codex" || name == "claude" {
		describeNativePlugin(ctx, &row, home, options, runtime)
		return row
	}
	if name == "zcode" {
		describeMaterializedZCode(ctx, &row, home, options, runtime)
		return row
	}
	if name == "cursor" {
		describeMaterializedCursor(&row, home, options, runtime)
		return row
	}
	if name == "pi" {
		describeMaterializedPi(&row, home, options, runtime)
		return row
	}
	if name == "opencode" {
		describeMaterializedOpenCode(&row, home, options, runtime)
		return row
	}
	var paths []string
	switch name {
	case "cursor":
		paths = []string{filepath.Join(home, "hooks.json")}
	case "opencode":
		paths = []string{filepath.Join(home, "plugins/tenetora.js"), filepath.Join(home, "plugins/agent-harness.js")}
	case "pi":
		paths = []string{filepath.Join(home, "extensions/tenetora.ts")}
	}
	describeAdapter(&row, paths, options, runtime)
	return row
}

type boundBuffer struct {
	bytes.Buffer
	exceeded bool
}

func (b *boundBuffer) Write(value []byte) (int, error) {
	if b.Len()+len(value) > 1024*1024 {
		b.exceeded = true
		return 0, errors.New("host inventory output exceeds bound")
	}
	return b.Buffer.Write(value)
}
func probe(ctx context.Context, options Options, tool string, args ...string) ([]byte, string) {
	if SDKEnvironmentValue(options.Environment, "TENETORA_NATIVE_PLUGINS") == "0" {
		return nil, "query-disabled"
	}
	binary := executable(tool, options.Environment)
	if binary == "" {
		return nil, "cli-unavailable"
	}
	environment := []string{}
	for key, value := range options.Environment {
		if !strings.HasPrefix(key, "GIT_") {
			environment = append(environment, key+"="+value)
		}
	}
	environment = append(environment, "CI=1", "NO_COLOR=1")
	var out, errout boundBuffer
	if err := options.sdkProcesses.begin(); err != nil {
		return nil, QueryRecoveryRequired
	}
	result, err := verification.RunHostProcess(ctx, options.Root, append([]string{binary}, args...), 15*time.Second, environment, nil, &out, &errout)
	options.sdkProcesses.end(result.ProcessTreeClean)
	if err == nil && !result.Passed {
		err = errors.New("host inventory process failed")
	}
	if result.TimedOut {
		return nil, "cli-timeout"
	}

	if ctx.Err() != nil {
		return nil, "cancelled"
	}
	if out.exceeded || errout.exceeded {
		return nil, "invalid"
	}
	if err != nil {
		text := strings.ToLower(out.String() + errout.String())
		for _, marker := range []string{"unknown command", "unrecognized subcommand", "unexpected argument", "usage:"} {
			if strings.Contains(text, marker) {
				return nil, "cli-unsupported"
			}
		}
		return nil, "state-unreadable"
	}
	return out.Bytes(), "present"
}
func stringField(fields map[string]json.RawMessage, names ...string) string {
	for _, name := range names {
		var value string
		if json.Unmarshal(fields[name], &value) == nil && value != "" {
			return value
		}
	}
	return ""
}
func boolField(fields map[string]json.RawMessage, name string) bool {
	var value bool
	return json.Unmarshal(fields[name], &value) == nil && value
}
func pluginEntries(raw []byte, tool string) ([]map[string]json.RawMessage, error) {
	var result []map[string]json.RawMessage
	if tool == "claude" {
		if strictjson.Decode(raw, &result) != nil || result == nil {
			return nil, errors.New("invalid plugin inventory")
		}
	} else {
		var fields map[string]json.RawMessage
		if strictjson.Decode(raw, &fields) != nil || json.Unmarshal(fields["installed"], &result) != nil || result == nil {
			return nil, errors.New("invalid plugin inventory")
		}
	}
	if len(result) > 256 {
		return nil, errors.New("plugin inventory exceeds bound")
	}
	return result, nil
}
func describeNativePlugin(ctx context.Context, row *ToolInstall, home string, options Options, runtime Runtime) {
	if row.Tool == "claude" {
		describeMaterializedClaude(ctx, row, home, options, runtime)
		return
	}
	var raw []byte
	var state string
	if row.Tool == "codex" {
		var hooks []map[string]json.RawMessage
		var hookState string
		raw, hooks, state, hookState = queryCodexMetadataSnapshot(ctx, options, true)
		defer func() { completeMaterializedCodex(row, options, runtime, hooks, hookState) }()
	} else {
		raw, state = probe(ctx, options, row.Command, "plugin", "list", "--json")
	}
	row.PluginState = state
	row.RegistrationState = state
	row.HooksState = "unknown"
	row.ActivationState = "unknown"
	row.RuntimeState = "unverified"
	row.HookMode = "native-plugin"
	if state != "present" {
		return
	}
	entries, err := pluginEntries(raw, row.Tool)
	if err != nil {
		row.PluginState = "invalid"
		return
	}
	current := []map[string]json.RawMessage{}
	legacy := false
	for _, entry := range entries {
		id := stringField(entry, "id", "pluginId")
		name := stringField(entry, "name")
		market := stringField(entry, "marketplaceName", "marketplace")
		if strings.Contains(id, "agent-harness") || name == "agent-harness" {
			legacy = true
		}
		if id == "tenetora@tenetora-local" || name == "tenetora" && market == "tenetora-local" {
			if row.Tool != "claude" || stringField(entry, "scope") == "" || stringField(entry, "scope") == "user" {
				current = append(current, entry)
			}
		}
	}
	if len(current) > 1 {
		row.PluginState = "conflict"
		row.RuntimeState = "duplicate-hook-runtime"
		return
	}
	if len(current) == 0 {
		row.PluginState = "missing"
		row.RegistrationState = "missing"
		row.RuntimeState = "inactive"
		if legacy {
			row.PluginState = "legacy"
			row.RuntimeState = "legacy-inactive"
		}
		return
	}
	entry := current[0]
	pluginRoot := stringField(entry, "installPath", "installedPath")
	version := stringField(entry, "version")
	if pluginRoot == "" && row.Tool == "codex" && versionPattern.MatchString(version) {
		pluginRoot = filepath.Join(home, "plugins/cache/tenetora-local/tenetora", version)
	}
	row.Path = pluginRoot
	row.PluginState = "present"
	row.RegistrationState = "present"
	row.Mode = "native-plugin"
	enabled := boolField(entry, "enabled") || stringField(entry, "status") == "enabled"
	hookName := "hooks.json"
	manifestName := ".codex-plugin/plugin.json"
	if row.Tool == "claude" {
		hookName = "hooks-claude.json"
		manifestName = ".claude-plugin/plugin.json"
	}
	manifest, mErr := readAbsolute(filepath.Join(pluginRoot, manifestName), options.Homes.UserHome, 64*1024)
	hooks, hErr := readAbsolute(filepath.Join(pluginRoot, "hooks", hookName), options.Homes.UserHome, 512*1024)
	if mErr != nil || hErr != nil {
		row.PluginState = "conflict"
		row.HooksState = "invalid"
		row.RuntimeState = "inactive"
		return
	}
	var manifestFields map[string]json.RawMessage
	if strictjson.Decode(manifest, &manifestFields) != nil || stringField(manifestFields, "name") != "tenetora" {
		row.PluginState = "conflict"
		row.HooksState = "invalid"
		return
	}
	if version == "" {
		version = stringField(manifestFields, "version")
	}
	if row.Tool == "claude" && stringField(manifestFields, "hooks") != "./hooks/hooks-claude.json" {
		row.PluginState = "conflict"
		row.HooksState = "invalid-manifest"
		return
	}
	if row.Tool == "codex" {
		if _, exists := manifestFields["hooks"]; exists {
			row.PluginState = "conflict"
			row.HooksState = "invalid-manifest"
			return
		}
	}

	commands, valid := hookCommandsForPlatform(hooks, row.Tool == "codex" && os.PathSeparator == '\\')
	currentCommands := valid && len(commands) > 0
	for _, command := range commands {
		if !nativeCommand(command, options.Homes.RuntimeHome, row.Tool) {
			currentCommands = false
		}
	}
	row.Source = SourceBinding{Platform: row.Tool, Scope: row.Scope, Kind: "native-plugin", Version: safeMetadata(version), Present: true, Fingerprint: sourceDigest(pluginRoot, version, digest(manifest), digest(hooks), options.Homes.RuntimeHome, runtime.ManifestSHA256), Locator: pluginRoot}
	row.Source.Canonical = currentCommands && runtime.Status == "verified" && version == runtime.Version
	if !row.Source.Canonical {
		row.PluginState = "stale"
		row.HooksState = "legacy-or-invalid"
		row.RuntimeState = "inactive"
		return
	}
	row.Skills, row.State, row.PackageFingerprint = skillPackage(filepath.Join(pluginRoot, "skills"), options.Homes.UserHome)
	row.HooksState = "present"
	row.ActivationState = "disabled"
	if enabled {
		row.ActivationState = "enabled"
	}
	if row.Tool == "claude" {
		row.Source.Trusted = enabled
	} else {
		row.Source.Trusted = false
	}
	row.RuntimeState = "needs-trust-review"
	if enabled && row.Source.Trusted && row.State == "ok" {
		row.RuntimeState = "active"
		row.State = "ok"
	}
	if legacy {
		row.DegradedReason = "legacy-registration-also-present"
	}
}
func hookCommands(raw []byte) ([]string, bool) {
	return hookCommandsForPlatform(raw, false)
}

func hookCommandsForPlatform(raw []byte, windowsCommand bool) ([]string, bool) {
	selectedCommand := func(fields map[string]json.RawMessage) (string, bool) {
		if value, present := fields["commandWindows"]; windowsCommand && present {
			var command string
			if json.Unmarshal(value, &command) != nil || command == "" {
				return "", false
			}
			return command, true
		}
		command := stringField(fields, "command")
		return command, command != ""
	}
	var payload map[string]json.RawMessage
	if strictjson.Decode(raw, &payload) != nil {
		return nil, false
	}
	var hooks map[string][]map[string]json.RawMessage
	if json.Unmarshal(payload["hooks"], &hooks) != nil || len(hooks) == 0 {
		return nil, false
	}
	result := []string{}
	for _, groups := range hooks {
		for _, group := range groups {
			if command := stringField(group, "command"); command != "" {
				command, valid := selectedCommand(group)
				if !valid {
					return nil, false
				}
				result = append(result, command)
				continue
			}
			var nested []map[string]json.RawMessage
			if json.Unmarshal(group["hooks"], &nested) != nil {
				return nil, false
			}
			for _, entry := range nested {
				if stringField(entry, "type") != "command" || stringField(entry, "command") == "" {
					return nil, false
				}
				command, valid := selectedCommand(entry)
				if !valid {
					return nil, false
				}
				result = append(result, command)
			}
		}
	}
	return result, len(result) > 0
}
func nativeCommand(command, home, platform string) bool {
	expected := filepath.Join(home, "bin", "tenetora")
	if os.PathSeparator == '\\' {
		expected += ".exe"
	}
	args, err := verification.ParseCommand(command)
	if err != nil || len(args) < 5 || args[0] != expected || args[1] != "hook" || !hook.SupportsPlatformMode(args[2], platform) {
		return false
	}
	seenPlatform := false
	seenPath := false
	for index := 3; index < len(args); index += 2 {
		if index+1 >= len(args) {
			return false
		}
		switch args[index] {
		case "--platform":
			if seenPlatform || args[index+1] != platform {
				return false
			}
			seenPlatform = true
		case "--path":
			if seenPath || args[index+1] == "" {
				return false
			}
			seenPath = true
		default:
			return false
		}
	}
	return seenPlatform
}

func describeAdapter(row *ToolInstall, paths []string, options Options, runtime Runtime) {
	row.Mode = "runtime-adapter"
	row.HookMode = "runtime-adapter"
	row.PluginState = "missing"
	row.RegistrationState = "missing"
	row.HooksState = "missing"
	row.ActivationState = "unknown"
	row.RuntimeState = "inactive"
	for _, path := range paths {
		raw, err := readAbsolute(path, options.Homes.UserHome, 1024*1024)
		if absent(err) {
			continue
		}
		row.Path = path
		if err != nil {
			row.PluginState = "conflict"
			row.HooksState = "invalid"
			return
		}
		if row.Tool == "opencode" || row.Tool == "pi" {
			*row = inspectJSRuntime(*row, raw, path, options, runtime)
			return
		}
		row.PluginState = "present"
		row.RegistrationState = "present"
		row.HooksState = "present"
		row.Source = SourceBinding{Platform: row.Tool, Scope: row.Scope, Kind: "runtime-adapter", Present: true, Fingerprint: sourceDigest(path, digest(raw), options.Homes.RuntimeHome, runtime.ManifestSHA256), Version: runtime.Version, Locator: path}
		current := false
		if row.Tool == "cursor" {
			commands, valid := hookCommands(raw)
			current = valid
			for _, command := range commands {
				current = current && nativeCommand(command, options.Homes.RuntimeHome, row.Tool)
			}
		}
		row.Source.Canonical = current && runtime.Status == "verified"
		row.Source.Trusted = row.Source.Canonical && row.Scope == "global"
		if row.Source.Canonical {
			row.State = "ok"
			row.RuntimeState = "needs-trust-review"
			row.ActivationState = "trust-required"
			if row.Source.Trusted {
				row.RuntimeState = "active"
				row.ActivationState = "enabled"
			}
		} else {
			row.PluginState = "stale"
			row.RuntimeState = "legacy-inactive"
		}
		return
	}
}

func applySourcePreferences(ctx context.Context, report *Report, contracts map[string]contract, options Options) {
	for index := range report.Tools {
		row := &report.Tools[index]
		expected := report.Runtime.Version
		if expected == "" {
			expected = buildinfo.Version
		}
		observed := row.Source.Version
		if observed == "" && len(row.Skills) > 0 {
			observed = row.Skills[0].Version
		}
		alignment := "unknown"
		if versionPattern.MatchString(observed) {
			alignment = "stale"
			if observed == expected {
				alignment = "current"
			}
		}
		row.VersionAlignment = VersionAlignment{Status: alignment, Expected: expected, Observed: observed, Basis: row.Source.Kind}

		if options.ReadObservation != nil && (row.Source.Present && contracts[row.Tool].Observation || report.Runtime.Status == "verified") {
			observed, err := options.ReadObservation(ctx, row.Source)
			if err != nil {
				row.Observation.Status = "invalid"
			} else {
				row.Observation = observed
				// Absence/corruption is not stale source evidence. A callback may
				// already classify a retained record as mismatch or stale.
				if observed.Status == "observed" {
					if !row.Source.Present || !contracts[row.Tool].Observation || row.Source.Fingerprint == "" || observed.SourceFingerprint != row.Source.Fingerprint || observed.Version != row.Source.Version {
						row.Observation.Status = "source-mismatch"
					} else if at, e := time.Parse(time.RFC3339Nano, observed.ObservedAt); e != nil || options.Now.Sub(at) > 24*time.Hour || at.After(options.Now.Add(time.Minute)) {
						row.Observation.Status = "stale"
					}
				} else if observed.Status == "runtime-observed" {
					if report.Runtime.Status != "verified" || observed.Version != report.Runtime.Version || !observationFingerprintPattern.MatchString(observed.SourceFingerprint) || observed.ExecutionBinding != "verified-selected-runtime" || observed.PluginAssociation != "unknown" || (observed.SourceKind != "go-cli" && observed.SourceKind != "native-hook") {
						row.Observation.Status = "source-mismatch"
					} else if at, e := time.Parse(time.RFC3339Nano, observed.ObservedAt); e != nil || options.Now.Sub(at) > 24*time.Hour || at.After(options.Now.Add(time.Minute)) {
						row.Observation.Status = "stale"
					}
				}
				if row.Observation.Status != "observed" {
					row.Observation.CurrentSession = false
					row.Observation.DispatchStatus = "not-observed"
				}
			}
		}
		packageRelevant := row.Relevant
		if row.Source.Present == false && (row.State == "missing" || row.State == "incomplete") {
			for _, other := range report.Tools {
				if other.Tool == row.Tool && other.Scope != row.Scope && other.State == "ok" {
					packageRelevant = false
				}
			}
		}
		if row.Tool != "dsh" && (row.State == "missing" || row.State == "incomplete" || row.State == "stale") {
			addFinding(report, "lifecycle-package-incomplete", "attention", row.Tool, row.Scope, "The lifecycle skill package is missing or incomplete.", []string{"package=" + row.State, "runtime=" + row.RuntimeState, "package-sha256=" + row.PackageFingerprint}, packageRelevant)
		}
		if row.Tool == "dsh" && (row.State == "missing" || row.State == "stale") {
			addFinding(report, "dsh-bundle-unavailable", "attention", row.Tool, row.Scope, "The selected DSH profile bundle is missing or not current.", []string{"bundle=" + row.State, "registration=" + row.RegistrationState, "source-sha256=" + row.Source.Fingerprint}, row.Relevant)
		}
		if row.DegradedReason == "go-adapter-source-contract-unavailable" || row.DegradedReason == "go-bundle-runtime-source-contract-unavailable" {
			addFinding(report, "native-source-integration-unavailable", "attention", row.Tool, row.Scope, "Source configuration is visible; current Go adapter process provenance is not available yet.", []string{"source-kind=" + row.Source.Kind, "source-sha256=" + row.Source.Fingerprint, "version=" + row.Source.Version}, row.Relevant)
		}
		if row.State == "conflict" {
			addFinding(report, "tool-source-conflict", "blocking", row.Tool, row.Scope, "Tool source metadata is redirected, unreadable or conflicting.", []string{"source=conflict"}, row.Relevant)
		}
		if row.PluginState == "stale" || row.PluginState == "legacy" {
			addFinding(report, "legacy-runtime-source", "attention", row.Tool, row.Scope, "A legacy or unverified source is retained; it is not a current Go runtime.", []string{"plugin=" + row.PluginState, "source=" + row.Source.Kind}, row.Relevant)
		}
		if strings.Contains(row.PluginState, "unavailable") || row.PluginState == "query-disabled" || row.PluginState == "state-unreadable" {
			addFinding(report, "plugin-inventory-unavailable", "attention", row.Tool, row.Scope, "Native plugin registration could not be inspected.", []string{"inventory=" + row.PluginState, "source-sha256=" + row.Source.Fingerprint, "version=" + row.Source.Version}, row.Relevant)
		}
		if row.RuntimeState == "duplicate-hook-runtime" || row.HooksState == "activation-conflict" || row.HooksState == "source-mismatch" {
			addFinding(report, "runtime-source-conflict", "blocking", row.Tool, row.Scope, "Configured runtime sources conflict or do not match the selected native source.", []string{"runtime=" + row.RuntimeState, "hooks=" + row.HooksState, "source-sha256=" + row.Source.Fingerprint}, row.Relevant)
		}
		if row.RuntimeState == "needs-trust-review" {
			addFinding(report, "runtime-pending-trust", "attention", row.Tool, row.Scope, "A current source still requires host trust review.", []string{"runtime=needs-trust-review", "source-sha256=" + row.Source.Fingerprint, "version=" + row.Source.Version}, row.Relevant)
		}
	}
	for name, cap := range contracts {
		indexes := []int{}
		for index, row := range report.Tools {
			if row.Tool == name && row.Source.Canonical && row.RuntimeState == "active" {
				indexes = append(indexes, index)
			}
		}
		if len(indexes) > 1 {
			for _, index := range indexes {
				report.Tools[index].RuntimeState = "duplicate-hook-runtime"
			}
			addFinding(report, "duplicate-hook-runtime", "blocking", name, "both", "More than one configured executable runtime is active.", []string{"active-sources=multiple", "preference=" + cap.BothRuntimePreference}, true)
		}
	}
}
