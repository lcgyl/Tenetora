package environmentstatus

import (
	"encoding/binary"
	"encoding/json"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/installregistry"
)

var legacyJSRunner = lazypattern.New(`(?m)^[ \t]*const[ \t]+TENETORA_RUNNER[ \t]*=[ \t]*join\(\r?\n[ \t]*TENETORA_ROOT,\r?\n[ \t]*"hooks",\r?\n[ \t]*process\.platform[ \t]*===[ \t]*"win32"[ \t]*\?[ \t]*"run-hook\.cmd"[ \t]*:[ \t]*"run-hook",?\r?\n[ \t]*\)[ \t]*;?[ \t]*\r?$`)

func sourceTupleFingerprint(parts ...[]byte) string {
	identity := []byte{}
	for _, part := range parts {
		identity = binary.BigEndian.AppendUint64(identity, uint64(len(part)))
		identity = append(identity, part...)
	}
	return digest(identity)
}

// jsStringDeclaration reads only the literal declarations emitted by the
// adapter producer. It never evaluates JavaScript, imports, or expressions.
func jsStringDeclaration(text, name string) (string, bool) {
	declarations := regexp.MustCompile(`(?m)^[ \t]*const[ \t]+`+regexp.QuoteMeta(name)+`\b`).FindAllStringIndex(text, 3)
	if len(declarations) != 1 {
		return "", false
	}
	pattern := regexp.MustCompile(`(?m)^[ \t]*const[ \t]+` + regexp.QuoteMeta(name) + `[ \t]*=[ \t]*("(?:\\.|[^"\\\r\n])*")[ \t]*;?[ \t]*\r?$`)
	match := pattern.FindStringSubmatch(text)
	if len(match) != 2 {
		return "", false
	}
	var value string
	if json.Unmarshal([]byte(match[1]), &value) != nil || value == "" || len(value) > 4096 {
		return "", false
	}
	return value, true
}

// inspectJSRuntime keeps installed source declarations separate from native Go
// provenance. The frozen JS/TS producers still invoke hooks/run-hook; their
// markers and matching versions cannot attest a current Go process adapter.
func inspectJSRuntime(row ToolInstall, raw []byte, path string, options Options, runtime Runtime) ToolInstall {
	row.Path = path
	row.Mode = "runtime-adapter"
	row.HookMode = "runtime-adapter"
	row.PluginState = "present"
	row.RegistrationState = "present"
	row.HooksState = "unknown"
	row.ActivationState = "unknown"
	row.RuntimeState = "inactive"
	row.DegradedReason = ""
	locator := path
	if canonical, err := installregistry.NormalizePath(path, options.Homes.UserHome); err == nil {
		locator = canonical
	}
	row.Source = SourceBinding{Platform: row.Tool, Scope: row.Scope, Kind: "runtime-adapter", Present: true, Fingerprint: sourceTupleFingerprint([]byte(row.Tool), []byte(locator), raw), Locator: locator}
	if row.Observation.Status == "" {
		row.Observation.Status = "not-observed"
	}
	if len(raw) > 1024*1024 || !utf8.Valid(raw) || (row.Tool != "opencode" && row.Tool != "pi") {
		row.PluginState = "conflict"
		row.HooksState = "invalid"
		row.DegradedReason = "adapter-source-invalid"
		return row
	}
	text := string(raw)
	version, versionOK := jsStringDeclaration(text, "TENETORA_VERSION")
	if versionOK && versionPattern.MatchString(version) && len(version) <= 128 {
		row.Source.Version = version
	} else {
		versionOK = false
	}
	marker, markerOK := jsStringDeclaration(text, "TENETORA_MARKER")
	expectedMarker := "tenetora-runtime-adapter"
	if row.Tool == "pi" {
		expectedMarker = "tenetora-pi-runtime-adapter"
	}
	legacy := row.Tool == "opencode" && (filepath.Base(path) == "agent-harness.js" || markerOK && marker == "agent-harness-runtime-adapter")
	if legacy {
		row.PluginState = "legacy"
		row.RegistrationState = "legacy-present"
		row.HooksState = "legacy"
		row.RuntimeState = "legacy-inactive"
		row.DegradedReason = "legacy-adapter-source"
		return row
	}
	if !markerOK || marker != expectedMarker {
		row.PluginState = "conflict"
		row.HooksState = "invalid"
		row.DegradedReason = "adapter-marker-invalid"
		return row
	}
	rootValue, rootOK := jsStringDeclaration(text, "TENETORA_ROOT")
	if !versionOK || !rootOK {
		row.PluginState = "stale"
		row.DegradedReason = "adapter-declarations-invalid"
		return row
	}
	if !filepath.IsAbs(rootValue) && rootValue != "~" && !strings.HasPrefix(rootValue, "~/") && !strings.HasPrefix(rootValue, "~\\") {
		row.PluginState = "conflict"
		row.HooksState = "invalid"
		row.DegradedReason = "adapter-runtime-root-invalid"
		return row
	}
	root, err := installregistry.NormalizePath(rootValue, options.Homes.UserHome)
	if err != nil {
		row.PluginState = "conflict"
		row.HooksState = "invalid"
		row.DegradedReason = "adapter-runtime-root-invalid"
		return row
	}
	if !ordinaryDirectory(root, options.Homes.UserHome) {
		row.PluginState = "stale"
		row.DegradedReason = "adapter-runtime-root-missing"
		return row
	}
	oldRunner := legacyJSRunner.MatchString(text)
	if oldRunner {
		platformInvocation := regexp.MustCompile(`(?m)^[ \t]*return[ \t]+\{[ \t]*command:[ \t]*TENETORA_RUNNER,[ \t]*args:[ \t]*\[mode,[ \t]*"--platform",[ \t]*"` + regexp.QuoteMeta(row.Tool) + `"\][ \t]*\}[ \t]*;?[ \t]*\r?$`)
		if !platformInvocation.MatchString(text) {
			row.PluginState = "stale"
			row.HooksState = "invalid"
			row.DegradedReason = "adapter-platform-invocation-invalid"
			return row
		}
		row.PluginState = "legacy"
		row.HooksState = "legacy-runner"
		row.RuntimeState = "legacy-inactive"
		row.DegradedReason = "legacy-hook-runner"
		rootVersion, err := readAbsolute(filepath.Join(root, "skills/tenetora/VERSION"), options.Homes.UserHome, 256)
		if err == nil {
			row.Source.Fingerprint = sourceTupleFingerprint([]byte(row.Tool), []byte(locator), raw, []byte(root), rootVersion)
		}
		if err != nil || strings.TrimSpace(string(rootVersion)) != version {
			row.PluginState = "stale"
			row.DegradedReason = "adapter-package-version-mismatch"
			return row
		}
	}
	if runtime.Version != "" && version != runtime.Version {
		row.PluginState = "stale"
		row.DegradedReason = "adapter-version-mismatch"
		return row
	}
	if root != options.Homes.RuntimeHome {
		row.PluginState = "stale"
		row.DegradedReason = "adapter-runtime-root-mismatch"
		return row
	}
	if oldRunner {
		return row
	}
	// The Go producers are original migration tasks T39/T40. Until their exact
	// process entry and compiled source contract exist, source declarations are
	// installed facts, never native execution or trust evidence.
	row.DegradedReason = "go-adapter-source-contract-unavailable"
	return row
}
