// Package supportdiagnostics exports only documented redacted support facts.
// It never copies configuration, project text, raw events, identities or paths.
package supportdiagnostics

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"math"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
)

const Format = "tenetora-go-support-diagnostics-v1"

var urls = lazypattern.New(`(?i)\b(https?|ssh|git)://[^\s"'<>]+`)
var windowsPaths = lazypattern.New(`(?i)([A-Z]:[\\/]|\\\\)[^\s"'<>;,)}]+`)
var unixPathTokens = lazypattern.New(`/(?:[^\s"'<>;,)}]+)`)
var metadata = lazypattern.New(`^[A-Za-z0-9_.:+-]{1,128}$`)
var assignments = lazypattern.New(`(?i)(authorization|access[_-]?token|refresh[_-]?token|client[_-]?secret|proxy[_-]?authorization|password|passwd|secret|api[_-]?key|token)\s*[:=]\s*(bearer\s+)?[^\s,;&]+`)
var hex64 = lazypattern.New(`^[a-f0-9]{64}$`)

func text(value string) string {
	value = inputguard.RedactData(value)
	value = assignments.ReplaceAllString(value, "[REDACTED]")
	value = urls.ReplaceAllString(value, "[REDACTED_URL]")
	value = windowsPaths.ReplaceAllString(value, "[REDACTED_PATH]")
	value = unixPathTokens.ReplaceAllString(value, "[REDACTED_PATH]")
	chars := []rune(value)
	if len(chars) > 4096 {
		value = string(chars[:4096]) + "…"
	}
	return value
}
func SanitizeText(value string) string { return text(value) }
func meta(value string) string {
	value = text(value)
	if !metadata.MatchString(value) {
		return "[REDACTED]"
	}
	return value
}
func hashMeta(value string) string {
	if hex64.MatchString(value) {
		return value
	}
	return ""
}
func nonnegative(value int) int {
	if value < 0 {
		return 0
	}
	return value
}

type Client struct {
	Version string `json:"version"`
	Engine  string `json:"engine"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}
type Project struct {
	Governance     string `json:"governance"`
	ExecutionState string `json:"execution_state"`
	HistoryStatus  string `json:"history_status"`
	HistoryEvents  int    `json:"history_events"`
}
type Skill struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Mode    string `json:"mode"`
	Version string `json:"version"`
}
type Source struct {
	Kind        string `json:"kind"`
	Version     string `json:"version"`
	Fingerprint string `json:"fingerprint"`
	Present     bool   `json:"present"`
	Canonical   bool   `json:"canonical"`
	Trusted     bool   `json:"trusted"`
}
type Tool struct {
	Tool              string  `json:"tool"`
	Scope             string  `json:"scope"`
	State             string  `json:"state"`
	Mode              string  `json:"mode"`
	Command           string  `json:"command,omitempty"`
	CommandAvailable  bool    `json:"command_available"`
	PluginState       string  `json:"plugin_state"`
	HooksState        string  `json:"hooks_state"`
	ActivationState   string  `json:"activation_state"`
	RegistrationState string  `json:"registration_state"`
	RuntimeState      string  `json:"runtime_state"`
	Skills            []Skill `json:"skills"`
	Source            Source  `json:"source"`
	ObservationStatus string  `json:"observation_status"`
}
type Finding struct {
	ID            string   `json:"finding_id"`
	Code          string   `json:"code"`
	Severity      string   `json:"severity"`
	Tool          string   `json:"tool"`
	Scope         string   `json:"scope"`
	AffectsHealth bool     `json:"affects_health"`
	Acknowledged  bool     `json:"acknowledged"`
	Summary       string   `json:"summary"`
	Evidence      []string `json:"evidence"`
	Remediation   string   `json:"remediation"`
}
type Health struct {
	Status       string `json:"status"`
	Actionable   int    `json:"actionable_findings"`
	Dormant      int    `json:"dormant_findings"`
	Acknowledged int    `json:"acknowledged_findings"`
}
type Runtime struct {
	Status         string `json:"status"`
	Version        string `json:"version"`
	ManifestSHA256 string `json:"manifest_sha256"`
}
type Upgrade struct {
	Status        string `json:"status"`
	Stage         string `json:"stage"`
	TargetVersion string `json:"target_version"`
	Recoverable   bool   `json:"recoverable"`
	Legacy        bool   `json:"legacy"`
}
type Payload struct {
	Format                string       `json:"format"`
	SchemaVersion         int          `json:"schema_version"`
	BundleType            string       `json:"bundle_type"`
	Status                string       `json:"status"`
	Redaction             string       `json:"redaction"`
	Client                Client       `json:"client"`
	Project               Project      `json:"project"`
	Tools                 []Tool       `json:"tools"`
	Findings              []Finding    `json:"findings"`
	Health                Health       `json:"health"`
	Runtime               Runtime      `json:"runtime"`
	Upgrade               Upgrade      `json:"upgrade"`
	Limitations           []string     `json:"limitations"`
	AuthorizationEligible bool         `json:"authorization_eligible"`
	Activity              StateSummary `json:"activity"`
	Alignment             StateSummary `json:"alignment"`
	Delegation            StateSummary `json:"delegation"`
	LocalEnvironment      StateSummary `json:"local_environment"`
	RepositoryUnits       StateSummary `json:"repository_units"`
	HookTiming            Timing       `json:"hook_timing"`
}

type StateSummary struct {
	Status   string         `json:"status"`
	Counts   map[string]int `json:"counts"`
	Problems []string       `json:"problems"`
}

var knownCounts = map[string]bool{"events_considered": true, "rules-context": true, "route": true, "guard-action": true, "alignment-guard": true, "verification-claim": true, "prompt-guard": true, "change-impact-preflight": true, "current_handoff": true, "revision": true, "review_round": true, "registered": true, "missing": true, "unsafe": true, "units": true}

func compactState(value environmentstatus.Snapshot) StateSummary {
	result := StateSummary{Status: meta(value.Status), Counts: map[string]int{}, Problems: []string{}}
	for key, count := range value.Counts {
		if knownCounts[key] {
			result.Counts[key] = nonnegative(count)
		}
	}
	for index, problem := range value.Problems {
		if index >= 64 {
			break
		}
		result.Problems = append(result.Problems, meta(problem))
	}
	return result
}

type TimingGroup struct {
	Platform       string  `json:"platform"`
	Mode           string  `json:"mode"`
	Origin         string  `json:"origin"`
	CacheState     string  `json:"cache_state"`
	Boundary       string  `json:"boundary"`
	Samples        int     `json:"samples"`
	P50MS          float64 `json:"p50_ms"`
	P95MS          float64 `json:"p95_ms"`
	Failed         int     `json:"failed"`
	OverSoftBudget int     `json:"over_soft_budget"`
	SmallSample    bool    `json:"small_sample"`
	QuantileMethod string  `json:"quantile_method"`
}
type Timing struct {
	Status         string        `json:"status"`
	Samples        int           `json:"samples"`
	Failed         int           `json:"failed"`
	OverSoftBudget int           `json:"over_soft_budget"`
	Summary        []TimingGroup `json:"summary"`
}

func Build(report environmentstatus.Report) Payload {
	out := Payload{Format: Format, SchemaVersion: 1, BundleType: "tenetora-diagnostics", Status: "ready", Redaction: "strict", Client: Client{meta(buildinfo.Version), "go", runtime.GOOS, runtime.GOARCH}, Project: Project{meta(report.Governance), meta(report.ExecutionState), meta(report.HistoryStatus), nonnegative(report.HistoryEvents)}, Tools: []Tool{}, Findings: []Finding{}, Health: Health{meta(report.Health.Status), nonnegative(report.Health.ActionableFindings), nonnegative(report.Health.DormantFindings), nonnegative(report.Health.AcknowledgedFindings)}, Runtime: Runtime{meta(report.Runtime.Status), meta(report.Runtime.Version), hashMeta(report.Runtime.ManifestSHA256)}, Upgrade: Upgrade{meta(report.Upgrade.Status), meta(report.Upgrade.Stage), meta(report.Upgrade.TargetVersion), report.Upgrade.Recoverable, report.Upgrade.Legacy}, Limitations: []string{"support-metadata-only", "native-host-execution-not-inferred"}}
	out.Activity = compactState(report.Activity)
	out.Alignment = compactState(report.Alignment)
	out.Delegation = compactState(report.Delegation)
	out.LocalEnvironment = compactState(report.LocalEnvironment)
	out.RepositoryUnits = compactState(report.RepositoryUnits)
	out.HookTiming = Timing{Status: meta(report.HookTiming.Status), Samples: nonnegative(report.HookTiming.Samples), Failed: nonnegative(report.HookTiming.Failed), OverSoftBudget: nonnegative(report.HookTiming.OverSoftBudget), Summary: []TimingGroup{}}
	for index, group := range report.HookTiming.Summary {
		if index >= 128 {
			break
		}
		if math.IsNaN(group.P50MS) || math.IsInf(group.P50MS, 0) || math.IsNaN(group.P95MS) || math.IsInf(group.P95MS, 0) || group.P50MS < 0 || group.P95MS < group.P50MS || group.Samples <= 0 {
			out.HookTiming.Status = "invalid-metadata"
			continue
		}

		out.HookTiming.Summary = append(out.HookTiming.Summary, TimingGroup{meta(group.Platform), meta(group.Mode), meta(group.Origin), meta(group.CacheState), meta(group.Boundary), nonnegative(group.Samples), group.P50MS, group.P95MS, nonnegative(group.Failed), nonnegative(group.OverSoftBudget), group.SmallSample, meta(group.QuantileMethod)})
	}
	if report.QueryStatus != "ready" {
		out.Status = "blocked"
	}
	for index, row := range report.Tools {
		if index >= 64 {
			break
		}
		tool := Tool{Tool: meta(row.Tool), Scope: meta(row.Scope), State: meta(row.State), Mode: meta(row.Mode), CommandAvailable: row.CommandAvailable, PluginState: meta(row.PluginState), HooksState: meta(row.HooksState), ActivationState: meta(row.ActivationState), RegistrationState: meta(row.RegistrationState), RuntimeState: meta(row.RuntimeState), Skills: []Skill{}, Source: Source{meta(row.Source.Kind), meta(row.Source.Version), hashMeta(row.Source.Fingerprint), row.Source.Present, row.Source.Canonical, row.Source.Trusted}, ObservationStatus: meta(row.Observation.Status)}
		if !strings.ContainsAny(row.Command, "/\\:") {
			tool.Command = meta(row.Command)
		}
		for n, skill := range row.Skills {
			if n >= 64 {
				break
			}
			tool.Skills = append(tool.Skills, Skill{meta(skill.Name), meta(skill.State), meta(skill.Mode), meta(skill.Version)})
		}
		out.Tools = append(out.Tools, tool)
	}
	for index, row := range report.Findings {
		if index >= 500 {
			break
		}
		finding := Finding{ID: meta(row.FindingID), Code: meta(row.Code), Severity: meta(row.Severity), Tool: meta(row.Tool), Scope: meta(row.Scope), AffectsHealth: row.AffectsHealth, Acknowledged: row.Acknowledged, Summary: text(row.Summary), Evidence: []string{}, Remediation: text(row.Remediation.Description)}
		for n, value := range row.Evidence {
			if n >= 32 {
				break
			}
			finding.Evidence = append(finding.Evidence, text(value))
		}
		out.Findings = append(out.Findings, finding)
	}
	return out
}

type WriteOptions struct {
	Path, UserHome string
	Force          bool
}
type WriteResult struct {
	Status             string   `json:"status"`
	OperationCommitted bool     `json:"operation_committed"`
	SHA256             string   `json:"sha256"`
	Bytes              int      `json:"bytes"`
	RecoveryStatus     string   `json:"recovery_status,omitempty"`
	RecoveryRequired   bool     `json:"recovery_required"`
	RecoveredPrevious  bool     `json:"recovered_previous"`
	BackupRetained     bool     `json:"backup_retained"`
	RecoveryPaths      []string `json:"recovery_paths,omitempty"`
}

func Archive(payload Payload) ([]byte, error) {
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(raw) > 2*1024*1024 {
		return nil, errors.New("diagnostics metadata exceeds bound")
	}
	raw = append(raw, '\n')
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, entry := range []struct {
		name string
		data []byte
	}{{"diagnostics.json", raw}, {"README.txt", []byte("Tenetora support diagnostics\nOnly documented redacted metadata is included. Project files, local paths, credentials, raw events and identities are excluded. This report does not attest installation, trust, verification or host execution.\n")}} {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		header.SetMode(0600)
		header.SetModTime(time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC))
		file, err := writer.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err := file.Write(entry.data); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}
func Write(ctx context.Context, payload Payload, options WriteOptions) (result WriteResult, returned error) {
	result.Status = "error"
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	raw, err := Archive(payload)
	if err != nil {
		return result, err
	}
	selected, err := installregistry.NormalizePath(options.Path, options.UserHome)
	if err != nil {
		return result, err
	}
	parent, name := filepath.Dir(selected), filepath.Base(selected)
	store, err := safeio.Open(parent)
	if err != nil {
		return result, errors.New("diagnostics output parent must exist as an ordinary directory")
	}
	defer store.Close()
	if store.Path() != parent {
		return result, errors.New("diagnostics output parent changed during selection")
	}
	file, err := store.SelectFileBasename(name, 64*1024*1024)
	if err != nil {
		return result, err
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			returned = errors.Join(returned, closeErr)
			if result.OperationCommitted {
				result.Status = "committed-unconfirmed"
			}
		}
	}()
	publication, err := file.Publish(ctx, raw, options.Force)
	result = WriteResult{Status: publication.Status, OperationCommitted: publication.OperationCommitted, SHA256: publication.SHA256, Bytes: int(publication.Size), RecoveryStatus: publication.RecoveryStatus, RecoveryRequired: publication.RecoveryRequired, RecoveredPrevious: publication.RecoveredPrevious, BackupRetained: publication.BackupRetained, RecoveryPaths: append([]string{}, publication.RecoveryPaths...)}
	return result, err
}
