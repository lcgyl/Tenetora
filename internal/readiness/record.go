package readiness

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"path/filepath"
	"slices"
	"time"

	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

var recordNames = []string{"preview-retirement", "projection-contracts"}
var pythonExecutable = lazypattern.New(`(?i)^python(?:3(?:\.[0-9]+)*)?(?:\.exe)?$`)
var digest = lazypattern.New(`^[0-9a-f]{64}$`)

type releaseRecord struct {
	Version    int                        `json:"version"`
	Commit     string                     `json:"commit"`
	ObservedAt time.Time                  `json:"observed_at"`
	Checks     map[string]json.RawMessage `json:"checks"`
}
type recordCheck struct {
	Command   string `json:"command"`
	ExitCode  int    `json:"exit_code"`
	Log       string `json:"log"`
	LogSHA256 string `json:"log_sha256"`
	Claim     string `json:"claim_proof"`
}
type policy struct {
	Version          int                 `json:"version"`
	Checks           map[string][]string `json:"checks"`
	PreviewInventory json.RawMessage     `json:"preview_inventory,omitempty"`
}
type recordEvidence struct {
	ID, Command string
	Evidence    claim.RepositoryEvidence
}

// policyMatches never starts or discovers Python. Only a first executable
// placeholder is supported; all subsequent arguments match byte-for-byte.
// The exact recorded executable remains bound to the observed native receipt.
func policyMatches(expected, actual []string) bool {
	if len(actual) == 0 || len(actual) != len(expected) {
		return false
	}
	wanted := slices.Clone(expected)
	for i, arg := range wanted {
		if arg == "{python}" {
			if i != 0 || !pythonExecutable.MatchString(filepath.Base(actual[0])) {
				return false
			}
			wanted[i] = actual[0]
		}
	}
	return slices.Equal(wanted, actual)
}
func releaseChecks(ctx context.Context, request Request, head string, now time.Time, in *inputs) ([]Check, []recordEvidence) {
	checks, records, err := inspectRecord(ctx, request, head, now, in)
	if err != nil {
		checks = []Check{}
		for _, name := range recordNames {
			checks = append(checks, failed(name, "release-evidence-missing-or-invalid", "Source-bound preflight record, policy, observed claim or original execution log is missing, stale or inconsistent."))
		}
		return checks, nil
	}
	return checks, records
}
func inspectRecord(ctx context.Context, request Request, head string, now time.Time, in *inputs) ([]Check, []recordEvidence, error) {
	path, err := relativeRecord(request.Root, request.ReleaseRecord)
	if err != nil {
		return nil, nil, err
	}
	raw, err := in.read(path)
	if err != nil {
		return nil, nil, err
	}
	var record releaseRecord
	if err := strictjson.DecodeFields(raw, &record, "version", "commit", "observed_at", "checks"); err != nil {
		return nil, nil, err
	}
	age := now.Sub(record.ObservedAt)
	if record.Version != 1 || record.Commit != head || record.ObservedAt.IsZero() || age < 0 || age > 24*time.Hour || len(record.Checks) != 2 {
		return nil, nil, errors.New("record identity or freshness is invalid")
	}
	raw, err = in.read("release/readiness-policy.json")
	if err != nil {
		return nil, nil, err
	}
	var configured policy
	if strictjson.Decode(raw, &configured) != nil || configured.Version != 1 || len(configured.Checks) != 2 {
		return nil, nil, errors.New("release policy is invalid")
	}
	checks := []Check{}
	records := []recordEvidence{}
	for _, name := range recordNames {
		var check recordCheck
		if err := strictjson.DecodeFields(record.Checks[name], &check, "command", "exit_code", "log", "log_sha256", "claim_proof"); err != nil {
			return nil, nil, err
		}
		argv, err := verification.ParseCommand(check.Command)
		if err != nil || !policyMatches(configured.Checks[name], argv) || check.ExitCode != 0 || !digest.MatchString(check.LogSHA256) {
			return nil, nil, errors.New("preflight command or result differs from policy")
		}
		logPath, err := relativeRecord(request.Root, check.Log)
		if err != nil || filepath.IsAbs(check.Log) {
			return nil, nil, errors.New("preflight log path is unsafe")
		}
		log, err := in.read(logPath)
		if err != nil || sum(log) != check.LogSHA256 {
			return nil, nil, errors.New("preflight log changed")
		}
		evidence, err := claim.ReadRepositoryEvidence(ctx, request.Root, check.Claim, check.Command, true)
		if err != nil || len(evidence.Scope) != 0 || evidence.ExecutedAt.IsZero() || evidence.ExecutedAt.After(record.ObservedAt) || now.Sub(evidence.ExecutedAt) > 24*time.Hour {
			return nil, nil, errors.New("preflight requires fresh full-scope observed native evidence")
		}
		joined, err := combinedLog(in, evidence)
		if err != nil || joined != check.LogSHA256 {
			return nil, nil, errors.New("preflight log does not belong to claimed execution")
		}
		checks = append(checks, Check{Name: name, Status: "pass", Code: "release-evidence-verified", Message: "Policy command, current source and original observed execution logs match.", Evidence: "recorded execution; remote state observed at record time"})
		records = append(records, recordEvidence{check.Claim, check.Command, evidence})
	}
	return checks, records, nil
}
