package environmentstatus

import (
	"fmt"
	"runtime"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/findingack"
)

func shellPath(value string) string {
	if runtime.GOOS == "windows" {
		// These are commands for native Windows PowerShell, not Go string
		// literals. Single quotes preserve backslashes, dollar signs and
		// backticks; an authored apostrophe is doubled inside the token.
		return "'" + strings.ReplaceAll(value, "'", "''") + "'"
	}
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func remediationScope(scope string) string {
	switch scope {
	case "global":
		return "--global"
	case "project":
		return "--in-project"
	case "both":
		return "--both"
	default:
		return "--scope " + shellPath(scope)
	}
}

func remediationFor(report *Report, code, tool, scope string) findingack.Remediation {
	result := findingack.Remediation{Description: "Inspect the reported source before changing project or host configuration.", RequiresConfirmation: true}
	root := shellPath(report.Root)
	toolArg := shellPath(tool)
	switch code {
	case "lifecycle-package-incomplete":
		result.Command = fmt.Sprintf("tenetora install --path %s --tools %s %s", root, toolArg, remediationScope(scope))
		result.Description = "Install the lifecycle skill package only in the selected scope."
	case "duplicate-hook-runtime", "runtime-source-conflict":
		result.Command = fmt.Sprintf("tenetora install --path %s --tools %s --both --prune-shadowed --force", root, toolArg)
		result.Description = "Keep one managed runtime after ownership and content verification."
	case "runtime-not-observed", "runtime-observation-invalid", "runtime-observation-mismatch":
		result.Command = fmt.Sprintf("tenetora doctor --tools %s --path %s", toolArg, root)
		result.Description = "Restart or reload the host, trigger one governed session, then verify runtime evidence."
		result.SafeToAutoApply = true
		result.RequiresConfirmation = false
	case "governance-activity-invalid":
		result.Command = fmt.Sprintf("tenetora doctor --path %s", root)
		result.Description = "Inspect the governance trail before relying on recent activity summaries."
		result.SafeToAutoApply = true
		result.RequiresConfirmation = false
	}
	return result
}

func addFinding(report *Report, code, severity, tool, scope, summary string, evidence []string, relevant bool) {
	report.Findings = append(report.Findings, findingack.Identify(Finding{Code: code, Severity: severity, Tool: tool, Scope: scope, Summary: summary, Evidence: append([]string{}, evidence...), AffectsHealth: relevant, Remediation: remediationFor(report, code, tool, scope)}))
}
func HealthSummary(report Report) Health {
	value := Health{Status: "HEALTHY", Summary: "Tenetora governance is healthy for the relevant platforms.", RelevantPlatforms: []string{}, ActivePlatforms: []string{}, NextActions: []string{}}
	for _, row := range report.Tools {
		if row.Relevant && !slices.Contains(value.RelevantPlatforms, row.Tool) {
			value.RelevantPlatforms = append(value.RelevantPlatforms, row.Tool)
		}
		if row.Relevant && (row.RuntimeState == "active" || row.RuntimeState == "active-partial" || row.Tool == "agents" && row.State == "ok") {
			if !slices.Contains(value.ActivePlatforms, row.Tool) {
				value.ActivePlatforms = append(value.ActivePlatforms, row.Tool)
			}
		}
	}
	for _, finding := range report.Findings {
		if finding.Acknowledged {
			value.AcknowledgedFindings++
		}
		if !finding.AffectsHealth || finding.Acknowledged && finding.Severity == "attention" {
			value.DormantFindings++
			continue
		}
		value.ActionableFindings++
		if finding.Severity == "blocking" {
			value.Status = "BLOCKED"
		} else if finding.Severity == "attention" && value.Status != "BLOCKED" {
			value.Status = "ATTENTION"
		}
		if action := finding.Remediation.Description; action != "" && len(value.NextActions) < 3 && !slices.Contains(value.NextActions, action) {
			value.NextActions = append(value.NextActions, action)
		}
	}
	if value.Status == "BLOCKED" {
		value.Summary = "Tenetora governance has blocking findings."
	}
	if value.Status == "ATTENTION" {
		value.Summary = "Tenetora governance has attention findings."
	}
	slices.Sort(value.RelevantPlatforms)
	slices.Sort(value.ActivePlatforms)
	return value
}
