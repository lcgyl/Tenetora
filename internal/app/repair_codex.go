package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/codexassessment"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installplan"
)

const codexRegistrationFix = "codex-legacy-registration"

func runCodexRegistrationRepair(ctx context.Context, root, action, lang string, jsonOutput bool, stdout, stderr io.Writer) int {
	homes, err := installationHomes()
	if err != nil {
		return operationError(stdout, stderr, jsonOutput, err)
	}
	options := installplan.Options{
		Root: root, Homes: homes, Tools: "codex", Scope: "global", Action: "install",
		Version: buildinfo.Version, Mode: "auto", Force: true, RequireFull: true, CodexHooks: "native", CodexLegacyRepair: true,
		Environment: make(map[string]string), Now: time.Now().UTC(),
	}
	for _, entry := range os.Environ() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			options.Environment[key] = value
		}
	}
	assessment, err := installmachine.AssessCodexRepair(ctx, options)
	status, code := "pass", 0
	repairs, applied := []map[string]string{}, []map[string]string{}
	actions := []string{}
	entry := map[string]string{"code": codexRegistrationFix, "source": assessment.ConfigPath, "target": "tenetora@tenetora-local",
		"reason": assessment.Reason, "recoverable": fmt.Sprint(assessment.Recoverable())}
	if assessment.Recoverable() || assessment.Status == "blocked" {
		repairs = append(repairs, entry)
	}
	value := map[string]any{"format": "tenetora-go-repair-v1", "action": action, "fix": codexRegistrationFix,
		"codex_registration": assessment, "application_available": true, "operation_committed": false, "authorization_eligible": false}
	if action == "apply" && err == nil {
		result, applicationErr := installmachine.Execute(ctx, installmachine.Request{Options: options, Now: options.Now})
		err = applicationErr
		value["installation"] = result
		value["operation_committed"] = result.Committed && result.Decision == "applied"
		switch {
		case result.RecoveryRequired:
			status, code = "recovery-required", 2
		case applicationErr != nil:
			status, code = "blocked", 2
		case result.Status == "CURRENT" && result.ReadOnly:
		case (result.Status == "FULL" || result.Status == "PENDING_TRUST") && result.Decision == "applied" &&
			result.Committed && result.Durable && result.CodexRepair != nil:
			status = "repaired"
			assessment.Applied, assessment.ReadOnly = true, false
			value["codex_registration"] = struct {
				installmachine.CodexRepairResult
				Status            string                     `json:"status"`
				Assessment        codexassessment.Assessment `json:"assessment"`
				RollbackConflicts []string                   `json:"rollback_conflicts"`
			}{CodexRepairResult: *result.CodexRepair, Status: "committed", Assessment: assessment, RollbackConflicts: []string{}}
			applied = append(applied, map[string]string{"code": codexRegistrationFix, "source": assessment.ConfigPath,
				"target": "tenetora@tenetora-local", "action": "recovered canonical Codex registration"})
			actions = append(actions,
				localized(lang, "Installed and verified canonical Codex registration.", "已安装并核验 Codex 规范注册。"),
				fmt.Sprintf("%s %s", localized(lang, "Original configuration backup", "原配置备份"), result.CodexRepair.Backup),
			)
			if result.Status == "PENDING_TRUST" {
				actions = append(actions, localized(lang, "Open Codex and approve the new Hook definitions.", "请打开 Codex 并确认新的 Hook 定义。"))
			}
		default:
			status, code = "blocked", 2
		}
	} else if err != nil {
		status, code = "error", 2
	} else if assessment.Status == "blocked" {
		status, code = "blocked", 2
	} else if assessment.Recoverable() {
		status = "needs-repair"
	}
	value["status"], value["repairs"], value["applied"], value["actions"] = status, repairs, applied, actions
	if err != nil {
		value["error"] = inputguard.RedactOutput(err.Error())
	}
	if jsonOutput {
		raw, err := json.Marshal(value)
		var fields map[string]any
		if err != nil || json.Unmarshal(raw, &fields) != nil {
			return 1
		}
		changed := false
		if json.NewEncoder(stdout).Encode(redactPlanData(fields, &changed)) != nil {
			return 1
		}
		return code
	}
	if _, writeErr := fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Tenetora repair", "Tenetora 修复"), status); writeErr != nil {
		return 1
	}
	if len(actions) == 0 && assessment.Reason != "" {
		actions = append(actions, assessment.Reason)
	}
	for _, message := range actions {
		if _, writeErr := fmt.Fprintln(stdout, inputguard.RedactOutput(message)); writeErr != nil {
			return 1
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
	}
	return code
}
