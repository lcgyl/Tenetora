package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

type releaseDefaultsRevision struct {
	Revision int `json:"project_defaults_version"`
}

// The selected release supplies its own revision. Older workers can finish
// an upgrade without this advisory, which carries no installation authority.
func targetDefaultsRevision(ctx context.Context, candidate selectedRuntimeInput, root string) int {
	target, ok := candidate.(interface {
		RunImage(context.Context, func(string) (bool, error)) error
	})
	if !ok {
		return 0
	}
	var reply releaseDefaultsRevision
	available := false
	err := target.RunImage(ctx, func(executable string) (bool, error) {
		var output upgradePlanBuffer
		process, err := verification.RunProcess(ctx, root, []string{executable, "__release-contract", "defaults-version"},
			15*time.Second, source.RepositoryEnv(), nil, &output, io.Discard)
		available = err == nil && process.Passed && process.ExitCode == 0 && process.ProcessTreeClean &&
			!output.overflow && strictjson.Decode(output.Bytes(), &reply) == nil && reply.Revision > 0
		return process.ProcessTreeClean, err
	})
	if err != nil || !available {
		return 0
	}
	return reply.Revision
}

type upgradeProjectUpdate struct {
	ProjectPath            string `json:"project_path"`
	Status                 string `json:"status"`
	Reason                 string `json:"reason"`
	ProjectDefaultsVersion *int   `json:"project_defaults_version"`
	RuntimeDefaultsVersion int    `json:"runtime_defaults_version"`
	ModelAction            string `json:"model_action"`
	Automatic              bool   `json:"automatic"`
}

type upgradeProjectUpdates struct {
	ProjectUpdate  *upgradeProjectUpdate  `json:"project_update,omitempty"`
	ProjectUpdates []upgradeProjectUpdate `json:"project_updates,omitempty"`
}

func readUpgradeProjectUpdates(ctx context.Context, options installplan.Options, revision int) upgradeProjectUpdates {
	var result upgradeProjectUpdates
	if revision < 1 {
		return result
	}
	roots := []string{options.Root}
	if registered, err := installregistry.Read(ctx, installregistry.Options{Homes: options.Homes}); err == nil {
		for _, entry := range registered.Document.Projects {
			roots = append(roots, entry.Path)
		}
	}
	seen := map[string]bool{}
	for _, root := range roots {
		if ctx.Err() != nil {
			break
		}
		root, err := installregistry.NormalizePath(root, options.Homes.UserHome)
		if err != nil || seen[root] {
			continue
		}
		seen[root] = true
		recorded, auditPending, pending := governance.PendingProjectDefaults(ctx, root, revision)
		if !pending {
			continue
		}
		// This is a local CLI locator, also present in machine upgrade output.
		// JSON and terminal renderers escape it so it remains usable.
		item := upgradeProjectUpdate{ProjectPath: root, ProjectDefaultsVersion: recorded,
			RuntimeDefaultsVersion: revision, Status: "recommended", Reason: "project-defaults-behind-runtime",
			ModelAction: "use tenetora-update 更新 .tenetora"}
		if auditPending {
			item.Status, item.Reason = "audit-pending", "project-defaults-review-audit-pending"
			item.ModelAction = "tenetora audit --strict --path ."
		}
		result.ProjectUpdates = append(result.ProjectUpdates, item)
	}
	if len(result.ProjectUpdates) > 0 {
		result.ProjectUpdate = &result.ProjectUpdates[0]
	}
	return result
}

func writeUpgradeSuccess(result installmachine.Result, updates upgradeProjectUpdates, lang string, jsonOutput bool, stdout, stderr io.Writer) int {
	if jsonOutput {
		if json.NewEncoder(stdout).Encode(struct {
			installmachine.Result
			upgradeProjectUpdates
		}{result, updates}) != nil {
			return 1
		}
		return 0
	}
	if code := writeMachineResult(result, nil, lang, false, stdout, stderr); code != 0 {
		return code
	}
	if len(updates.ProjectUpdates) == 0 {
		return 0
	}
	if _, err := fmt.Fprintf(stdout, localized(lang, "Project governance update: %d project(s) require semantic review or audit acceptance. Project rules are reviewed separately.\n",
		"项目治理更新：%d 个项目待语义审查或审计验收。项目规则需单独审查。\n"), len(updates.ProjectUpdates)); err != nil {
		return 1
	}
	for _, item := range updates.ProjectUpdates {
		message := localized(lang, "Run `use tenetora-update update .tenetora` in the project's conversation.",
			"请在该项目对话中执行 `use tenetora-update 更新 .tenetora`。")
		if item.Status == "audit-pending" {
			message = localized(lang, "Run `tenetora audit --strict --path .` in this project. Resolve audit issues, then rerun `tenetora review --confirm-defaults-reviewed --path .`.",
				"请在该项目执行 `tenetora audit --strict --path .`。解决审计问题后重新执行 `tenetora review --confirm-defaults-reviewed --path .`。")
		}
		if _, err := fmt.Fprintf(stdout, "- %s: %s\n", strconv.QuoteToGraphic(item.ProjectPath), message); err != nil {
			return 1
		}
	}
	return 0
}
