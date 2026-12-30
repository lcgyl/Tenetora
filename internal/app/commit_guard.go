package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/lcgyl/tenetora/internal/commitguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

func runGitGuard(ctx context.Context, root, messageFile, indexFile, lang string, options commitguard.Options, jsonOutput bool, stdout, stderr io.Writer) int {
	if options.Operation != "commit" && options.Operation != "push" {
		fmt.Fprintln(stderr, "Git guard operation must be commit or push. / Git操作参数无效。")
		return 2
	}
	var activityStore *safeio.Store
	var rootInfo, governanceInfo fs.FileInfo
	var activityFence func() error
	if indexFile != "" {
		selected, err := source.OpenGuardIndex(ctx, root, options.GitPath, indexFile)
		if err != nil {
			if jsonOutput {
				json.NewEncoder(stdout).Encode(map[string]any{"status": "fail", "code": "effective-git-index-unavailable"})
			} else {
				fmt.Fprintln(stderr, localized(lang, "The selected Git index is unavailable, unsafe or changed.", "所选 Git 索引不可用、不安全或已经变化。"))
			}
			return 1
		}
		defer selected.Close()
		options.GitIndex = selected
		activityStore, err = safeio.Open(root)
		if err != nil {
			return operationError(stdout, stderr, jsonOutput, fmt.Errorf("selected guard namespace is unavailable"))
		}
		defer activityStore.Close()
		rootInfo, err = activityStore.RootInfo()
		directory, directoryErr := activityStore.OpenDirectory(".tenetora")
		if directoryErr != nil {
			return operationError(stdout, stderr, jsonOutput, fmt.Errorf("selected guard namespace is unavailable"))
		}
		governanceInfo, directoryErr = directory.Stat(".")
		directory.Close()
		if err != nil || directoryErr != nil {
			return operationError(stdout, stderr, jsonOutput, fmt.Errorf("selected guard namespace is unavailable"))
		}
		activityFence = func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			current, err := safeio.Open(root)
			if err != nil {
				return safeio.ErrChanged
			}
			defer current.Close()
			currentRoot, err := current.RootInfo()
			if err != nil || !os.SameFile(rootInfo, currentRoot) {
				return safeio.ErrChanged
			}
			currentGovernance, err := current.OpenDirectory(".tenetora")
			if err != nil {
				return safeio.ErrChanged
			}
			info, err := currentGovernance.Stat(".")
			currentGovernance.Close()
			if err != nil || !os.SameFile(governanceInfo, info) || governanceInfo.Mode() != info.Mode() {
				return safeio.ErrChanged
			}
			return options.GitIndex.Validate(ctx)
		}
	}
	if messageFile != "" && options.Operation == "commit" {
		inputs, err := collectExternal(ctx, nil, []string{messageFile}, false, "commit-message", nil)
		if err != nil {
			activity := recordFinalizedGuard(ctx, root, "git-guard", options.Operation, "error", false)
			if jsonOutput {
				json.NewEncoder(stdout).Encode(map[string]any{"status": "error", "message": err.Error(), "activity": activity})
			} else {
				fmt.Fprintln(stderr, err.Error())
			}
			return 1
		}
		options.Message = &inputs[0].Text
	}
	result, err := commitguard.Run(ctx, root, options)
	if messageFile != "" && options.Operation == "commit" {
		current, readErr := collectExternal(ctx, nil, []string{messageFile}, false, "commit-message", nil)
		if readErr != nil || options.Message == nil || len(current) != 1 || current[0].Text != *options.Message {
			result.Status = "fail"
			result.Checks = append(result.Checks, commitguard.Check{Name: "commit-message-file", Status: "fail", Code: "commit-message-file-changed"})
		}
	}
	if err != nil {
		result.Status = "fail"
		result.Checks = append(result.Checks, commitguard.Check{Name: "guard-inspection", Status: "fail", Code: "guard-inspection-unavailable"})
	}
	if result.Status == "pass" {
		result = commitguard.Observe(ctx, root, result)
	}
	if err := commitguard.ValidateResultIndex(ctx, result); err != nil {
		result.Status = "fail"
		result.Checks = append(result.Checks, commitguard.Check{Name: "effective-git-index", Status: "fail", Code: "effective-git-index-changed"})
	}
	if activityFence != nil && activityFence() != nil {
		result.Status = "fail"
		result.Checks = append(result.Checks, commitguard.Check{Name: "guard-namespace", Status: "fail", Code: "guard-namespace-changed"})
	}
	if options.GitIndex == nil {
		result = commitguard.ObserveActivity(ctx, root, result)
	}
	if jsonOutput {
		if err := json.NewEncoder(stdout).Encode(result); err != nil {
			return 1
		}
	} else {
		for _, check := range result.Checks {
			if _, err := fmt.Fprintf(stdout, "%s: %s (%s)\n", check.Name, check.Status, check.Code); err != nil {
				return 1
			}
		}
		if _, err := fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Git guard", "Git守卫"), result.Status); err != nil {
			return 1
		}
	}
	if options.GitIndex != nil {
		// Output has finalized. A late selected-index error invalidates this
		// command, but cannot rewrite output or fabricate a successful fact.
		if err := activityFence(); err != nil {
			fmt.Fprintln(stderr, localized(lang, "The selected Git index changed after output; activity is unconfirmed.", "输出后所选 Git 索引发生变化；活动记录状态无法确认。"))
			return 1
		}
		result = commitguard.ObserveActivityChecked(ctx, activityStore, result, activityFence)
		if err := activityFence(); err != nil {
			fmt.Fprintln(stderr, localized(lang, "Git guard output retained; selected input changed during activity recording.", "Git 门禁输出已保留；活动记录期间所选输入发生变化。"))
			return 1
		}
		if result.Activity != nil && result.Activity.Status == "unconfirmed" {
			fmt.Fprintln(stderr, localized(lang, "Git guard output retained; activity recording is unconfirmed.", "Git 门禁输出已保留；活动记录状态无法确认。"))
		}
	}
	if result.Status != "pass" {
		return 1
	}
	return 0
}
