package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installunit"
)

func wantsInstallProgress(mode string, out io.Writer) bool {
	terminal, _ := out.(*os.File)
	return mode == "always" || mode == "auto" && terminal != nil && hooksInteractive(terminal)
}

func beginInstallProgress(out io.Writer, lang string, enabled, upgrade bool) (applying func(), finish func(int)) {
	if !enabled {
		return func() {}, func(int) {}
	}
	preparing := localized(lang, "[1/3] Preparing installation", "[1/3] 正在准备安装")
	applyingText := localized(lang, "[2/3] Applying installation", "[2/3] 正在应用安装")
	completed := localized(lang, "[3/3] Installation complete", "[3/3] 安装完成")
	stopped := localized(lang, "Installation stopped", "安装已停止")
	if upgrade {
		preparing = localized(lang, "[1/3] Preparing upgrade", "[1/3] 正在准备升级")
		applyingText = localized(lang, "[2/3] Applying upgrade", "[2/3] 正在应用升级")
		completed = localized(lang, "[3/3] Upgrade complete", "[3/3] 升级完成")
		stopped = localized(lang, "Upgrade stopped", "升级已停止")
	}
	fmt.Fprintln(out, preparing)
	return func() { fmt.Fprintln(out, applyingText) }, func(exitCode int) {
		if exitCode == 0 {
			fmt.Fprintln(out, completed)
		} else {
			fmt.Fprintln(out, stopped)
		}
	}
}

func runInstallMachine(ctx context.Context, options installplan.Options, lang string, jsonOutput bool, stdout, stderr io.Writer) int {
	result, err := installmachine.Execute(ctx, installmachine.Request{Options: options, Now: options.Now})
	return writeMachineResult(result, err, lang, jsonOutput, stdout, stderr)
}

func writeMachineResult(result installmachine.Result, err error, lang string, jsonOutput bool, stdout, stderr io.Writer) int {
	if jsonOutput {
		// A single project shadow still uses the machine coordinator to keep
		// governance and registry writes transactional. Its public install
		// contract remains the unit result expected by the single-surface CLI.
		var shadowResult *installunit.Result
		surfaceCount := 0
		for n := range result.Units {
			if result.Units[n].Kind == "surface" {
				surfaceCount++
				if result.Units[n].Result.RuntimeRole == installunit.RuntimeSkillsOnlyShadow {
					value := result.Units[n].Result
					shadowResult = &value
				}
			}
		}
		if surfaceCount == 1 && shadowResult != nil && result.Committed && result.Durable && !result.RecoveryRequired &&
			(result.Status == "FULL" || result.Status == "PENDING_TRUST") {
			if json.NewEncoder(stdout).Encode(shadowResult) != nil {
				return 1
			}
			return machineResultExit(result, err)
		}
		if json.NewEncoder(stdout).Encode(result) != nil {
			return 1
		}
	} else {
		if result.RecoveredOperation != nil {
			if _, writeErr := fmt.Fprintln(stdout, localized(lang, "Recovered the previous interrupted installation.", "已恢复上次中断的安装流程。")); writeErr != nil {
				return 1
			}
		}
		if _, writeErr := fmt.Fprintf(stdout, "%s: %s; %s=%d; %s=%t; %s=%t; decision=%s; recovery_required=%t\n", localized(lang, "Machine installation", "机器安装"), result.Status, localized(lang, "surfaces", "安装面"), result.SurfaceCount, localized(lang, "committed", "已提交"), result.Committed, localized(lang, "durable", "持久化"), result.Durable, result.Decision, result.RecoveryRequired); writeErr != nil {
			return 1
		}
		for _, u := range result.Units {
			unitState := u.Status
			if u.Compensated {
				unitState = "COMPENSATED"
			} else if u.RecoveryRequired {
				unitState = "RECOVERY_REQUIRED"
			}
			if u.Kind == "governance" {
				detail := ""
				switch {
				case u.RecoveryRequired:
					detail = localized(lang, "recovery required", "需要恢复")
				case u.Compensated:
					detail = localized(lang, "original files restored", "已恢复原文件")
				case u.ValidatedKeep:
					detail = localized(lang, "verified and kept", "已核验并保留")
				case u.GovernanceStatus == "repaired":
					detail = localized(lang, "updated operational references", "已修正运行引用")
				case u.GovernanceStatus == "migrated":
					detail = localized(lang, "migrated project governance", "已迁移项目治理")
				default:
					detail = localized(lang, "update unconfirmed", "更新未确认")
				}
				if _, writeErr := fmt.Fprintf(stdout, "- %s %s: %s (%s)\n", localized(lang, "Governance", "项目治理"), inputguard.RedactOutput(u.Project), unitState, detail); writeErr != nil {
					return 1
				}
				continue
			}
			if _, writeErr := fmt.Fprintf(stdout, "- %s: %s (%s)\n", inputguard.RedactOutput(u.Key), unitState, u.Result.Postflight); writeErr != nil {
				return 1
			}
			if u.Result.OfficialMarketplaceRepaired && result.Committed && result.Durable && !u.Compensated && !u.RecoveryRequired {
				if _, writeErr := fmt.Fprintln(stdout, localized(lang, "  Repaired verified Codex official marketplace source paths.", "  已修复通过核验的 Codex 官方市场来源路径。")); writeErr != nil {
					return 1
				}
			}
		}
		if result.Error != "" {
			if _, writeErr := fmt.Fprintln(stderr, result.Error); writeErr != nil {
				return 1
			}
		}
		for _, exclude := range result.GitExcludes {
			if _, writeErr := fmt.Fprintf(stdout, "- %s %s: %s\n", localized(lang, "Git exclude", "Git 本地忽略"), inputguard.RedactOutput(exclude.Repository), exclude.Status); writeErr != nil {
				return 1
			}
		}
	}
	return machineResultExit(result, err)
}

func machineResultExit(result installmachine.Result, err error) int {
	if errors.Is(err, installmachine.ErrUnsupported) {
		return 2
	}
	if err != nil || !result.Committed || !result.Durable || result.RecoveryRequired || result.Status != "FULL" && result.Status != "PENDING_TRUST" {
		return 1
	}
	return 0
}
