package app

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func homeProjectState(root string) string {
	store, err := governance.OpenProjectRoot(root)
	if err != nil {
		return "needs-repair"
	}
	defer store.Close()
	kind, err := store.EntryKind(governance.Canonical)
	if err != nil {
		if !isMissingHomeFile(err) {
			return "needs-repair"
		}
		if _, legacyErr := store.EntryKind(governance.Legacy); legacyErr == nil {
			return "migration-needed"
		} else if !isMissingHomeFile(legacyErr) {
			return "needs-repair"
		}
		return "not-initialized"
	}
	if !kind.IsDir() {
		return "needs-repair"
	}
	raw, err := store.ReadFile(governance.Canonical+"/manifest.json", strictjson.MaxBytes)
	if err != nil {
		return "needs-repair"
	}
	if _, err := governance.ParseManifest(raw); err != nil {
		return "needs-repair"
	}
	return "initialized"
}
func homeUpgrade(store *safeio.Store) string {
	for _, path := range []string{"state/go-v1/upgrade-transaction.json", "state/upgrade-transaction.json"} {
		raw, err := store.ReadFile(path, 32*1024)
		if isMissingHomeFile(err) {
			continue
		}
		if err != nil {
			return "invalid"
		}
		var fields map[string]any
		if strictjson.Decode(raw, &fields) != nil || fields == nil {
			return "invalid"
		}
		value, ok := fields["status"].(string)
		if !ok {
			return "invalid"
		}
		switch value {
		case "running", "completed", "rolled-back", "blocked":
			return value
		default:
			return "invalid"
		}
	}
	return "none"
}
func runHome(ctx context.Context, lang string, stdout, stderr io.Writer) int {
	root, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(stderr, "Current project is unavailable. / 当前目录不可用。")
		return 1
	}
	project := homeProjectState(root)
	cliState := "managed launcher missing"
	upgrade := "none"
	hint := homeHint{Status: "missing"}
	homes, err := installationHomes()
	if err == nil {
		if _, _, inspectErr := nativeinstall.Inspect(homes.RuntimeHome); inspectErr == nil {
			cliState = "ready"
		} else if _, e := os.Lstat(filepath.Join(homes.RuntimeHome, "bin/tenetora")); e == nil {
			cliState = "unverified; run tenetora doctor"
		}
		if store, e := safeio.Open(homes.RuntimeHome); e == nil {
			upgrade = homeUpgrade(store)
			hint = readHomeHint(store, buildinfo.Version)
			store.Close()
		} else if !isMissingHomeFile(e) {
			upgrade = "invalid"
			hint.Status = "invalid"
		}
	} else {
		cliState = "unavailable; run tenetora doctor"
		upgrade = "invalid"
	}
	next := localized(lang, "Use Tenetora to initialize this project in your AI conversation", "请在 AI 对话中输入“使用 Tenetora 初始化当前项目”")
	switch project {
	case "initialized":
		next = "tenetora doctor"
	case "needs-repair":
		next = localized(lang, "Use Tenetora to update or repair this project's governance", "使用 Tenetora 更新或修复当前项目治理")
	case "migration-needed":
		next = localized(lang, "Use Tenetora to migrate and initialize this project", "使用 Tenetora 迁移并初始化当前项目")
	}
	if upgrade != "none" && upgrade != "completed" && upgrade != "rolled-back" {
		next = "tenetora doctor"
	}
	projectText := project
	cliText := cliState
	upgradeText := upgrade
	if lang == "zh" {
		projectText = map[string]string{"initialized": "已初始化", "needs-repair": "需要修复", "migration-needed": "需要迁移", "not-initialized": "尚未初始化"}[project]
		cliText = map[string]string{"ready": "已就绪", "managed launcher missing": "缺少受管入口", "unverified; run tenetora doctor": "尚未验证，请运行 tenetora doctor", "unavailable; run tenetora doctor": "不可用，请运行 tenetora doctor"}[cliState]
		upgradeText = map[string]string{"none": "无", "completed": "已完成", "rolled-back": "已回滚", "blocked": "已阻断", "running": "进行中", "invalid": "状态损坏"}[upgrade]
	}
	text := fmt.Sprintf("Tenetora %s\n\n%s: %s\n%s: %s\n%s: %s\n", buildinfo.Version, localized(lang, "Project", "当前项目"), projectText, localized(lang, "CLI", "CLI"), cliText, localized(lang, "Upgrade transaction", "升级事务"), upgradeText)
	switch hint.Status {
	case "fresh":
		if hint.Available {
			text += fmt.Sprintf("%s: %s\n", localized(lang, "Cached update available", "缓存显示可用更新"), inputguard.RedactData(hint.Latest))
		}
	case "stale":
		text += localized(lang, "Update check: stale\n", "更新检查：已过期\n")
	case "network-failed":
		text += localized(lang, "Update check: last attempt failed\n", "更新检查：上次检查失败\n")
	case "invalid":
		text += localized(lang, "Update check: unavailable\n", "更新检查：不可用\n")
	}
	if err := ctx.Err(); err != nil {
		return 1
	}
	if _, err := fmt.Fprintf(stdout, "%s\n%s: %s\n", text, localized(lang, "Next", "下一步"), next); err != nil {
		return 1
	}
	return 0
}
