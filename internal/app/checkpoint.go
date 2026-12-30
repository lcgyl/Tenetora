package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/lcgyl/tenetora/internal/checkpoint"
)

func checkpointFlags(flags *flag.FlagSet) (*string, *bool, *bool, *checkpoint.Identity) {
	root := flags.String("path", ".", "Project directory / 项目目录")
	useJSON := flags.Bool("json", false, "JSON output / JSON 输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	flags.BoolVar(help, "h", false, "Show help / 显示帮助")
	identity := &checkpoint.Identity{}
	flags.StringVar(&identity.Owner, "owner-id", "", "Explicit owner / 所有者")
	flags.StringVar(&identity.Session, "session-id", "", "Session identity / 会话标识")
	flags.StringVar(&identity.Continuity, "conversation-continuity-id", "", "Conversation continuity / 会话连续性")
	flags.StringVar(&identity.Goal, "goal-fingerprint", "", "Goal SHA-256 / 目标摘要")
	return root, useJSON, help, identity
}

func checkpointIdentity(identity *checkpoint.Identity) {
	identity.Owner = strings.TrimSpace(identity.Owner)
	identity.Session = strings.TrimSpace(identity.Session)
	identity.Continuity = strings.TrimSpace(identity.Continuity)
	identity.Goal = strings.TrimSpace(identity.Goal)
	identity.Attempt = strings.TrimSpace(identity.Attempt)
	identity.Provider = strings.TrimSpace(identity.Provider)
	identity.Model = strings.TrimSpace(identity.Model)
	identity.Tool = strings.TrimSpace(identity.Tool)
}

func runCheckpoint(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora checkpoint", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root, useJSON, help, identity := checkpointFlags(flags)
	create := flags.Bool("create", false, "Create from a clean Git worktree / 从干净的 Git 工作树创建")
	list := flags.Bool("list", false, "List checkpoints / 列出检查点")
	inspect := flags.Bool("inspect", false, "Inspect a checkpoint / 检查指定检查点")
	id := flags.String("id", "", "Checkpoint id / 检查点标识")
	ttl := flags.Int("ttl-days", checkpoint.DefaultTTLDays, "Retention in days / 有效天数")
	flags.StringVar(&identity.Attempt, "execution-attempt-id", "", "Execution identity / 执行标识")
	flags.StringVar(&identity.Provider, "provider", "", "Model provider / 模型提供方")
	flags.StringVar(&identity.Model, "model", "", "Model / 模型")
	flags.StringVar(&identity.Tool, "tool", "", "Calling tool / 调用工具")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora checkpoint (--create | --list | --inspect --id <id>) [--path <project>] [--json]")
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0
	}
	if flags.NArg() != 0 || !oneCheckpointAction(*create, *list, *inspect) {
		fmt.Fprintln(stderr, localized(lang, "Select exactly one checkpoint action.", "请选择一个检查点操作。"))
		return 2
	}
	checkpointIdentity(identity)
	var result any
	var err error
	switch {
	case *create:
		result, err = checkpoint.Create(ctx, *root, *identity, *ttl)
	case *list:
		result, err = checkpoint.List(ctx, *root)
	case *inspect:
		result, err = checkpoint.Inspect(ctx, *root, *id, *identity)
	}
	return checkpointResult(stdout, stderr, lang, *useJSON, result, err)
}

func runRollback(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora rollback", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root, useJSON, help, identity := checkpointFlags(flags)
	plan := flags.Bool("plan", false, "Plan rollback / 生成回退计划")
	apply := flags.Bool("apply", false, "Apply a plan in a separate worktree / 在独立工作树执行回退计划")
	to := flags.String("to", "", "Target checkpoint id / 目标检查点标识")
	id := flags.String("plan-id", "", "Rollback plan id / 回退计划标识")
	worktree := flags.String("worktree-path", "", "Write checkout to this path / 恢复工作树路径")
	confirm := flags.Bool("confirm", false, "Confirm worktree creation / 确认创建工作树")
	inPlace := flags.Bool("in-place", false, "Original-worktree rollback is disabled / 禁止原地回退")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora rollback (--plan --to <checkpoint> | --apply --plan-id <plan> --confirm) --owner-id <owner> [--path <project>] [--json]")
		flags.SetOutput(stdout)
		flags.PrintDefaults()
		return 0
	}
	if flags.NArg() != 0 || !oneCheckpointAction(*plan, *apply) {
		fmt.Fprintln(stderr, localized(lang, "Select exactly one rollback action.", "请选择一个回退操作。"))
		return 2
	}
	checkpointIdentity(identity)
	var result any
	var err error
	if *plan {
		result, err = checkpoint.PlanRollback(ctx, *root, *to, *identity)
	} else {
		result, err = checkpoint.ApplyRollback(ctx, *root, *id, identity.Owner, *worktree, *confirm, *inPlace)
	}
	return checkpointResult(stdout, stderr, lang, *useJSON, result, err)
}

func oneCheckpointAction(values ...bool) bool {
	selected := false
	for _, value := range values {
		if value && selected {
			return false
		}
		selected = selected || value
	}
	return selected
}

func checkpointResult(stdout, stderr io.Writer, lang string, useJSON bool, result any, err error) int {
	if err != nil {
		if useJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]string{"status": "error", "error": err.Error()})
		} else {
			fmt.Fprintln(stderr, err)
		}
		return 1
	}
	if useJSON {
		if json.NewEncoder(stdout).Encode(result) != nil {
			return 1
		}
		return 0
	}
	var outputErr error
	switch result := result.(type) {
	case checkpoint.View:
		_, outputErr = fmt.Fprintf(stdout, "%s=%s %s=%s %s=%s\nhead=%s scope=%s expires=%s\n",
			localized(lang, "checkpoint_id", "检查点"), result.ID,
			localized(lang, "status", "状态"), result.Status,
			localized(lang, "integrity", "完整性"), result.Integrity,
			result.Head, result.Scope, result.Expires)
		if outputErr == nil && result.BaselineMatch != nil {
			_, outputErr = fmt.Fprintf(stdout, "current_head=%s baseline_match=%t\n", result.CurrentHead, *result.BaselineMatch)
		}
		if outputErr == nil && result.GoalMatch != nil {
			_, outputErr = fmt.Fprintf(stdout, "goal_match=%t\n", *result.GoalMatch)
		}
	case []checkpoint.View:
		if len(result) == 0 {
			_, outputErr = fmt.Fprintln(stdout, localized(lang, "No checkpoints.", "没有检查点。"))
			break
		}
		for _, row := range result {
			if _, outputErr = fmt.Fprintf(stdout, "%s status=%s integrity=%s created=%s head=%s\n", row.ID, row.Status, row.Integrity, row.Created, row.Head); outputErr != nil {
				break
			}
		}
	case checkpoint.Preview:
		_, outputErr = fmt.Fprintf(stdout, "plan_id=%s status=%s checkpoint_id=%s committed=%d staged=%d unstaged=%d untracked=%t\n%s\n", result.ID,
			result.Status, result.CheckpointID, result.Counts.Committed, result.Counts.Staged, result.Counts.Unstaged, result.Counts.Untracked,
			localized(lang, result.Risk, "回退仅在独立工作树恢复 Git 跟踪内容。当前工作树中的未提交和未跟踪内容仍在原处。"))
	case checkpoint.Applied:
		_, outputErr = fmt.Fprintf(stdout, "plan_id=%s status=%s checkpoint_id=%s recovery_checkpoint_id=%s\n%s %s\n",
			result.ID, result.Status, result.CheckpointID, result.RecoveryID,
			localized(lang, "Recovery worktree", "恢复工作树"), result.RecoveryWorktree)
	}
	if outputErr != nil {
		return 1
	}
	return 0
}
