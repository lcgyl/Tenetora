package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/lcgyl/tenetora/internal/impact"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/statepublication"
)

func runImpact(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora impact", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	flags.StringVar(root, "p", ".", "Selected project / 所选项目")
	for _, name := range []string{"status", "start", "complete", "cancel"} {
		flags.Bool(name, false, "Select lifecycle action / 生命周期动作")
	}
	var start impact.StartRequest
	var finish impact.CompleteRequest
	flags.StringVar(&start.GitPath, "git-path", "", "Explicit Git repository / 显式 Git 仓库")
	flags.StringVar(&start.Kind, "kind", "", "Contract category / 合同类别")
	flags.StringVar(&start.Summary, "summary", "", "Bounded summary / 有界摘要")
	flags.Var((*alignmentStrings)(&start.Tools), "impact-tool", "Structural or fallback tool / 结构工具或后备工具")
	flags.Var((*alignmentStrings)(&start.Symbols), "symbol", "Affected symbol / 受影响符号")
	flags.Var((*alignmentStrings)(&start.Scopes), "scope", "Compatibility scope / 兼容范围")
	flags.Var((*alignmentStrings)(&start.Affected), "affected-file", "Relative affected file / 相对受影响文件")
	flags.IntVar(&start.ReferenceCount, "reference-count", 0, "Observed references / 引用数量")
	flags.StringVar(&start.BaselineCommand, "baseline-command", "", "Declared baseline command / 基线命令声明")
	flags.StringVar(&start.BaselineStatus, "baseline-status", "", "passed|failed|skipped")
	flags.StringVar(&start.BaselineReason, "baseline-reason", "", "Reason for skipping baseline / 跳过理由")
	flags.BoolVar(&start.Replace, "replace", false, "Explicit replacement / 显式替换")
	flags.StringVar(&start.ExpectedID, "expected-preflight-id", "", "Exact active preflight ID / 活动预检标识")
	flags.StringVar(&finish.RescanCommand, "rescan-command", "", "Declared rescan / 重扫声明")
	flags.StringVar(&finish.RescanStatus, "rescan-status", "", "passed|failed")
	flags.StringVar(&finish.VerificationCommand, "verification-command", "", "Declared verification / 验证声明")
	flags.StringVar(&finish.VerificationStatus, "verification-status", "", "passed|failed")
	reason := flags.String("reason", "", "Cancellation reason / 取消理由")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON 输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora impact --status|--start|--complete|--cancel [-p <project>] [--json]")
		return 0
	}
	action := ""
	count := 0
	flags.Visit(func(f *flag.Flag) {
		for _, name := range []string{"status", "start", "complete", "cancel"} {
			if f.Name == name {
				action = name
				count++
			}
		}
	})
	if count != 1 || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Select exactly one impact action.")
		return 2
	}
	var value impact.Result
	var err error
	finish.GitPath = start.GitPath
	switch action {
	case "status":
		value, err = impact.Status(ctx, *root)
	case "start":
		value, err = impact.Start(ctx, *root, start, time.Now())
	case "complete":
		value, err = impact.Complete(ctx, *root, finish, time.Now())
	case "cancel":
		value, err = impact.Cancel(ctx, *root, *reason, time.Now())
	}
	exit := 0
	var publication statepublication.Result
	hasPublication := false
	var previousRecovery statepublication.Result
	hasPreviousRecovery := false
	if err != nil {
		value = impact.Result{Format: impact.Format, Status: "error", Message: inputguard.RedactOutput(err.Error())}
		previousRecovery, hasPreviousRecovery = statepublication.RecoveryResultFromError(err)
		publication, hasPublication = statepublication.ResultFromError(err)
		if hasPreviousRecovery {
			value.Status = "recovery-required"
		} else if hasPublication && publication.Publication.Committed {
			var actual impact.Record
			if json.Unmarshal(publication.Body, &actual) == nil {
				value.Record, value.Revision, value.Lifecycle = &actual, actual.Revision, actual.Lifecycle
			}
			value.Status = "committed-unconfirmed"
		} else if hasPublication && publication.Publication.Published {
			value.Status = "publication-pending"
		}
		exit = 2
	} else if value.Status == "error" {
		exit = 2
	} else if value.Status == "fail" {
		exit = 1
	}
	if *jsonOutput {
		raw, _ := json.Marshal(value)
		var fields any
		if json.Unmarshal(raw, &fields) != nil {
			return 2
		}
		changed := false
		fields = redactPlanData(fields, &changed)
		if object, ok := fields.(map[string]any); ok {
			if hasPreviousRecovery {
				object["operation_committed"], object["current_action_started"], object["recovery_required"] = false, false, true
				object["prior_recovery"] = map[string]any{"publication": previousRecovery.Publication, "intent_sha256": previousRecovery.IntentSHA, "candidate_event_id": previousRecovery.Candidate.Body.EventID, "domain_fact_committed": previousRecovery.FactCommitted, "domain_fact_durable": previousRecovery.FactDurable}
			} else if hasPublication {
				object["publication"] = publication.Publication
				object["operation_committed"] = publication.Publication.Committed
				object["publication_finalized"] = publication.FactCommitted && publication.FactDurable
				object["recovery_required"] = publication.Publication.RecoveryRequired
			} else if err != nil {
				object["operation_committed"] = false
				if fixed, ok := safeio.FixedOutcomeFromError(err); ok {
					object["publication"], object["recovery_required"] = fixed, fixed.RecoveryRequired
				}
			} else if action != "status" && value.Status == "pass" && value.Revision > 0 {
				object["operation_committed"], object["publication_finalized"] = true, true
			}
		}
		if json.NewEncoder(stdout).Encode(fields) != nil {
			return 2
		}
	} else {
		label := "tenetora impact"
		if lang == "zh" {
			label = "Tenetora 变更影响"
		}
		if _, err := fmt.Fprintf(stdout, "%s: %s\n- lifecycle: %s\n", label, value.Status, value.Lifecycle); err != nil {
			return 2
		}
		if value.Record != nil {
			fmt.Fprintln(stdout, "- preflight: "+value.Record.ID)
		}
		if value.Message != "" {
			fmt.Fprintln(stdout, inputguard.RedactOutput(value.Message))
		}
		if hasPublication {
			fmt.Fprintf(stdout, "Publication: committed=%t; durable=%t; finalized=%t; recovery-required=%t; target=%s; recovery=%s\n", publication.Publication.Committed, publication.Publication.Durable, publication.FactCommitted && publication.FactDurable, publication.Publication.RecoveryRequired, publication.Publication.Target, publication.Publication.RecoveryPath)
		}
		if hasPreviousRecovery {
			fmt.Fprintf(stdout, "Previous publication recovery: committed=%t; durable=%t; recovery-required=true; target=%s; recovery=%s\n", previousRecovery.Publication.Committed, previousRecovery.Publication.Durable, previousRecovery.Publication.Target, previousRecovery.Publication.RecoveryPath)
		}
	}
	return exit
}
