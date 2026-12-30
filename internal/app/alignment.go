package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/safeio"
)

type alignmentStrings []string

func (s *alignmentStrings) String() string         { return strings.Join(*s, ", ") }
func (s *alignmentStrings) Set(value string) error { *s = append(*s, value); return nil }

func runAlignment(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora alignment", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project directory / 项目目录")
	flags.StringVar(root, "p", ".", "Project directory / 项目目录")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON 输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	writeDocument := flags.Bool("write-document", false, "With --handoff, create a derived Markdown document / 仅在 --handoff 时生成派生文档")
	applySweep := flags.Bool("apply", false, "With --sweep, apply the previewed retention policy / 配合 --sweep 应用保留策略")
	id := flags.String("session-id", os.Getenv("TENETORA_ALIGNMENT_SESSION_ID"), "Task alignment ID; never a host ID / 任务 alignment ID")
	ownerDefault := os.Getenv("TENETORA_ALIGNMENT_OWNER_ID")
	if ownerDefault == "" {
		ownerDefault = os.Getenv("TENETORA_OWNER_ID")
	}
	if ownerDefault == "" {
		ownerDefault = os.Getenv("TENETORA_CONVERSATION_ID")
	}
	owner := flags.String("owner-id", ownerDefault, "Explicit owner / owner 身份")
	conversation := flags.String("conversation-id", os.Getenv("TENETORA_CONVERSATION_ID"), "Host conversation / 宿主对话")
	continuity := flags.String("conversation-continuity-id", os.Getenv("TENETORA_CONVERSATION_CONTINUITY_ID"), "Explicit host continuity / 显式宿主连续性")
	hostSession := flags.String("host-session-id", os.Getenv("TENETORA_SESSION_ID"), "Host execution session / 宿主执行会话")
	toolDefault := os.Getenv("TENETORA_TOOL")
	if toolDefault == "" {
		toolDefault = "unknown"
	}
	tool := flags.String("tool", toolDefault, "Host tool / 宿主工具")
	goal := flags.String("goal", "", "Task goal / 任务目标")
	risk := flags.String("risk-level", "", "low, medium or high")
	expected := flags.Uint64("expected-revision", 0, "Reject a changed revision / 拒绝已变化的修订")
	for _, name := range []string{"start", "status", "list", "checkpoint", "pause", "resume", "await-confirmation", "heartbeat", "abandon", "execution-start", "execution-finish", "execution-list", "confirm", "handoff", "archive", "sweep"} {
		flags.Bool(name, false, "Alignment action / 对齐动作")
	}
	decision := flags.String("record-decision", "", "Answered decision / 已回答的决定")
	block := flags.String("block", "", "Block reason / 阻断原因")
	acceptedRisk := flags.String("accept-risk", "", "Explicit accepted risk / 显式接受的风险")
	confirmationSource := flags.String("confirmation-source", "", "Recorded authorization source / 确认来源")
	confirmationActor := flags.String("confirmation-actor-id", "", "Confirmation actor / 确认 actor")
	confirmationEvent := flags.String("confirmation-event-id", "", "Auditable host event ID / 可审计宿主事件 ID")
	confirmationReason := flags.String("confirmation-reason", "", "Bounded authorization context / 确认说明")
	attempt := flags.String("execution-attempt-id", "", "Execution attempt ID / 执行尝试 ID")
	provider := flags.String("provider", "", "Execution provider / 执行提供方")
	model := flags.String("model", "", "Execution model / 执行模型")
	attemptStatus := flags.String("attempt-status", "", "Execution terminal status / 执行终态")
	reason := flags.String("reason", "", "Execution end reason / 执行结束原因")
	fieldFlags := map[string]string{"scope": "scope", "non-goal": "non_goals", "constraint": "constraints", "assumption": "assumptions", "approval-boundary": "approval_boundaries", "acceptance-criterion": "acceptance_criteria", "verification": "verification", "open-question": "open_questions"}
	values := map[string]*alignmentStrings{}
	for flagName, field := range fieldFlags {
		list := new(alignmentStrings)
		values[field] = list
		flags.Var(list, flagName, "Repeatable alignment item / 可重复对齐项")
	}
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		_, err := fmt.Fprintln(stdout, localized(lang,
			"tenetora alignment --start|--status|--list|--record-decision <text>|--checkpoint|--pause|--resume|--block <reason>|--await-confirmation|--heartbeat|--abandon|--execution-start|--execution-finish|--execution-list|--confirm|--accept-risk <risk>|--handoff|--archive|--sweep [--apply] [--session-id <task>] [--owner-id <owner>] [--path <project>] [--json]\nConfirmation requires --expected-revision, --confirmation-source user-message, --confirmation-actor-id and --confirmation-event-id. Alignment never grants execution permission. --sweep previews retention; --sweep --apply applies it. Normal lifecycle commands also perform bounded retention.",
			"tenetora alignment --start|--status|--list|--record-decision <文本>|--checkpoint|--pause|--resume|--block <原因>|--await-confirmation|--heartbeat|--abandon|--execution-start|--execution-finish|--execution-list|--confirm|--accept-risk <风险>|--handoff|--archive|--sweep [--apply] [--session-id <任务>] [--owner-id <owner>] [--path <项目>] [--json]\n确认需提供 --expected-revision、--confirmation-source user-message、--confirmation-actor-id 和 --confirmation-event-id。对齐不授予执行权限。--sweep 预览保留策略，追加 --apply 执行；正常生命周期命令也会执行有界保留。"))
		if err != nil {
			return 1
		}
		return 0
	}
	selected := ""
	count := 0
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "start", "status", "list", "record-decision", "checkpoint", "pause", "resume", "block", "await-confirmation", "heartbeat", "abandon", "execution-start", "execution-finish", "execution-list", "confirm", "accept-risk", "handoff", "archive", "sweep":
			selected = f.Name
			count++
		}
	})
	if count != 1 || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Select exactly one alignment action. / 请选择且仅选择一个对齐动作。")
		return 2
	}
	if *writeDocument && selected != "handoff" {
		fmt.Fprintln(stderr, "--write-document requires --handoff. / --write-document 需要 --handoff。")
		return 2
	}
	if *applySweep && selected != "sweep" {
		fmt.Fprintln(stderr, "--apply requires --sweep. / --apply 需要 --sweep。")
		return 2
	}
	if selected != "record-decision" && selected != "block" && selected != "accept-risk" && flags.Lookup(selected).Value.String() != "true" {
		fmt.Fprintln(stderr, "The selected alignment action must be enabled. / 选定的对齐动作必须启用。")
		return 2
	}
	identity := alignment.Identity{OwnerID: *owner, ConversationID: *conversation, ContinuityID: *continuity, HostSessionID: *hostSession, Tool: *tool}
	store, err := safeio.Open(*root)
	if err != nil {
		fmt.Fprintln(stderr, "Project root is unavailable. / 项目根不可用。")
		return 1
	}
	defer store.Close()
	fields := map[string][]string{}
	for name, list := range values {
		if len(*list) > 0 {
			fields[name] = []string(*list)
		}
	}
	output := map[string]any{"format": "tenetora-go-alignment-response-v1", "capability": "owned-session-and-audited-handoff", "limitations": []string{"alignment-does-not-issue-completion-proof", "alignment-is-not-execution-permission"}}
	var session alignment.Session
	now := time.Now().UTC()
	mutating := selected != "list" && selected != "status" && selected != "execution-list" && (selected != "handoff" || *writeDocument)
	committed := false
	if selected != "sweep" && mutating {
		var maintenance alignment.RetentionResult
		maintenance, err = alignment.Sweep(ctx, store, now, true)
		if maintenance.Removed > 0 || maintenance.Recovered > 0 {
			output["retention"] = maintenance
		}
	}
	if err == nil {
		switch selected {
		case "sweep":
			var result alignment.RetentionResult
			result, err = alignment.Sweep(ctx, store, now, *applySweep)
			output["status"] = result.Status
			output["retention"] = result
		case "start":
			session, err = alignment.Start(ctx, store, *id, *goal, *risk, identity, fields, now)
		case "confirm", "accept-risk":
			if len(fields) != 0 || *goal != "" || *risk != "" {
				err = fmt.Errorf("resume before changing the frozen confirmation summary")
				break
			}
			if selected == "accept-risk" && *acceptedRisk == "" {
				err = fmt.Errorf("accept-risk requires a nonempty explicit risk")
				break
			}
			var result alignment.ConfirmResult
			result, err = alignment.Confirm(ctx, store, *id, identity, *expected, alignment.ConfirmationInput{Source: *confirmationSource, ActorID: *confirmationActor, EventID: *confirmationEvent, Reason: *confirmationReason, AcceptedRisk: *acceptedRisk}, now)
			committed = result.OperationCommitted
			if result.SHA256 != "" {
				output["status"] = result.Handoff.Status
				output["handoff"] = result.Handoff
				output["handoff_sha256"] = result.SHA256
				output["current_pointer_updated"] = result.CurrentPointerUpdated
				output["warnings"] = result.Warnings
			}
		case "handoff":
			var value alignment.Handoff
			value, err = alignment.HandoffForOwner(ctx, store, *id, *owner)
			if err == nil {
				output["status"] = value.Status
				output["handoff"] = value
				if *writeDocument {
					var document string
					document, err = alignment.WriteDocument(ctx, store, *id, *owner, lang)
					if document != "" {
						output["handoff_relative_path"] = document
						if outcome, ok := safeio.FixedOutcomeFromError(err); ok && outcome.Committed {
							committed = true
						}
					}
				}
			}
		case "archive":
			session, err = alignment.Archive(ctx, store, *id, *owner, now)
		case "list":
			var list []alignment.Summary
			list, err = ownedAlignmentSummaries(ctx, store, *owner, *conversation, now, nil)
			output["status"] = "list"
			output["sessions"] = list
		case "status":
			if *id == "" {
				var list []alignment.Summary
				list, err = alignment.List(ctx, store, now)
				output["sessions"] = list
				output["status"] = alignment.UnscopedStatus(list)
			} else {
				session, err = alignment.Load(ctx, store, *id)
				if err == nil {
					output["summary"] = alignment.Summarize(session, now)
					if *owner == "" {
						output["status"] = "owner-required"
						session = alignment.Session{}
					} else if session.Identity.OwnerID != *owner {
						output["status"] = "owner-mismatch"
						session = alignment.Session{}
					} else if *conversation != "" && session.Identity.ConversationID != *conversation {
						output["status"] = "conversation-mismatch"
						session = alignment.Session{}
					}
				}
			}
		case "execution-list":
			session, err = alignment.Load(ctx, store, *id)
			if err == nil {
				if session.Identity.OwnerID != *owner || session.Identity.ContinuityID == "" || session.Identity.ContinuityID != *continuity {
					err = fmt.Errorf("execution owner or explicit continuity mismatch")
				} else {
					output["status"] = "execution-list"
					output["execution_attempts"] = session.ExecutionAttempts
				}
				session = alignment.Session{}
			}
		default:
			text := *decision
			if selected == "block" {
				text = *block
			}
			session, err = alignment.Update(ctx, store, *id, identity, *expected, alignment.Mutation{Action: selected, Text: text, Fields: fields, AttemptID: *attempt, Provider: *provider, Model: *model, AttemptStatus: *attemptStatus, Reason: *reason, ContinuityID: *continuity}, now)
		}
	}
	code := 0
	if session.ID != "" && (err == nil || mutating) {
		// Mutators return a nonzero value on error only for a real committed
		// publication. A visible-but-pending version never reaches this branch.
		if mutating {
			committed = true
		}
		summary := alignment.Summarize(session, now)
		output["status"] = summary.Status
		if selected == "archive" {
			output["status"] = summary.LifecycleStatus
		}
		output["summary"] = summary
		output["session"] = session
	}
	if err != nil {
		alignmentPublicationFailure(output, err, committed)
		output["message"] = err.Error()
		code = 1
	} else if mutating && selected != "sweep" && selected != "handoff" {
		output["operation_committed"] = committed
	}
	if *jsonOutput {
		if json.NewEncoder(stdout).Encode(output) != nil {
			return 1
		}
	} else {
		if code == 0 && selected == "handoff" {
			content, renderErr := alignment.HandoffMarkdown(ctx, store, *id, *owner, lang)
			if renderErr != nil {
				fmt.Fprintln(stderr, renderErr)
				return 1
			}
			if _, err := stdout.Write(content); err != nil {
				return 1
			}
			if document, ok := output["handoff_relative_path"]; ok {
				if _, err := fmt.Fprintln(stdout, document); err != nil {
					return 1
				}
			}
			return 0
		}
		if _, err := fmt.Fprintln(stdout, output["status"]); err != nil {
			return 1
		}
		if code != 0 {
			fmt.Fprintln(stderr, output["message"])
			if publication, ok := output["publication"].(safeio.FixedOutcome); ok {
				fmt.Fprintf(stderr, "Alignment publication: committed=%t; published=%t; durable=%t; recovery-required=%t; target=%s; recovery=%s\n", committed, publication.Published, publication.Durable, publication.RecoveryRequired, publication.Target, publication.RecoveryPath)
			}
			if committed && session.ID != "" {
				fmt.Fprintln(stdout, session.ID)
			}
		} else if session.ID != "" {
			fmt.Fprintln(stdout, session.ID)
		}
	}
	return code
}

// The operation's committed state is separate from a single file becoming
// visible. For confirmation, only the session publication commits authority;
// immutable preparation or a pending derived pointer cannot substitute for it.
func alignmentPublicationFailure(output map[string]any, err error, committed bool) {
	output["status"] = "error"
	output["operation_committed"] = committed
	if committed {
		output["status"] = "committed-unconfirmed"
	}
	if publication, ok := safeio.FixedOutcomeFromError(err); ok {
		output["publication"] = publication
		output["recovery_required"] = publication.RecoveryRequired
		if !committed && publication.Published && !publication.Committed {
			output["status"] = "publication-pending"
		}
	}
}

func ownedAlignmentSummaries(ctx context.Context, store *safeio.Store, owner, conversation string, now time.Time, beforeRead func() error) ([]alignment.Summary, error) {
	if beforeRead != nil {
		if err := beforeRead(); err != nil {
			return nil, err
		}
	}
	if owner == "" {
		return alignment.List(ctx, store, now)
	}
	return alignment.ListOwned(ctx, store, owner, conversation, now)
}
