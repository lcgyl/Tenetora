package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/feature"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/statepublication"
)

var featureActions = map[string]bool{"start": true, "task-add": true, "task-contract": true, "check": true, "report": true, "criterion-review": true, "verify": true, "status": true, "outcome": true, "prompt": true}

func runFeature(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	// The frozen public entry accepts project flags before the subcommand;
	// ordinary command-first invocations also work. Values are opaque data.
	action := ""
	remaining := []string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if action == "" && featureActions[arg] {
			action = arg
			continue
		}
		remaining = append(remaining, arg)
		if strings.HasPrefix(arg, "-") && !strings.Contains(arg, "=") && arg != "--json" && arg != "--help" && arg != "--reset-evidence" {
			if i+1 < len(args) {
				i++
				remaining = append(remaining, args[i])
			}
		}
	}
	flags := flag.NewFlagSet("tenetora feature", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	flags.StringVar(root, "p", ".", "Selected project / 所选项目")
	flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	name := flags.String("name", "", "New feature id / 新功能ID")
	fid := flags.String("feature", "", "Feature id / 功能ID")
	task := flags.String("task", "", "Task id / 任务ID")
	title := flags.String("title", "", "Title / 标题")
	scope := flags.String("scope", "", "backend/frontend/cross")
	dependencies := flags.String("depends-on", "", "Comma-separated existing tasks / 前置任务")
	grade := flags.String("evidence-level", "L1", "Declared evidence grade / 声明证据等级")
	mode := flags.String("evidence-mode", "static", "Declared evidence mode / 声明证据模式")
	deliverable := flags.String("deliverable", "", "Frozen deliverable / 冻结交付物")
	command := flags.String("verification-command", "", "Exact frozen command / 精确冻结命令")
	timebox := flags.String("timebox", "", "Frozen time boundary / 时间边界")
	rationale := flags.String("rationale", "", "Contract rationale / 契约依据")
	reset := flags.Bool("reset-evidence", false, "Explicitly invalidate old execution authority / 显式重置证据")
	file := ""
	criterion := flags.String("criterion", "", "Criterion id / 判据ID")
	reviewer := flags.String("reviewer-kind", "unknown", "Declared reviewer kind / 声明审查者类型")
	outcome := flags.String("outcome", "unlabeled", "Recorded outcome / 记录结果")
	proof := flags.String("claim-proof", "", "Native covering claim / 原生覆盖凭证")
	role := flags.String("role", "", "backend/frontend")
	timeout := flags.Int("timeout", 120, "Owned check timeout seconds / 检查超时秒数")
	duration := flags.Int64("duration-ms", 0, "Legacy advisory field; actual duration comes from execution / 耗时以真实执行为准")
	ownerDefault := os.Getenv("TENETORA_OWNER_ID")
	if ownerDefault == "" {
		ownerDefault = os.Getenv("TENETORA_CONVERSATION_ID")
	}
	owner := flags.String("owner-id", ownerDefault, "Explicit owner / owner身份")
	session := flags.String("session-id", os.Getenv("TENETORA_SESSION_ID"), "Host session / 宿主会话")
	conversation := flags.String("conversation-id", os.Getenv("TENETORA_CONVERSATION_ID"), "Host conversation / 宿主对话")
	continuity := flags.String("conversation-continuity-id", os.Getenv("TENETORA_CONVERSATION_CONTINUITY_ID"), "Host continuity / 宿主连续性")
	toolDefault := os.Getenv("TENETORA_TOOL")
	if toolDefault == "" {
		toolDefault = "unknown"
	}
	tool := flags.String("tool", toolDefault, "Host tool / 宿主工具")
	var allowed, acceptance, artifacts, checks, reviews, files alignmentStrings
	flags.Var(&allowed, "allow-path", "Repeatable allowed source scope / 可重复允许范围")
	flags.Var(&acceptance, "acceptance", "Observable acceptance / 可观察判据")
	flags.Var(&artifacts, "contract-file", "Explicit contract artifact / 显式契约文件")
	flags.Var(&checks, "criterion-check", "A01[=COMMAND]")
	flags.Var(&reviews, "criterion-review", "A01")
	// Check allows repeated --file while import/review require one. A small
	// collector preserves the original byte values without a shell split.
	flags.Var(&files, "file", "Report or repeated check file / 报告或检查文件")

	if err := flags.Parse(remaining); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora feature [--path <project>] [--json] start|task-add|task-contract|check|report|criterion-review|verify|status|outcome|prompt [options]\nWrites require an explicit owner and host session, or their host environment bindings. No plan or release authority is granted.")
		return 0
	}
	if action == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Select one feature action.")
		return 2
	}
	allowedFlags := map[string]bool{}
	for _, name := range strings.Fields("path p json help owner-id session-id conversation-id conversation-continuity-id tool") {
		allowedFlags[name] = true
	}
	actionFlags := map[string]string{
		"start":         "name title allow-path",
		"task-add":      "feature task title scope depends-on evidence-level evidence-mode allow-path",
		"task-contract": "feature task deliverable acceptance verification-command timebox rationale contract-file criterion-check criterion-review reset-evidence",
		"check":         "feature task verification-command file evidence-level evidence-mode timeout",
		"report":        "feature task file", "criterion-review": "feature task criterion file outcome reviewer-kind",
		"verify": "feature task claim-proof verification-command outcome duration-ms", "status": "feature", "outcome": "feature task outcome", "prompt": "feature task role",
	}
	for _, name := range strings.Fields(actionFlags[action]) {
		allowedFlags[name] = true
	}
	provided := map[string]bool{}
	inconsistent := false
	flags.Visit(func(f *flag.Flag) { provided[f.Name] = true; inconsistent = inconsistent || !allowedFlags[f.Name] })
	requiredFlags := map[string]string{"start": "name", "task-add": "feature task scope", "task-contract": "feature task deliverable acceptance verification-command timebox rationale", "check": "feature task verification-command file evidence-level evidence-mode", "report": "feature task file", "criterion-review": "feature task criterion file outcome", "verify": "feature task claim-proof verification-command", "status": "feature", "outcome": "feature task outcome", "prompt": "feature task role"}
	for _, name := range strings.Fields(requiredFlags[action]) {
		inconsistent = inconsistent || !provided[name] || flags.Lookup(name).Value.String() == ""
	}
	if inconsistent {
		fmt.Fprintln(stderr, "Feature arguments are missing or do not belong to the selected action.")
		return 2
	}
	if len(files) == 1 {
		file = files[0]
	}
	if (action == "report" || action == "criterion-review") && len(files) != 1 || action == "check" && len(files) == 0 || *duration < 0 || action == "check" && (*timeout <= 0 || *timeout > 86400) {
		fmt.Fprintln(stderr, "Feature file, duration or timeout arguments are invalid.")
		return 2
	}
	actor := alignment.Identity{OwnerID: *owner, HostSessionID: *session, ConversationID: *conversation, ContinuityID: *continuity, Tool: *tool}
	now := time.Now().UTC()
	var value feature.Result
	var err error
	switch action {
	case "start":
		value, err = feature.Start(ctx, *root, feature.StartRequest{ID: *name, Title: *title, AllowedPaths: []string(allowed), Actor: actor}, now)
	case "task-add":
		deps := []string{}
		for _, id := range strings.Split(*dependencies, ",") {
			if strings.TrimSpace(id) != "" {
				deps = append(deps, strings.TrimSpace(id))
			}
		}
		value, err = feature.AddTask(ctx, *root, feature.AddRequest{Feature: *fid, ID: *task, Title: *title, Scope: *scope, Level: *grade, Mode: *mode, DependsOn: deps, AllowedPaths: []string(allowed), Actor: actor}, now)
	case "task-contract":
		value, err = feature.FreezeContract(ctx, *root, feature.ContractRequest{Feature: *fid, Task: *task, Contract: feature.Contract{Deliverable: *deliverable, Acceptance: []string(acceptance), Command: *command, Timebox: *timebox, Rationale: *rationale}, ArtifactPaths: []string(artifacts), Checks: []string(checks), Reviews: []string(reviews), Reset: *reset, Actor: actor}, now)
	case "check":
		value, err = feature.Check(ctx, *root, feature.CheckRequest{Feature: *fid, Task: *task, Command: *command, Files: []string(files), Level: *grade, Mode: *mode, Timeout: time.Duration(*timeout) * time.Second, Actor: actor}, now)
	case "report":
		value, err = feature.ImportReport(ctx, *root, feature.ReportRequest{Feature: *fid, Task: *task, File: file, Actor: actor}, now)
	case "criterion-review":
		value, err = feature.ReviewCriterion(ctx, *root, feature.CriterionReviewRequest{Feature: *fid, Task: *task, Criterion: *criterion, File: file, Outcome: *outcome, ReviewerKind: *reviewer, Actor: actor}, now)
	case "verify":
		value, err = feature.Verify(ctx, *root, feature.VerifyRequest{Feature: *fid, Task: *task, Claim: *proof, Command: *command, Outcome: *outcome, Actor: actor}, now)
	case "status":
		value, err = feature.Status(ctx, *root, *fid)
	case "outcome":
		value, err = feature.Outcome(ctx, *root, *fid, *task, *outcome, actor, now)
	case "prompt":
		value, err = feature.Prompt(ctx, *root, *fid, *task, *role)
	}
	if err != nil {
		fields := map[string]any{"format": feature.Format, "status": "fail", "code": "feature-operation-invalid", "message": inputguard.RedactOutput(err.Error()), "authorization_eligible": false, "operation_committed": false}
		if len(value.Warnings) > 0 {
			fields["warnings"] = value.Warnings
		}
		if previous, ok := statepublication.RecoveryResultFromError(err); ok {
			fields["status"], fields["current_action_started"], fields["recovery_required"] = "recovery-required", false, true
			fields["prior_recovery"] = map[string]any{"publication": previous.Publication, "intent_sha256": previous.IntentSHA, "candidate_event_id": previous.Candidate.Body.EventID, "domain_fact_committed": previous.FactCommitted, "domain_fact_durable": previous.FactDurable}
		} else if publication, ok := statepublication.ResultFromError(err); ok {
			fields["publication"] = publication.Publication
			fields["operation_committed"] = publication.Publication.Committed
			fields["publication_finalized"] = publication.FactCommitted && publication.FactDurable
			fields["recovery_required"] = publication.Publication.RecoveryRequired
			if publication.Publication.Committed {
				fields["status"] = "committed-unconfirmed"
				var actual any
				if json.Unmarshal(publication.Body, &actual) == nil {
					if object, ok := actual.(map[string]any); ok {
						delete(object, "document_plans")
					}
					fields["state"] = actual
				}
			} else if publication.Publication.Published {
				fields["status"] = "publication-pending"
			}
		} else if publication, ok := safeio.FixedOutcomeFromError(err); ok {
			// A derived file or backup is not a committed feature mutation.
			fields["publication"] = publication
			fields["recovery_required"] = publication.RecoveryRequired
		}
		changed := false
		json.NewEncoder(stdout).Encode(redactFeatureData(fields, &changed))
		return 1
	}
	raw, e := json.Marshal(value)
	if e != nil {
		return 1
	}
	var fields any
	if json.Unmarshal(raw, &fields) != nil {
		return 1
	}
	changed := false
	fields = redactFeatureData(fields, &changed)
	if object, ok := fields.(map[string]any); ok && action != "status" && action != "prompt" && value.Status == "pass" && value.Revision > 0 && value.Code != "feature-documents-recovered" && value.Code != "task-document-recovered" {
		object["operation_committed"], object["publication_finalized"] = true, true
	}
	if value.Code == "feature-documents-recovered" || value.Code == "task-document-recovered" {
		fields.(map[string]any)["operation_committed"] = false
		fields.(map[string]any)["documents_recovered"] = true
	}
	if changed {
		fields.(map[string]any)["display_redacted"] = true
	}
	if json.NewEncoder(stdout).Encode(fields) != nil {
		return 1
	}
	if value.Status != "pass" {
		return 1
	}
	return 0
}

var featureControlCode = lazypattern.New(`^(?:feature|task|criterion|claim|report|prompt)-[a-z0-9-]{1,96}$`)

// This input is a typed feature.Result, never arbitrary external JSON. Its
// code fields are producer-owned control vocabulary. Generic credential
// redaction can otherwise mistake the interior of long task-* codes for an
// API-key prefix and break the machine contract. All user data stays redacted.
func redactFeatureData(value any, changed *bool) any {
	switch item := value.(type) {
	case map[string]any:
		result := map[string]any{}
		for key, field := range item {
			safe := inputguard.RedactData(key)
			*changed = *changed || safe != key
			if code, ok := field.(string); key == "code" && ok && featureControlCode.MatchString(code) {
				result[safe] = code
				continue
			}
			result[safe] = redactFeatureData(field, changed)
		}
		return result
	case []any:
		for i := range item {
			item[i] = redactFeatureData(item[i], changed)
		}
		return item
	default:
		return redactPlanData(value, changed)
	}
}
