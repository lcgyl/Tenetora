package app

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
)

func handoffValueFlag(value string) bool {
	switch value {
	case "--id", "--request-id", "--token", "--source-owner-id", "--target-owner-id", "--conversation-continuity-id", "--goal-fingerprint", "--ttl-days":
		return true
	}
	return false
}

// Parameter-name redaction remains effective for malformed and unknown token
// formats, including failures before flag.Parse reaches the --token option.
func handoffSecrets(args []string) []string {
	values := []string{}
	for i, arg := range args {
		if arg == "--token" && i+1 < len(args) && args[i+1] != "" {
			values = append(values, args[i+1])
		} else if strings.HasPrefix(arg, "--token=") && len(arg) > len("--token=") {
			values = append(values, strings.TrimPrefix(arg, "--token="))
		}
	}
	return values
}

func runHandoffTransfer(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora handoff", flag.ContinueOnError)
	var parseOutput bytes.Buffer
	flags.SetOutput(&parseOutput)
	actions := map[string]*bool{}
	for _, name := range []string{"list", "inspect", "request", "accept", "revoke"} {
		actions[name] = flags.Bool(name, false, "Explicit handoff action / 显式交接动作")
	}
	root := flags.String("path", ".", "Selected project / 所选项目")
	id := flags.String("id", "", "Source alignment or inspected request ID / 源任务或请求 ID")
	requestID := flags.String("request-id", "", "Transfer request ID / 交接请求 ID")
	token := flags.String("token", "", "One-time token, never stored in plaintext / 一次性令牌")
	sourceOwner := flags.String("source-owner-id", "", "Source/revoking owner / 源或撤销 owner")
	targetOwner := flags.String("target-owner-id", "", "Target owner / 目标 owner")
	continuity := flags.String("conversation-continuity-id", "", "Target conversation continuity / 目标对话连续性")
	goal := flags.String("goal-fingerprint", "", "Exact source goal fingerprint / 源目标指纹")
	ttl := flags.Int("ttl-days", 7, "Request TTL1..30 / 有效期1..30天")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Help / 帮助")
	secrets := handoffSecrets(args)
	redact := func(text string) string {
		for _, secret := range secrets {
			text = strings.ReplaceAll(text, secret, "[REDACTED]")
		}
		return inputguard.RedactOutput(text)
	}
	fail := func(err error, code int, fields map[string]any) int {
		message := redact(err.Error())
		if *jsonOutput {
			if fields == nil {
				fields = map[string]any{}
			}
			fields["status"], fields["error"] = "error", message
			fields["authorization_eligible"] = false
			if json.NewEncoder(stdout).Encode(fields) != nil {
				return 1
			}
		} else {
			if fields != nil && fields["request_id"] != nil {
				committed := "unknown"
				if value, ok := fields["operation_committed"].(bool); ok {
					committed = fmt.Sprint(value)
				}
				if _, e := fmt.Fprintf(stderr, "Handoff transfer: %v; transfer_status=%v; committed=%s; recovery_required=%v; accepted_session_id=%v\n", fields["request_id"], fields["transfer_status"], committed, fields["recovery_required"], fields["accepted_session_id"]); e != nil {
					return 1
				}
			}
			if _, e := fmt.Fprintln(stderr, message); e != nil {
				return 1
			}
		}
		return code
	}
	if err := flags.Parse(args); err != nil {
		return fail(err, 2, nil)
	}
	if *help {
		_, err := fmt.Fprintln(stdout, localized(lang,
			"tenetora handoff --list|--inspect|--request|--accept|--revoke [--path <project>] [--id <source-task>] [--request-id <request>] [--source-owner-id <owner>] [--target-owner-id <owner>] [--conversation-continuity-id <target>] [--goal-fingerprint <sha256>] [--ttl-days <1..30>] [--token <one-time-token>] [--json]\nAcceptance creates a new task awaiting confirmation; it transfers no execution or confirmation authority.",
			"tenetora handoff --list|--inspect|--request|--accept|--revoke [--path <项目>] [--id <源任务>] [--request-id <请求>] [--source-owner-id <owner>] [--target-owner-id <owner>] [--conversation-continuity-id <目标对话>] [--goal-fingerprint <sha256>] [--ttl-days <1..30>] [--token <一次性令牌>] [--json]\n接受只创建待确认的新任务，不转移执行或确认权限。"))
		if err != nil {
			return 1
		}
		return 0
	}
	action, count := "", 0
	flags.Visit(func(f *flag.Flag) {
		if _, ok := actions[f.Name]; ok {
			action = f.Name
			count++
		}
	})
	if count != 1 || flags.NArg() != 0 || !*actions[action] {
		return fail(fmt.Errorf("select exactly one enabled handoff action"), 2, nil)
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return fail(err, 1, nil)
	}
	store, err := governance.OpenProjectRoot(selected)
	if err != nil {
		return fail(err, 1, nil)
	}
	defer store.Close()
	now := time.Now().UTC()
	var summary alignment.TransferSummary
	fields := map[string]any{"format": "tenetora-go-handoff-transfer-response-v1", "authorization_eligible": false}
	issuedToken := ""
	switch action {
	case "list":
		rows, err := alignment.ListTransfers(ctx, store, now)
		if err != nil {
			return fail(err, 1, nil)
		}
		if *jsonOutput {
			if json.NewEncoder(stdout).Encode(rows) != nil {
				return 1
			}
		} else {
			for _, row := range rows {
				if _, err := fmt.Fprintf(stdout, "%s status=%s\n", row.RequestID, row.Status); err != nil {
					return 1
				}
			}
		}
		return 0
	case "inspect":
		selectedID := *requestID
		if selectedID == "" {
			selectedID = *id
		}
		summary, err = alignment.InspectTransfer(ctx, store, selectedID, now)
	case "request":
		var issue alignment.TransferIssue
		issue, err = alignment.RequestTransfer(ctx, store, alignment.TransferRequest{SourceSessionID: *id, SourceOwnerID: *sourceOwner, TargetOwnerID: *targetOwner, TargetContinuityID: *continuity, GoalFingerprint: *goal, TTLDays: *ttl}, now)
		summary, issuedToken = issue.Summary, issue.Token
		fields["operation_committed"] = issue.OperationCommitted
	case "accept":
		var outcome alignment.TransferOutcome
		outcome, err = alignment.AcceptTransfer(ctx, store, alignment.TransferAccept{RequestID: *requestID, TargetOwnerID: *targetOwner, TargetContinuityID: *continuity, GoalFingerprint: *goal, Token: *token}, now)
		summary = outcome.Summary
		fields["operation_committed"] = outcome.OperationCommitted
		fields["recovery_required"] = outcome.RecoveryRequired
		if outcome.CommitmentUnknown {
			fields["operation_committed"], fields["commitment_unknown"] = nil, true
		}
		if outcome.Session != nil {
			fields["session"] = outcome.Session
		}
	case "revoke":
		actor := *targetOwner
		if actor == "" {
			actor = *sourceOwner
		}
		var outcome alignment.TransferOutcome
		outcome, err = alignment.RevokeTransfer(ctx, store, alignment.TransferRevoke{RequestID: *requestID, SourceOwnerID: actor}, now)
		summary = outcome.Summary
		fields["operation_committed"] = outcome.OperationCommitted
		fields["recovery_required"] = outcome.RecoveryRequired
		if outcome.CommitmentUnknown {
			fields["operation_committed"], fields["commitment_unknown"] = nil, true
		}
	}
	if summary.RequestID != "" {
		raw, _ := json.Marshal(summary)
		var row map[string]any
		json.Unmarshal(raw, &row)
		for key, value := range row {
			// The record describes its durable business state. The operation
			// outcome also covers failures while recovering that state, and
			// must not be weakened by the record's healthy-state projection.
			if _, exists := fields[key]; !exists {
				fields[key] = value
			}
		}
		fields["transfer_status"] = summary.Status
	}
	if err != nil {
		return fail(err, 1, fields)
	}
	if issuedToken != "" {
		fields["transfer_token"] = issuedToken
	}
	if *jsonOutput {
		if json.NewEncoder(stdout).Encode(fields) != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "%s status=%s\n", summary.RequestID, summary.Status); err != nil {
			return 1
		}
		if issuedToken != "" {
			if _, err := fmt.Fprintf(stdout, "transfer_token: %s\n", issuedToken); err != nil {
				return 1
			}
		}
	}
	return 0
}
