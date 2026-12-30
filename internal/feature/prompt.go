package feature

import (
	"context"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/lcgyl/tenetora/internal/alignment"
)

type Diagnostic struct {
	Code    string `json:"code"`
	Field   string `json:"field"`
	Message string `json:"message"`
}

var quotedExample = lazypattern.New("`[^`]*`|“[^”]*”|‘[^’]*’|「[^」]*」|『[^』]*』|\"[^\"]*\"")
var clauses = lazypattern.New(`(?i)[，,；;。.!?\n]|但(?:是)?|然而|不过|\bbut\b|\bhowever\b`)
var replanning = []*regexp.Regexp{
	regexp.MustCompile(`先调研需求`), regexp.MustCompile(`自行设计方案`), regexp.MustCompile(`选择合理的数据模型`), regexp.MustCompile(`根据情况决定范围`), regexp.MustCompile(`(?:如有需要)?可扩展其他模块`),
	regexp.MustCompile(`(?i)design\s+(?:the\s+)?solution\s+yourself`), regexp.MustCompile(`(?i)choose\s+(?:a\s+)?(?:reasonable\s+)?data\s+model`), regexp.MustCompile(`(?i)(?:expand|extend|decide)\s+(?:the\s+)?scope\s+as\s+needed`),
}
var negation = lazypattern.New(`(?i)(?:不要|不得|禁止|不应|无需|不需要|不可|不能|勿|不允许|不再|避免|do\s+not|don[’']t|never|must\s+not|avoid)\s*[^，,。.;；\n]{0,12}$`)
var coordinated = lazypattern.New(`(?i)^\s*(?:和|或|与|及|以及|、|and|or)\s*$`)

func classification(raw string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		switch r {
		case 'İ', 'ı':
			return 'i'
		case 'ſ':
			return 's'
		case 'K':
			return 'k'
		}
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, raw)
}

// The frozen quoted-example boundary uses the explicit ASCII word class;
// adjacent Chinese prose must not prevent an ASCII-quoted example matching.
func word(r rune) bool {
	return r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
}
func unquoteExamples(raw string) string {
	raw = quotedExample.ReplaceAllString(raw, "")
	runes := []rune(raw)
	var result strings.Builder
	for i := 0; i < len(runes); i++ {
		if runes[i] == '\'' && (i == 0 || !word(runes[i-1])) {
			end := -1
			for j := i + 1; j < len(runes) && runes[j] != '\n'; j++ {
				if runes[j] == '\'' && (j+1 == len(runes) || !word(runes[j+1])) {
					end = j
					break
				}
			}
			if end >= 0 {
				i = end
				continue
			}
		}
		result.WriteRune(runes[i])
	}
	return result.String()
}
func PromptDiagnostics(contract Contract) []Diagnostic {
	values := []struct{ name, value string }{{"deliverable", contract.Deliverable}, {"rationale", contract.Rationale}}
	for i, value := range contract.Acceptance {
		values = append(values, struct{ name, value string }{fmt.Sprintf("acceptance[%d]", i+1), value})
	}
	result := []Diagnostic{}
	for _, field := range values {
		unquoted := classification(unquoteExamples(field.value))
		for _, clause := range clauses.Split(unquoted, -1) {
			matches := [][2]int{}
			for _, pattern := range replanning {
				for _, match := range pattern.FindAllStringIndex(clause, -1) {
					matches = append(matches, [2]int{match[0], match[1]})
				}
			}
			sort.Slice(matches, func(i, j int) bool {
				if matches[i][0] == matches[j][0] {
					return matches[i][1] < matches[j][1]
				}
				return matches[i][0] < matches[j][0]
			})
			previous := 0
			negative := false
			for _, match := range matches {
				prefix := clause[previous:match[0]]
				negative = negation.MatchString(prefix) || negative && coordinated.MatchString(prefix)
				if !negative {
					result = append(result, Diagnostic{Code: "task-prompt-replanning-conflict", Field: field.name, Message: "冻结内容要求重新规划或扩大范围，与只执行契约冲突；请规划方澄清，不得自行改变范围。"})
					break
				}
				previous = match[1]
			}
		}
	}
	return result
}
func Prompt(ctx context.Context, root, featureID, taskID, role string) (Result, error) {
	value := result("task-prompt-invalid")
	if !oneOf(role, "backend", "frontend") {
		value.Code = "prompt-role-invalid"
		return value, nil
	}
	store, err := open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	state, _, err := readState(ctx, store)
	if err != nil {
		return value, err
	}
	f, task, err := selectTask(&state, featureID, taskID)
	if err != nil {
		return value, err
	}
	if task.Scope != "cross" && task.Scope != role {
		value.Code = "prompt-role-outside-task"
		return value, nil
	}
	if task.Contract == nil || validateContract(task.Contract) != nil {
		value.Code = "task-contract-incomplete"
		return value, nil
	}
	c := task.Contract
	value.Diagnostics = PromptDiagnostics(*c)
	for _, criterion := range c.Criteria {
		if criterion.Kind == "unbound" {
			value.Diagnostics = append(value.Diagnostics, Diagnostic{Code: "task-criterion-evidence-unbound", Field: criterion.ID, Message: "该必需判据尚未关联检查或显式复核；不能据任务级检查宣布覆盖。"})
		}
	}
	artifactPaths := []string{}
	for _, artifact := range c.Artifacts {
		artifactPaths = append(artifactPaths, artifact.Path)
	}
	lines := []string{"任务：" + task.Title, "功能包：" + f.Title, "冻结范围：" + task.Scope, "交付物：" + c.Deliverable, "可观察判据：" + strings.Join(c.Acceptance, "; "), "验证命令：" + c.Command, "时间边界：" + c.Timebox, "可行性与相关性依据：" + c.Rationale, "契约产物：" + strings.Join(artifactPaths, ", "), "前置任务：" + strings.Join(task.DependsOn, ", "), "证据等级：" + task.EvidenceLevel + "；证据模式：" + task.EvidenceMode, "只执行冻结范围，复用现有模式，不重新规划产品决策，不扩大任务，不提交或推送。"}
	for _, criterion := range c.Criteria {
		lines = append(lines, fmt.Sprintf("判据 %s：%s；证据：%s", criterion.ID, criterion.Description, criterion.Kind))
	}
	for _, diagnostic := range value.Diagnostics {
		lines = append(lines, fmt.Sprintf("冲突提示（%s）：%s", diagnostic.Field, diagnostic.Message))
	}
	if role == "backend" {
		lines = append(lines, "后端边界：数据/API 契约、权限与隔离、事务与错误语义。", "后端验收：真实生产接线、错误路径和声明的项目验证命令。")
	} else {
		lines = append(lines, "前端边界：页面/状态/错误行为、异步竞态和序列化。", "前端验收：组件行为、契约检查、异步失败路径和声明的项目验证命令。")
	}
	value.Status, value.Code, value.Revision = "pass", "task-prompt", state.Revision
	value.Prompt = strings.Join(lines, "\n")
	return value, ctx.Err()
}
func Outcome(ctx context.Context, root, featureID, taskID, outcome string, actor alignment.Identity, now time.Time) (Result, error) {
	return outcomeWithCheckpoint(ctx, root, featureID, taskID, outcome, actor, now, nil)
}
func outcomeWithCheckpoint(ctx context.Context, root, featureID, taskID, outcome string, actor alignment.Identity, now time.Time, afterCandidate func() error) (Result, error) {
	value := result("task-outcome-invalid")
	if !oneOf(outcome, "reopened", "rejected", "unknown") || !actorValid(actor) {
		return value, nil
	}
	store, err := open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	release, err := beginMutation(ctx, store)
	if err != nil {
		return value, err
	}
	defer release()
	state, digest, err := load(ctx, store)
	if err != nil {
		return value, err
	}
	updated := clone(state)
	f, task, err := selectTask(&updated, featureID, taskID)
	if err != nil {
		return value, err
	}
	task.Outcome = outcome
	task.Status = "awaiting-acceptance"
	if outcome == "rejected" {
		task.Status = "blocked"
	}
	f.UpdatedAt = now
	committed, err := commitChecked(ctx, store, state, digest, updated, actor, "outcome", featureID, taskID, now, nil, afterCandidate)
	if err != nil {
		return publicationFailure(value, err, featureID, taskID), err
	}
	value.Status, value.Code, value.Revision = "pass", "task-outcome-recorded", committed.Revision
	value.Task = task
	value.Warnings = append(value.Warnings, project(ctx, root, store, committed)...)
	attachDeliveryObservation(ctx, store, committed, "outcome", featureID, taskID, nil, &value)
	return value, nil
}
