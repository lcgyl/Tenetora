package audit

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strings"
)

func chinese(language string) bool {
	return language == "zh" || language == "zh-cn" || language == "zh-hans" || language == "chinese" || language == "中文"
}
func choose(zh bool, en, cn string) string {
	if zh {
		return cn
	}
	return en
}

func issueText(value Issue, zh bool) string {
	if !zh {
		return value.Message
	}
	messages := map[string]string{
		"subagent-soft-boundary":             "子代理仅使用 prompt-only 约束，独立上下文没有权限隔离。",
		"stale-extraction-evidence":          "源文件已在最近一次提取证据生成后发生变化。",
		"missing-evidence-derived-guardrail": "提取证据要求的 guardrail 尚未生成。",
		"missing-evidence-source":            "最近的提取证据引用了当前无法读取的来源文件。",
		"verification-latest-not-completion": "最近的验证记录不是 completion claim，不能满足完成门禁。",
	}
	if text := messages[value.Code]; text != "" {
		return text
	}
	return "检测到治理问题 `" + value.Code + "`，请检查对应路径和建议。"
}

func recommendationText(text string, zh bool) string {
	if !zh {
		return text
	}
	if strings.Contains(text, "dedicated agent") || strings.Contains(text, "host boundary") {
		return "优先使用专用 agent，或使用可声明为 hard/inherited 的宿主隔离边界。"
	}
	if strings.Contains(text, "refresh --strategy diff") {
		return "运行 `tenetora refresh --strategy diff`，并审查生成的更新产物。"
	}
	if strings.Contains(text, "Refresh the harness evidence") {
		return "刷新治理证据，并更新由此派生的 wiki、规则、工作流和 guardrail。"
	}
	if strings.Contains(text, "full verification") && strings.Contains(text, "completion") {
		return "重新执行完整验证，并在声明完成前记录 `--claim-kind completion`。"
	}
	return text
}

func Markdown(report Report, language string) string {
	zh := chinese(strings.ToLower(strings.TrimSpace(language)))
	var output strings.Builder
	fmt.Fprintf(&output, "%s\n\n%s: `%s`\n%s: `%s`\n\n%s\n", choose(zh, "# Harness Engineering Audit", "# Tenetora 治理工程审计"), choose(zh, "Root", "根目录"), report.Root, choose(zh, "Status", "状态"), report.Status, choose(zh, "## Scores", "## 评分"))
	output.WriteString(choose(zh, ScoreModel().Interpretation+" Each blocking issue deducts 35 points and each warning deducts 10; scores are clamped to 0–100 and averaged across categories.", "计数模型：每个阻断扣 35 分、每个警告扣 10 分，限制为 0–100；总分为维度均值。100 只表示当前检查未发现计分问题，不代表实测质量或生产力。") + "\n")
	for _, key := range append(Categories(), "overall") {
		fmt.Fprintf(&output, "- %s: %d/100\n", key, report.Scores[key])
	}
	output.WriteString("\n" + choose(zh, "## Dimensions", "## 维度") + "\n")
	for _, key := range categories {
		value := report.Dimensions[key]
		summary := value.Summary
		if zh {
			summary = "该维度需要关注。"
			if value.Status == "pass" {
				summary = "该维度通过当前治理检查。"
			}
		}
		fmt.Fprintf(&output, "- %s: `%s` - %s\n", key, value.Status, summary)
	}
	output.WriteByte('\n')
	for index, list := range [][]Issue{report.BlockingIssues, report.Warnings} {
		if len(list) == 0 {
			continue
		}
		title := choose(zh, "## Blocking Issues", "## 阻断问题")
		if index == 1 {
			title = choose(zh, "## Warnings", "## 警告")
		}
		output.WriteString(title + "\n")
		for _, value := range list {
			fmt.Fprintf(&output, "- `%s` %s: %s\n", value.Code, value.Path, issueText(value, zh))
		}
		output.WriteByte('\n')
	}
	if len(report.Recommendations) > 0 {
		output.WriteString(choose(zh, "## Recommendations", "## 建议") + "\n")
		for _, text := range report.Recommendations {
			output.WriteString("- " + recommendationText(text, zh) + "\n")
		}
	}
	if report.Incomplete {
		output.WriteString("\n" + choose(zh, "Inspection is incomplete; scores are partial observations and do not establish acceptance.", "检查尚未完整完成；当前评分仅为部分观察，不能据此认定验收通过。") + "\n")
	}
	notes := []string{}
	for _, note := range report.Limitations {
		if !slices.Contains(baseLimitations(), note) {
			notes = append(notes, note)
		}
	}
	if len(notes) > 0 {
		output.WriteString("\n" + choose(zh, "## Observation Notes", "## 观察说明") + "\n")
		for _, note := range notes {
			output.WriteString("- " + note + "\n")
		}
	}
	return output.String()
}

func SARIF(report Report) map[string]any {
	rules, results := []any{}, []any{}
	seen := map[string]bool{}
	for index, list := range [][]Issue{report.BlockingIssues, report.Warnings} {
		for _, value := range list {
			id := value.Category + "." + value.Code
			if !seen[id] {
				seen[id] = true
				description := []rune(value.Message)
				if len(description) > 240 {
					description = description[:240]
				}
				rules = append(rules, map[string]any{"id": id, "name": value.Code, "shortDescription": map[string]any{"text": string(description)}, "properties": map[string]any{"category": value.Category}})
			}
			level := "warning"
			if index == 0 {
				level = "error"
			}
			result := map[string]any{"ruleId": id, "level": level, "message": map[string]any{"text": value.Message}}
			if value.Path != "" {
				result["locations"] = []any{map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]any{"uri": value.Path, "uriBaseId": "PROJECTROOT"}}}}
			}
			results = append(results, result)
		}
	}
	return map[string]any{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": "tenetora", "semanticVersion": "0", "informationUri": "https://github.com/lcgyl/Tenetora", "rules": rules}}, "invocations": []any{map[string]any{"executionSuccessful": report.Status != "fail" && report.Status != "blocked", "properties": map[string]any{"root": report.Root}}}, "results": results}}}
}

type xmlProperty struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}
type xmlFailure struct {
	Type    string `xml:"type,attr"`
	Message string `xml:"message,attr"`
	Text    string `xml:",chardata"`
}
type xmlCase struct {
	Class   string      `xml:"classname,attr"`
	Name    string      `xml:"name,attr"`
	Failure *xmlFailure `xml:"failure,omitempty"`
	Error   *xmlFailure `xml:"error,omitempty"`
}
type xmlSuite struct {
	XMLName    xml.Name      `xml:"testsuite"`
	Name       string        `xml:"name,attr"`
	Tests      int           `xml:"tests,attr"`
	Failures   int           `xml:"failures,attr"`
	Errors     int           `xml:"errors,attr"`
	Properties []xmlProperty `xml:"properties>property"`
	Cases      []xmlCase     `xml:"testcase"`
}

func JUnit(report Report) ([]byte, error) {
	count := len(report.BlockingIssues) + len(report.Warnings)
	suite := xmlSuite{Name: "tenetora-audit", Tests: max(1, count), Failures: count, Properties: []xmlProperty{{"score.model", report.ScoreModel.ID}, {"score.interpretation", report.ScoreModel.Interpretation}}, Cases: []xmlCase{}}
	for _, key := range sortedKeys(report.Scores) {
		suite.Properties = append(suite.Properties, xmlProperty{"score." + key, fmt.Sprint(report.Scores[key])})
	}
	if count == 0 {
		suite.Cases = append(suite.Cases, xmlCase{Class: "tenetora", Name: "audit"})
	}
	if report.Incomplete {
		suite.Errors = 1
		if count == 0 {
			suite.Cases = nil
		} else {
			suite.Tests++
		}
		suite.Cases = append(suite.Cases, xmlCase{Class: "tenetora", Name: "inspection", Error: &xmlFailure{Type: "inspection-incomplete", Message: "Audit observation is incomplete.", Text: "Blocked inspection is not a successful audit or an accepted result."}})
	}
	for index, list := range [][]Issue{report.BlockingIssues, report.Warnings} {
		severity := "warning"
		if index == 0 {
			severity = "error"
		}
		for _, value := range list {
			suite.Cases = append(suite.Cases, xmlCase{Class: value.Category, Name: strings.TrimSpace(value.Category + "." + value.Code + " " + value.Path), Failure: &xmlFailure{value.Code, value.Message, severity + ": " + value.Path + ": " + value.Message}})
		}
	}
	raw, err := xml.Marshal(suite)
	return append([]byte(xml.Header), raw...), err
}

func Render(report Report, format, language string) ([]byte, error) {
	switch format {
	case "", "text":
		return []byte(Markdown(report, language)), nil
	case "json":
		raw, err := json.MarshalIndent(report, "", "  ")
		return append(raw, '\n'), err
	case "sarif":
		raw, err := json.MarshalIndent(SARIF(report), "", "  ")
		return append(raw, '\n'), err
	case "junit":
		raw, err := JUnit(report)
		return append(raw, '\n'), err
	default:
		return nil, errors.New("audit output format must be text, json, sarif or junit")
	}
}
