package configaudit

import (
	"fmt"
	"strings"
)

// Markdown renders the existing human output contract from the same report
// serialized by --json. Language is explicit and never read from ambient env.
func Markdown(report Report, language string) string {
	var out strings.Builder
	zh := chinese(language)
	if zh {
		fmt.Fprintf(&out, "# AI 治理配置审计\n\n根目录: `%s`\n治理目录存在: `%s`\n\n## 已检测工具\n", report.Root, yesNo(report.HarnessExists))
	} else {
		fmt.Fprintf(&out, "# AI Harness Audit\n\nRoot: `%s`\nHarness exists: `%t`\n\n## Detected Tools\n", report.Root, report.HarnessExists)
	}
	for _, name := range toolOrder {
		info := report.DetectedTools[name]
		signals, commands := joined(info.Signals), joined(info.Commands)
		if zh {
			fmt.Fprintf(&out, "- `%s`: 已检测=%s 信号=%s 命令=%s\n", name, yesNo(info.Detected), signals, commands)
		} else {
			detected := "False"
			if info.Detected {
				detected = "True"
			}
			fmt.Fprintf(&out, "- `%s`: detected=%s signals=%s commands=%s\n", name, detected, signals, commands)
		}
	}
	if zh {
		out.WriteString("\n## 文件问题\n")
	} else {
		out.WriteString("\n## File Findings\n")
	}
	for _, item := range report.Files {
		findings := strings.Join(item.Findings, ", ")
		if findings == "" {
			if zh {
				findings = "无"
			} else {
				findings = "none"
			}
		}
		if zh {
			fmt.Fprintf(&out, "- `%s` 已跟踪=%s 已忽略=%s 问题=%s\n", item.Path, yesNo(item.Tracked), yesNo(item.Ignored), findings)
		} else {
			fmt.Fprintf(&out, "- `%s` tracked=%s ignored=%s findings=%s\n", item.Path, pythonBool(item.Tracked), pythonBool(item.Ignored), findings)
		}
	}
	out.WriteByte('\n')
	if len(report.HistoryFindings) > 0 {
		if zh {
			out.WriteString("## 历史问题\n")
		} else {
			out.WriteString("## Historical Findings\n")
		}
		for _, item := range report.HistoryFindings {
			if zh {
				fmt.Fprintf(&out, "- `%s`: %s（轮换受影响凭证）\n", item.Path, item.Finding)
			} else {
				fmt.Fprintf(&out, "- `%s`: %s (rotate affected credential)\n", item.Path, item.Finding)
			}
		}
	}
	if plan := report.ReconcilePlan; plan != nil {
		if zh {
			fmt.Fprintf(&out, "\n## 收敛计划\n- 候选数量: `%d`\n", plan.Summary.CandidateCount)
		} else {
			fmt.Fprintf(&out, "\n## Reconcile Plan\n- candidate_count: `%d`\n", plan.Summary.CandidateCount)
		}
		for _, item := range plan.Entries {
			if zh {
				fmt.Fprintf(&out, "- `%s` 动作=%s 原因=%s\n", item.Path, item.Action, item.Reason)
			} else {
				fmt.Fprintf(&out, "- `%s` action=%s reason=%s\n", item.Path, item.Action, item.Reason)
			}
		}
		if len(report.ReconcileActions) > 0 {
			if zh {
				out.WriteString("\n## 收敛产物\n")
			} else {
				out.WriteString("\n## Reconcile Artifacts\n")
			}
			for _, action := range report.ReconcileActions {
				fmt.Fprintf(&out, "- %s\n", action)
			}
		}
	}
	return out.String()
}

func yesNo(value bool) string {
	if value {
		return "是"
	}
	return "否"
}
func pythonBool(value bool) string {
	if value {
		return "True"
	}
	return "False"
}
func joined(values []string) string {
	if len(values) == 0 {
		return "-"
	}
	return strings.Join(values, ", ")
}
