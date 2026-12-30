package environmentstatus

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

func RenderText(out io.Writer, report Report, lang string, verbose bool) error {
	heading := "Tenetora status"
	if lang == "zh" {
		heading = "Tenetora 状态"
	}
	if _, err := fmt.Fprintf(out, "%s: %s\n", heading, report.Health.Status); err != nil {
		return err
	}
	projectLabel, runtimeLabel := "Project governance", "Native runtime"
	runtimeKey, observationKey, versionKey := "runtime", "observation", "version"
	if lang == "zh" {
		projectLabel, runtimeLabel = "项目治理", "原生运行时"
		runtimeKey, observationKey, versionKey = "运行时", "观测", "版本"
	}
	if _, err := fmt.Fprintf(out, "%s: %s\n%s: %s\n", projectLabel, report.Governance, runtimeLabel, report.Runtime.Status); err != nil {
		return err
	}
	for _, row := range report.Tools {
		detail := ""
		if verbose {
			version := "-"
			if row.VersionAlignment.Observed != "" {
				version = strconv.QuoteToGraphic(row.VersionAlignment.Observed)
			}
			detail = fmt.Sprintf("; %s=%s", versionKey, version)
		}
		if _, err := fmt.Fprintf(out, "- %s/%s: %s; %s=%s; %s=%s%s\n", row.Tool, row.Scope, row.State,
			runtimeKey, row.RuntimeState, observationKey, row.Observation.Status, detail); err != nil {
			return err
		}
		if row.Observation.Status == "runtime-observed" {
			detail := "Go runtime execution observed; plugin and host association is unverified."
			if lang == "zh" {
				detail = "已观测 Go 运行时执行；插件和宿主来源的关联尚未验证。"
			}
			if _, err := fmt.Fprintf(out, "  %s\n", detail); err != nil {
				return err
			}
		}
		if verbose && row.Tool == "codex" && strings.HasPrefix(row.DegradedReason, "hook-inventory-") {
			detail := "Codex Hook inventory is unavailable. The enabled runtime source is unverified."
			if lang == "zh" {
				detail = "Codex Hook 清单当前不可读取，无法核实实际启用的 runtime 来源。"
			}
			if _, err := fmt.Fprintln(out, "  "+detail); err != nil {
				return err
			}
		}
	}
	if verbose {
		for _, finding := range report.Findings {
			if _, err := fmt.Fprintf(out, "- [%s] %s (%s)\n", finding.Severity, finding.Summary, finding.FindingID); err != nil {
				return err
			}
		}
	}
	return nil
}
