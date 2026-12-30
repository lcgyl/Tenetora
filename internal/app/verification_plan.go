package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/verificationplan"
	"io"
)

func runVerificationPlan(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora verification-plan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Governed project / 受管项目")
	flags.StringVar(root, "p", ".", "Governed project / 受管项目")
	gitPath := flags.String("git-path", "", "Selected worktree / 选择工作树")
	staged := flags.Bool("staged", false, "Inspect actual staged index / 检查实际暂存区")
	operation := flags.String("operation", "commit", "Staged subject: commit or push / 暂存对象种类")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	var scopes alignmentStrings
	flags.Var(&scopes, "scope", "Repeatable project-relative scope / 可重复项目相对范围")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		_, err := fmt.Fprintln(stdout, "tenetora verification-plan [-p <project>] [--git-path <worktree>] [--scope <path>] [--staged [--operation commit|push]] [--json]")
		if err != nil {
			return 1
		}
		return 0
	}
	operationSet := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "operation" {
			operationSet = true
		}
	})
	if flags.NArg() != 0 || *staged && len(scopes) != 0 || operationSet && !*staged || *operation != "commit" && *operation != "push" {
		fmt.Fprintln(stderr, localized(lang, "Inconsistent verification-plan arguments.", "验证规划参数组合无效。"))
		return 2
	}
	result, err := claim.BuildVerificationPlan(ctx, *root, verificationplan.Request{GitPath: *gitPath, Scope: []string(scopes), Staged: *staged, Subject: *operation})
	if err != nil {
		if *jsonOutput {
			json.NewEncoder(stdout).Encode(map[string]string{"status": "error", "code": "verification-plan-unavailable", "message": inputguard.RedactOutput(err.Error())})
		} else {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		}
		return 2
	}
	{
		raw, encodeErr := json.Marshal(result)
		if encodeErr != nil {
			return 1
		}
		var fields any
		if err := json.Unmarshal(raw, &fields); err != nil {
			return 1
		}
		redacted := false
		fields = redactDataFields(fields, &redacted, make(map[string]string))
		if redacted {
			object := fields.(map[string]any)
			object["display_redacted"] = true
			// A displayed redacted argument must not become a suggested command.
			for _, item := range object["required_checks"].([]any) {
				check := item.(map[string]any)
				check["command"], check["argv"] = nil, []any{}
			}
		}
		if *jsonOutput {
			err = json.NewEncoder(stdout).Encode(fields)
		} else {
			_, err = fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Verification plan", "验证规划"), result.Decision)
			if err == nil {
				_, err = fmt.Fprintln(stdout, localized(lang, "Advisory only; no checks executed and no operation authorized.", "仅为建议；未执行检查，也未授权任何操作。"))
			}
			if err == nil {
				for _, check := range fields.(map[string]any)["required_checks"].([]any) {
					raw, encodeErr := json.Marshal(check)
					if encodeErr != nil {
						return 1
					}
					if _, err = fmt.Fprintln(stdout, string(raw)); err != nil {
						break
					}
				}
			}
		}
	}
	if err != nil {
		return 1
	}
	return 0
}

func redactPlanData(value any, changed *bool) any {
	return redactDataFields(value, changed, nil)
}

func redactDataFields(value any, changed *bool, cache map[string]string) any {
	switch item := value.(type) {
	case string:
		safe, found := cache[item]
		if !found {
			safe = inputguard.RedactData(item)
			if cache != nil {
				cache[item] = safe
			}
		}
		*changed = *changed || safe != item
		return safe
	case []any:
		for index := range item {
			item[index] = redactDataFields(item[index], changed, cache)
		}
	case map[string]any:
		result := map[string]any{}
		for key, field := range item {
			safe := redactDataFields(key, changed, cache).(string)
			result[safe] = redactDataFields(field, changed, cache)
		}
		return result
	}
	return value
}
