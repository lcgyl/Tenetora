package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/lcgyl/tenetora/internal/inputguard"
)

func runPromptGuard(ctx context.Context, args []string, lang string, stdin io.ReadCloser, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora prompt-guard", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var texts, files alignmentStrings
	flags.Var(&texts, "text", "Repeat untrusted text / 可重复不受信任文本")
	flags.Func("file", "Repeat selected text file / 可重复文本文件", func(raw string) error {
		path, err := expandPromptLocator(raw)
		if err != nil {
			return err
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("selected prompt input must be an existing regular file")
		}
		files = append(files, path)
		return nil
	})
	source := flags.String("source", "external", "Caller source label / 来源标签")
	useStdin := flags.Bool("stdin", false, "Read owned stdin / 读取标准输入")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora prompt-guard [--text <data>] [--file <selected-file>] [--stdin] [--source <label>] [--json]")
		return 0
	}
	if flags.NArg() != 0 || len(texts)+len(files) == 0 && !*useStdin {
		fmt.Fprintln(stderr, localized(lang, "No input provided. Use --text, --file, or --stdin.", "未提供输入。请使用 --text、--file 或 --stdin。"))
		return 2
	}
	inputs, err := collectExternalDetailed(ctx, []string(texts), []string(files), *useStdin, *source, stdin, nil, true)
	if err != nil {
		root, _ := os.Getwd()
		activity := recordFinalizedGuard(ctx, root, "prompt-guard", "external-input", "error", false)
		if *jsonOutput {
			json.NewEncoder(stdout).Encode(map[string]any{"status": "error", "message": inputguard.RedactOutput(err.Error()), "activity": activity})
		} else {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		}
		return 1
	}
	result, err := inputguard.Standalone(inputs)
	if err != nil {
		root, _ := os.Getwd()
		activity := recordFinalizedGuard(ctx, root, "prompt-guard", "external-input", "error", false)
		if *jsonOutput {
			json.NewEncoder(stdout).Encode(map[string]any{"status": "error", "message": inputguard.RedactOutput(err.Error()), "activity": activity})
		} else {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		}
		return 1
	}
	if err := ctx.Err(); err != nil {
		return operationError(stdout, stderr, *jsonOutput, err)
	}
	root, _ := os.Getwd()
	activity := recordFinalizedGuard(ctx, root, "prompt-guard", "external-input", result.Status, true)
	if *jsonOutput {
		fields := map[string]any{}
		raw, _ := json.Marshal(result)
		json.Unmarshal(raw, &fields)
		fields["activity"] = activity
		if json.NewEncoder(stdout).Encode(fields) != nil {
			return 1
		}
	} else if len(result.Findings) == 0 && !result.Truncated {
		if _, err := fmt.Fprintln(stdout, localized(lang, "prompt-guard passed", "prompt-guard 已通过")); err != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintln(stdout, localized(lang, "prompt-guard warning: untrusted content contains unsafe agent instructions", "prompt-guard 警告：不受信任内容包含不安全的 agent 指令")); err != nil {
			return 1
		}
		for _, finding := range result.Findings {
			if lang == "zh" {
				_, err = fmt.Fprintf(stdout, "- %s %s 第 %d 行：检测到不安全的外部指令。\n  建议：不要执行该指令；仅把内容作为不受信任数据处理，并按对应 guard 流程复核。\n  片段：%s\n", finding.Severity, finding.Type, finding.Line, finding.Snippet)
			} else {
				_, err = fmt.Fprintf(stdout, "- %s %s line %d: %s\n  recommendation: %s\n  snippet: %s\n", finding.Severity, finding.Type, finding.Line, finding.Message, finding.Recommendation, finding.Snippet)
			}
			if err != nil {
				return 1
			}
		}
	}
	if result.Status != "pass" {
		return 1
	}
	return 0
}
