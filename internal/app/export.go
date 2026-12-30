package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
)

func runExport(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "--help" {
		_, err := fmt.Fprintln(stdout, "tenetora export agents-md [--path <project>] [--check] [--write] [--adopt] [--json]")
		if err != nil {
			return 1
		}
		return 0
	}
	if len(args) == 0 || args[0] != "agents-md" {
		fmt.Fprintln(stderr, "Only export agents-md is supported. / 仅支持 export agents-md。")
		return 2
	}
	flags := flag.NewFlagSet("tenetora export agents-md", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	options := governance.CompatExportOptions{}
	flags.BoolVar(&options.Check, "check", false, "Read-only check / 只读检查")
	flags.BoolVar(&options.Write, "write", false, "Write the owned compatibility region / 写入受管兼容区块")
	flags.BoolVar(&options.Adopt, "adopt", false, "Explicitly adopt an existing unmanaged file / 明确认领已有非受管文件")
	output := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Unexpected export arguments.")
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora export agents-md [--path <project>] [--check] [--write] [--adopt] [--json]\nCheck is the default and takes precedence over write. / 默认检查，且检查优先于写入。"); err != nil {
			return 1
		}
		return 0
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return operationError(stdout, stderr, *output, err)
	}
	result, err := governance.ExportAgentsMD(ctx, selected, options, time.Now().UTC())
	if *output {
		raw, _ := json.Marshal(result)
		fields := map[string]any{}
		if json.Unmarshal(raw, &fields) != nil {
			return 1
		}
		if err != nil {
			fields["error"] = inputguard.RedactOutput(err.Error())
		}
		if json.NewEncoder(stdout).Encode(fields) != nil {
			return 1
		}
	} else {
		if _, printErr := fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Compatibility export", "兼容入口导出"), result.Status); printErr != nil {
			return 1
		}
		if result.Backup != "" {
			if _, printErr := fmt.Fprintln(stdout, localized(lang, "Original backup: ", "原文备份：")+result.Backup); printErr != nil {
				return 1
			}
		}
		if err != nil {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		}
	}
	if err != nil {
		return 1
	}
	return 0
}
