package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
)

func runRefresh(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora refresh", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project directory / 项目目录")
	flags.StringVar(root, "p", ".", "Project directory / 项目目录")
	preview := flags.Bool("preview", false, "Read-only shipped-default diff / 只读默认规则差异")
	output := flags.Bool("json", false, "Structured preview only / 仅预览的结构化输出")
	var options governance.InitOptions
	flags.StringVar(&options.Tools, "tools", "auto", "Tools / 工具")
	flags.StringVar(&options.Tools, "t", "auto", "Tools / 工具")
	flags.StringVar(&options.Profile, "profile", "", "full|minimal")
	flags.StringVar(&options.UpdateStrategy, "strategy", "diff", "diff|backup|merge|replace")
	flags.StringVar(&options.Mode, "mode", "auto", "auto|scaffold|extract")
	flags.StringVar(&options.Mode, "m", "auto", "auto|scaffold|extract")
	flags.StringVar(&options.Migrate, "migrate", "plan", "ask|plan|ignore|transfer|merge")
	flags.StringVar(&options.Entrypoints, "entrypoints", "plan", "plan|backup|merge")
	flags.StringVar(&options.Gitignore, "gitignore", "auto", "auto|yes|no")
	flags.StringVar(&options.Defaults, "defaults", "missing", "off|missing|suggest")
	flags.StringVar(&options.RepositoryScope, "repository-scope", "ask", "ask|parent|all|<paths>")
	include := flags.Bool("include-global-migration-scan", false, "Explicit global scan / 显式全局扫描")
	skip := flags.Bool("skip-global-migration-scan", false, "Project sources only / 仅项目来源")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora refresh [-p <project>] [--preview [--json]] [--strategy diff|backup|merge|replace] [--repository-scope parent|all|<paths>] [--profile full|minimal]\nPreview reads the selected project's shipped-default differences without writing. / 预览仅读取所选项目默认规则差异，不写入。"); err != nil {
			return 1
		}
		return 0
	}
	if flags.NArg() != 0 || (*output && !*preview) {
		fmt.Fprintln(stderr, "Unexpected refresh arguments; --json requires --preview. / refresh 参数无效；--json 需要 --preview。")
		return 2
	}
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "tools" || f.Name == "t" {
			options.ToolsSpecified = true
		}
	})
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return operationError(stdout, stderr, *output, fmt.Errorf("%s", inputguard.RedactOutput(err.Error())))
	}
	if *preview {
		value, err := governance.PreviewRefreshDefaults(ctx, selected, options.Profile)
		if err != nil {
			if *output {
				json.NewEncoder(stdout).Encode(map[string]any{"status": "fail", "code": "defaults-preview-invalid", "message": inputguard.RedactOutput(err.Error())})
			} else {
				fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
			}
			return 1
		}
		if *output {
			raw, _ := json.Marshal(value)
			var fields any
			if json.Unmarshal(raw, &fields) != nil {
				return 1
			}
			changed := false
			if json.NewEncoder(stdout).Encode(redactPlanData(fields, &changed)) != nil {
				return 1
			}
		} else {
			if _, err := fmt.Fprintf(stdout, "%s: %s; %s=%s\n", localized(lang, "Defaults preview (read-only)", "默认规则预览（只读）"), value.Status, localized(lang, "profile", "配置档案"), value.Profile); err != nil {
				return 1
			}
			for _, item := range value.Items {
				if _, err := fmt.Fprintf(stdout, "%s: %s; owner=%s; %s\n%s", item.Path, item.Status, item.Owner, item.ConflictStatus, inputguard.RedactOutput(item.Diff)); err != nil {
					return 1
				}
			}
			if _, err := fmt.Fprintln(stdout, value.Assurance); err != nil {
				return 1
			}
		}
		return 0
	}
	options.IncludeGlobal = *include && !*skip
	options.SkipGlobal = !options.IncludeGlobal
	options.UserHome, err = os.UserHomeDir()
	if err != nil {
		return operationError(stdout, stderr, false, err)
	}
	options.ManagedHome, err = governanceHome()
	if err != nil {
		return operationError(stdout, stderr, false, err)
	}
	options.ManagedHome, err = expandSelectedDirectory(options.ManagedHome)
	if err != nil {
		return operationError(stdout, stderr, false, err)
	}
	value, err := governance.Refresh(ctx, selected, options, time.Now().UTC())
	for _, project := range value.Projects {
		if printErr := printInitProjectOutcome(stdout, stderr, project, lang); printErr != nil {
			return 1
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		return 1
	}
	return 0
}
