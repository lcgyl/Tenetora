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

func runInit(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora init", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	flags.StringVar(root, "p", ".", "Selected project / 所选项目")
	var options governance.InitOptions
	flags.StringVar(&options.Tools, "tools", "auto", "Tools / 工具")
	flags.StringVar(&options.Tools, "t", "auto", "Tools / 工具")
	flags.StringVar(&options.Mode, "mode", "auto", "auto|scaffold|extract")
	flags.StringVar(&options.Mode, "m", "auto", "auto|scaffold|extract")
	flags.StringVar(&options.RepositoryScope, "repository-scope", "ask", "ask|parent|all|<paths>")
	flags.StringVar(&options.Gitignore, "gitignore", "ask", "ask|yes|no")
	flags.StringVar(&options.Migrate, "migrate", "ask", "ask|plan|ignore|transfer|merge")
	flags.StringVar(&options.Entrypoints, "entrypoints", "plan", "plan|backup|merge")
	flags.StringVar(&options.Defaults, "defaults", "missing", "off|missing|suggest")
	flags.StringVar(&options.Profile, "profile", "", "full|minimal")
	flags.StringVar(&options.UpdateStrategy, "update-strategy", "skip", "skip|diff|backup|merge|replace")
	flags.BoolVar(&options.AllowMixed, "allow-mixed-governance", false, "Reviewed mixed ownership / 已审阅混合归属")
	flags.BoolVar(&options.IncludeGlobal, "include-global-migration-scan", false, "Explicit global skill scan / 明确扫描全局skill")
	flags.BoolVar(&options.SkipGlobal, "skip-global-migration-scan", false, "Project sources only / 仅项目来源")
	flags.BoolVar(&options.Force, "force", false, "Explicit force request / 明确force请求")
	flags.BoolVar(&options.Force, "f", false, "Explicit force request / 明确force请求")
	write := flags.Bool("write", false, "Apply initialization / 应用初始化")
	flags.BoolVar(write, "w", false, "Apply initialization / 应用初始化")
	hooksOnly := flags.Bool("offer-codex-hooks-only", false, "Host setup is separately migrated / 宿主安装另行迁移")
	output := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora init [-p <project>] [--write --gitignore yes|no --migrate plan|ignore|transfer|merge] [--entrypoints plan|backup|merge] [--allow-mixed-governance] [--update-strategy skip|diff|backup|merge|replace] [--force] [--mode auto|scaffold|extract] [--repository-scope parent|all|<paths>] [--json]\nUpdates preserve semantic guidance as review candidates unless force+skip explicitly replaces generated core with backups. Selected owned legacy governance migrates before initialization; mixed content requires explicit confirmation. Host installation is separate.")
		return 0
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Unexpected initialization arguments.")
		return 2
	}
	invalidEmpty := false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "tools", "t":
			options.ToolsSpecified = true
		case "mode", "m", "gitignore", "migrate", "entrypoints", "defaults", "profile", "update-strategy":
			invalidEmpty = invalidEmpty || f.Value.String() == ""
		}
	})
	if invalidEmpty {
		fmt.Fprintln(stderr, "Initialization choices must not be empty.")
		return 2
	}
	if *hooksOnly {
		message := localized(lang, "Native host setup is not yet implemented; no files were changed.", "原生宿主安装尚未实现；没有修改文件。")
		if *output {
			json.NewEncoder(stdout).Encode(map[string]any{"format": "tenetora-go-init-preview-v1", "status": "error", "code": "native-init-apply-pending", "message": message, "authorization_eligible": false})
		} else {
			fmt.Fprintln(stderr, message)
		}
		return 2
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return operationError(stdout, stderr, *output, err)
	}
	options.UserHome, err = os.UserHomeDir()
	if err != nil {
		return operationError(stdout, stderr, *output, err)
	}
	options.ManagedHome, err = governanceHome()
	if err != nil {
		return operationError(stdout, stderr, *output, err)
	}
	options.ManagedHome, err = expandSelectedDirectory(options.ManagedHome)
	if err != nil {
		return operationError(stdout, stderr, *output, err)
	}
	if *write {
		value, err := governance.Initialize(ctx, selected, options, time.Now())
		exit := 0
		if err != nil {
			exit = 2
		}
		if *output {
			raw, _ := json.Marshal(value)
			var fields map[string]any
			if json.Unmarshal(raw, &fields) != nil {
				return 1
			}
			if err != nil {
				fields["error"] = inputguard.RedactOutput(err.Error())
			}
			changed := false
			if json.NewEncoder(stdout).Encode(redactPlanData(fields, &changed)) != nil {
				return 1
			}
		} else {
			for _, project := range value.Projects {
				if printInitProjectOutcome(stdout, stderr, project, lang) != nil {
					return 1
				}
			}
			if err != nil {
				fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
			}
		}
		return exit
	}
	value, err := governance.PreviewInitialization(ctx, selected, options)
	if err != nil {
		message := inputguard.RedactOutput(err.Error())
		if *output {
			json.NewEncoder(stdout).Encode(map[string]any{"format": "tenetora-go-init-preview-v1", "status": "error", "message": message, "authorization_eligible": false})
		} else {
			fmt.Fprintln(stderr, message)
		}
		return 2
	}
	if *output {
		raw, _ := json.Marshal(value)
		var fields any
		if json.Unmarshal(raw, &fields) != nil {
			return 1
		}
		changed := false
		fields = redactPlanData(fields, &changed)
		if json.NewEncoder(stdout).Encode(fields) != nil {
			return 1
		}
	} else {
		for _, project := range value.Projects {
			if _, err := fmt.Fprintf(stdout, "%s: %s; %s=%d; %s=%d; %s=%s\n", localized(lang, "Scope", "范围"), project.Scope, localized(lang, "facts", "事实"), len(project.Facts.Technologies), localized(lang, "sources", "来源"), len(project.Sources), localized(lang, "profile", "配置"), project.Profile); err != nil {
				return 1
			}
		}
		if _, err := fmt.Fprintln(stdout, localized(lang, "Read-only preview; no files changed. Owned legacy governance migrates before initialization; mixed ownership requires explicit confirmation.", "只读预览；没有修改文件。写入时先迁移归属明确的旧治理目录；混合归属需明确确认。")); err != nil {
			return 1
		}
	}
	return 0
}
