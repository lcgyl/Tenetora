package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/repositoryunits"
)

func runRepositoryUnits(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	operation := "inspect"
	if len(args) > 0 && (args[0] == "inspect" || args[0] == "register" || args[0] == "repair") {
		operation = args[0]
		args = args[1:]
	}
	flags := flag.NewFlagSet("tenetora repository-units", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Governed project / 受管项目")
	flags.StringVar(root, "p", ".", "Governed project / 受管项目")
	gitPath := flags.String("git-path", "", "Selected worktree for inspection / 检查选定工作树")
	path := flags.String("gitlink-path", "", "Actual indexed gitlink path / 实际gitlink路径")
	flags.StringVar(path, "gitlink", "", "Actual indexed gitlink path / 实际gitlink路径")
	module := flags.String("module", "", "Explicit module label / 明确模块标签")
	head := flags.String("git-head", "", "Optional exact child HEAD / 可选的精确子仓库HEAD")
	command := flags.String("verification-command", "", "Exact passed verification command / 精确的已通过命令")
	proof := flags.String("claim-proof", "", "Native child Go claim record / 子仓库Go凭证记录")
	file := flags.String("verification-evidence", "", "Parent-relative declaration file / 父仓库相对声明文件")
	force := flags.Bool("force", false, "Replace explicit registration after review / 显式替换登记")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora repository-units [inspect [--git-path <worktree>] | register|repair --gitlink-path <path> --module <label> --verification-command <text> (--claim-proof <Go-id> | --verification-evidence <relative-file>)] [-p <project>] [--json]")
		return 0
	}
	touched := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { touched[f.Name] = true })
	invalid := flags.NArg() != 0 || touched["git-path"] && operation != "inspect"
	if operation == "inspect" {
		for _, name := range []string{"gitlink-path", "gitlink", "module", "git-head", "verification-command", "claim-proof", "verification-evidence", "force"} {
			invalid = invalid || touched[name]
		}
	} else {
		invalid = invalid || touched["claim-proof"] && touched["verification-evidence"]
	}
	if invalid {
		fmt.Fprintln(stderr, localized(lang, "Inconsistent repository-units arguments.", "仓库单元参数组合无效。"))
		return 2
	}
	var result any
	status := "fail"
	var err error
	if operation == "inspect" {
		value, inspectErr := repositoryunits.Inspect(ctx, *root, *gitPath)
		result, status, err = value, value.Status, inspectErr
	} else {
		value, registerErr := repositoryunits.Register(ctx, *root, repositoryunits.RegisterRequest{Path: *path, Module: *module, Head: *head, Command: *command, ClaimID: *proof, File: *file, Force: *force || operation == "repair"})
		result, status, err = value, value.Status, registerErr
	}
	if err != nil {
		if *jsonOutput {
			raw, _ := json.Marshal(result)
			var partial any
			json.Unmarshal(raw, &partial)
			fields := map[string]any{"status": "fail", "code": "repository-unit-" + operation + "-unavailable", "message": inputguard.RedactOutput(err.Error()), "result": partial}
			changed := false
			json.NewEncoder(stdout).Encode(redactPlanData(fields, &changed))
		} else {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
			if value, ok := result.(repositoryunits.Result); ok && value.Publication != nil {
				fmt.Fprintf(stderr, "Registration committed=%t; recovery-required=%t\n", value.OperationCommitted, value.Publication.RecoveryRequired)
			}
		}
		return 1
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return 1
	}
	var fields any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return 1
	}
	changed := false
	fields = redactPlanData(fields, &changed)
	if *jsonOutput {
		err = json.NewEncoder(stdout).Encode(fields)
	} else {
		_, err = fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Repository units", "仓库单元"), status)
		if err == nil {
			safe, encodeErr := json.Marshal(fields)
			if encodeErr != nil {
				return 1
			}
			_, err = fmt.Fprintln(stdout, string(safe))
		}
	}
	if err != nil {
		return 1
	}
	if status != "pass" {
		return 1
	}
	return 0
}
