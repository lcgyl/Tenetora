package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/localenv"
)

func runLocalEnv(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora local-env", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	flags.StringVar(root, "p", ".", "Selected project / 所选项目")
	allow := flags.String("allow", "", "Register relative path / 登记相对路径")
	revoke := flags.String("revoke", "", "Unregister relative path / 撤销相对路径登记")
	flags.Bool("list", false, "List paths without an event / 列出路径且不记录事件")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora local-env --allow <relative>|--list|--revoke <relative> [-p <project>] [--json]")
		return 0
	}
	action := ""
	count := 0
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "allow" || f.Name == "list" || f.Name == "revoke" {
			action = f.Name
			count++
		}
	})
	if count != 1 || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Select exactly one local-env action.")
		return 2
	}
	path := *allow
	if action == "revoke" {
		path = *revoke
	}
	value, err := localenv.Mutate(ctx, *root, action, path)
	exitCode := 0
	if err != nil {
		exitCode = 1
		value.Status = "error"
		value.Error = inputguard.RedactOutput(err.Error())
	}

	if *jsonOutput {
		raw, _ := json.Marshal(value)
		var fields any
		if json.Unmarshal(raw, &fields) != nil {
			return 1
		}
		changed := false
		fields = redactPlanData(fields, &changed)
		if changed {
			fields.(map[string]any)["display_redacted"] = true
		}
		if json.NewEncoder(stdout).Encode(fields) != nil {
			return 1
		}
		return exitCode
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s (registry: %s; audit: %s)\n", value.Error, value.MutationStatus, value.AuditStatus)
		return 1
	}
	if _, err := fmt.Fprintln(stdout, "Local environment registry: "+value.Registry); err != nil {
		return 1
	}
	for _, path := range value.Paths {
		if _, err := fmt.Fprintln(stdout, inputguard.RedactData(path)); err != nil {
			return 1
		}
	}
	return 0
}
