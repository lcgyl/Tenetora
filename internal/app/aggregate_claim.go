package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/lcgyl/tenetora/internal/aggregate"
	"github.com/lcgyl/tenetora/internal/inputguard"
)

func runAggregateClaim(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora aggregate-claim", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Parent project / 父项目")
	flags.StringVar(root, "p", ".", "Parent project / 父项目")
	create := flags.Bool("create", false, "Create one parent/child binding / 创建父子证据绑定")
	check := flags.Bool("check", false, "Recheck existing aggregate / 复查既有聚合绑定")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	var refs alignmentStrings
	flags.Var(&refs, "child-proof", "Indexed child path=Go-claim-id / 已登记子路径=Go凭证ID")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora aggregate-claim (--create [--child-proof <path=Go-id>] | --check) [-p <parent>] [--json]")
		return 0
	}
	if *create == *check || flags.NArg() != 0 || *check && len(refs) > 0 {
		fmt.Fprintln(stderr, localized(lang, "Inconsistent aggregate arguments.", "聚合参数组合无效。"))
		return 2
	}
	var value aggregate.Result
	var err error
	if *create {
		proofs, parseErr := aggregate.ParseProofs([]string(refs))
		if parseErr != nil {
			if *jsonOutput {
				json.NewEncoder(stdout).Encode(map[string]string{"status": "fail", "code": "aggregate-child-reference-invalid", "message": inputguard.RedactOutput(parseErr.Error())})
			} else {
				fmt.Fprintln(stderr, inputguard.RedactOutput(parseErr.Error()))
			}
			return 1
		}
		value, err = aggregate.Create(ctx, *root, proofs)
	} else {
		value, err = aggregate.Check(ctx, *root)
	}
	if err != nil {
		if *jsonOutput {
			json.NewEncoder(stdout).Encode(map[string]string{"status": "fail", "code": "aggregate-claim-invalid", "message": inputguard.RedactOutput(err.Error())})
		} else {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		}
		return 1
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return 1
	}
	var fields any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return 1
	}
	redacted := false
	fields = redactPlanData(fields, &redacted)
	if *jsonOutput {
		err = json.NewEncoder(stdout).Encode(fields)
	} else {
		_, err = fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Aggregate binding", "聚合绑定"), value.Status)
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
	if value.Status != "pass" {
		return 1
	}
	return 0
}
