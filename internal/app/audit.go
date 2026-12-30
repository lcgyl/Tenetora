package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/lcgyl/tenetora/internal/audit"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func runAudit(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora audit", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project directory / 项目目录")
	flags.StringVar(root, "p", ".", "Project directory / 项目目录")
	profile := flags.String("profile", "engineering", "engineering|config")
	format := flags.String("format", "text", "text|json|sarif|junit")
	output := flags.Bool("json", false, "JSON output / JSON 输出")
	flags.BoolVar(output, "j", false, "JSON output / JSON 输出")
	strict := flags.Bool("strict", false, "Reject failures or scores below threshold / 拒绝失败或低于阈值的评分")
	flags.BoolVar(strict, "s", false, "Strict audit / 严格审计")
	minimum := flags.Int("min-score", 80, "Strict score threshold / 严格评分阈值")
	record := flags.Bool("record-history", false, "Record advisory score history / 记录参考评分历史")
	trend := flags.Bool("trend", false, "Read score history / 查看评分历史")
	module := flags.String("module", "", "Selected module / 所选模块")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora audit [-p <project>] [--profile engineering|config] [--strict --min-score 80] [--format text|json|sarif|junit] [--json] [--record-history|--trend] [--module <module>]"); err != nil {
			return 1
		}
		return 0
	}
	fail := func(err error) int {
		message := inputguard.RedactOutput(err.Error())
		if *output || *format == "json" {
			json.NewEncoder(stdout).Encode(map[string]any{"format": audit.Format, "status": "error", "message": message})
		} else {
			fmt.Fprintln(stderr, message)
		}
		return 2
	}
	if flags.NArg() != 0 {
		return fail(errors.New("unexpected audit argument"))
	}
	if *profile != "engineering" && *profile != "config" {
		return fail(errors.New("profile must be engineering or config"))
	}
	if *format != "text" && *format != "json" && *format != "sarif" && *format != "junit" {
		return fail(errors.New("format must be text, json, sarif or junit"))
	}
	if *output {
		*format = "json"
	}
	if *trend && (*profile != "engineering" || (*format != "text" && *format != "json")) {
		return fail(errors.New("trend supports engineering text or JSON only"))
	}
	if *profile == "config" {
		if *format != "text" && *format != "json" {
			return fail(errors.New("config profile supports text or JSON only"))
		}
		forwarded := []string{"--path", *root}
		if *format == "json" {
			forwarded = append(forwarded, "--json")
		}
		return runAuditConfigs(ctx, forwarded, lang, stdout, stderr)
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return fail(err)
	}
	store, err := safeio.Open(selected)
	if err != nil {
		return fail(err)
	}
	defer store.Close()
	if *trend {
		value, err := audit.ReadTrend(ctx, store)
		if err != nil {
			return fail(err)
		}
		if *format == "json" {
			if json.NewEncoder(stdout).Encode(value) != nil {
				return 1
			}
		} else {
			if _, err := fmt.Fprint(stdout, audit.TrendMarkdown(value)); err != nil {
				return 1
			}
		}
		return 0
	}
	now := time.Now().UTC()
	value, err := audit.Audit(ctx, store, audit.Options{Now: now, Module: *module})
	if err != nil {
		return fail(err)
	}
	if *record {
		if _, err := audit.RecordHistory(ctx, store, value, "go-audit", "", now); err != nil {
			return fail(err)
		}
	}
	raw, err := audit.Render(value, *format, lang)
	if err != nil {
		return fail(err)
	}
	if _, err := stdout.Write(raw); err != nil {
		return 1
	}
	return audit.ExitCode(value, *strict, *minimum)
}
