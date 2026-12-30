package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/validation"
)

func runValidate(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora validate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project directory / 项目目录")
	flags.StringVar(root, "p", ".", "Project directory / 项目目录")
	output := flags.Bool("json", false, "JSON output / JSON 输出")
	flags.BoolVar(output, "j", false, "JSON output / JSON 输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Unexpected validation arguments. / validate 参数多余。")
		return 2
	}
	if *help {
		_, err := fmt.Fprintln(stdout, "tenetora validate [-p <project>] [--json]")
		if err != nil {
			return 1
		}
		return 0
	}
	fail := func(err error) int {
		message := inputguard.RedactOutput(err.Error())
		if *output {
			json.NewEncoder(stdout).Encode(map[string]any{"format": validation.Format, "status": "error", "message": message})
		} else {
			fmt.Fprintln(stderr, message)
		}
		return 2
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
	value, err := validation.Validate(ctx, store, validation.Options{Now: time.Now().UTC()})
	if err != nil {
		return fail(err)
	}
	if *output {
		if json.NewEncoder(stdout).Encode(value) != nil {
			return 1
		}
	} else {
		heading := localized(lang, "Harness validation passed", "治理目录验证通过")
		if value.ExitCode != 0 {
			heading = localized(lang, "Harness validation failed:", "治理目录验证失败：")
		}
		if _, err := fmt.Fprintln(stdout, heading); err != nil {
			return 1
		}
		for _, item := range value.Findings {
			if _, err := fmt.Fprintf(stdout, "- %s %s: %s\n", item.Code, item.Path, inputguard.RedactOutput(item.Message)); err != nil {
				return 1
			}
		}
	}
	return value.ExitCode
}
