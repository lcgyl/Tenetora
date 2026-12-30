package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"

	"github.com/lcgyl/tenetora/internal/cisetup"
	"github.com/lcgyl/tenetora/internal/installregistry"
)

func runSetupCI(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora setup-ci", flag.ContinueOnError)
	flags.SetOutput(stderr)
	options := cisetup.Options{}
	flags.StringVar(&options.Root, "path", ".", "Project directory / 项目目录")
	flags.StringVar(&options.Root, "p", ".", "Project directory / 项目目录")
	flags.StringVar(&options.Provider, "provider", "all", "github, gitlab, pre-commit, or all")
	flags.BoolVar(&options.Write, "write", false, "Write the selected templates / 写入所选模板")
	flags.BoolVar(&options.Force, "force", false, "Replace existing selected files / 替换现有选定文件")
	flags.BoolVar(&options.Check, "check", false, "Check current templates / 检查模板是否一致")
	useJSON := flags.Bool("json", false, "JSON output / JSON 输出")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || options.Write && options.Check {
		fmt.Fprintln(stderr, localized(lang, "Invalid CI setup arguments.", "CI 设置参数无效。"))
		return 2
	}
	root, err := expandSelectedDirectory(options.Root)
	if err == nil {
		options.Root, err = installregistry.NormalizePath(root, "")
	}
	if err != nil {
		fmt.Fprintln(stderr, localized(lang, "Cannot select a safe project directory.", "无法安全定位项目目录。"))
		return 1
	}
	result, err := cisetup.Run(ctx, options)
	if *useJSON {
		payload := struct {
			cisetup.Result
			Error string `json:"error,omitempty"`
		}{Result: result}
		if err != nil {
			payload.Error = err.Error()
		}
		if encodeErr := json.NewEncoder(stdout).Encode(payload); encodeErr != nil {
			return 1
		}
	} else {
		fmt.Fprintln(stdout, localized(lang, "Tenetora CI setup", "Tenetora CI 设置"), result.Status)
		for _, entry := range result.Entries {
			fmt.Fprintln(stdout, entry.Provider, entry.Status, strconv.QuoteToGraphic(entry.Path))
		}
		if options.Provider == "all" || options.Provider == "pre-commit" {
			fmt.Fprintln(stdout, localized(lang, "After reviewing the configuration, run pre-commit install --hook-type pre-commit --hook-type commit-msg.", "审查配置后，可执行 pre-commit install --hook-type pre-commit --hook-type commit-msg。"))
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
		}
	}
	if err != nil || result.Status == "drift" {
		return 1
	}
	return 0
}
