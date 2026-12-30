package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/lcgyl/tenetora/internal/clipath"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installregistry"
)

func pathSetupRequested(args []string) bool {
	for i := 0; i < len(args); i++ {
		key, _, has := strings.Cut(args[i], "=")
		if key == "--configure-path" {
			return true
		}
		if !has && (key == "--home" || key == "--shell" || key == "--source-dir" || key == "--sha256") {
			i++
		}
	}
	return false
}
func runSetupPath(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("tenetora setup --configure-path", flag.ContinueOnError)
	f.SetOutput(stderr)
	configure := f.Bool("configure-path", false, "Configure the verified native launcher in user PATH / 配置已验证原生命令的用户PATH")
	home := f.String("home", "", "Installed native runtime home / 已安装原生运行时目录")
	shell := f.String("shell", os.Getenv("SHELL"), "User shell / 用户shell")
	dry := f.Bool("dry-run", false, "Read-only plan / 只读预览")
	output := f.Bool("json", false, "JSON output / JSON输出")
	help := f.Bool("help", false, "Help / 帮助")
	if f.Parse(args) != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora setup --configure-path [--home <installed-native-home>] [--shell <shell>] [--dry-run] [--json]")
		return 0
	}
	if !*configure || f.NArg() != 0 {
		return 2
	}
	homes, err := installationHomes()
	if err != nil {
		return operationError(stdout, stderr, *output, err)
	}
	selected := homes.RuntimeHome
	if *home != "" {
		selected = *home
	}
	homes.RuntimeHome = selected
	result, err := configureUserPath(ctx, homes, *shell, *dry)
	displayed := result
	displayed.Home = installregistry.DisplayPath(displayed.Home)
	displayed.Profile = installregistry.DisplayPath(displayed.Profile)
	displayed.Command = installregistry.DisplayPath(displayed.Command)
	if *output {
		value := struct {
			clipath.Result
			Error string `json:"error,omitempty"`
		}{Result: displayed}
		if err != nil {
			value.Error = err.Error()
		}
		if json.NewEncoder(stdout).Encode(value) != nil {
			return 1
		}
	} else {
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
		}
		fmt.Fprintf(stdout, "%s: %s (%s)\n", localized(lang, "User PATH", "用户PATH"), displayed.Status, displayed.Profile)
		if err == nil && !result.DryRun {
			fmt.Fprintln(stdout, localized(lang, "Open a new shell or reload its profile; this child process cannot refresh its parent shell cache.", "请新开终端或重新加载配置；子进程不能刷新父shell的命令缓存。"))
		}
	}
	if err != nil {
		return 1
	}
	if !result.DryRun && os.Getenv("TENETORA_BOOTSTRAP_SAVE_INSTALL_LANGUAGE") == "1" {
		persistInstalledLanguage(ctx, homes, lang, stderr)
	}
	return 0
}

func configureUserPath(ctx context.Context, homes installregistry.Homes, shell string, dry bool) (clipath.Result, error) {
	options := clipath.Options{Home: homes.RuntimeHome, UserHome: homes.UserHome, DisplayHome: homes.RuntimeHome, Shell: shell, DryRun: dry}
	if dry {
		return clipath.Configure(ctx, options)
	}
	var result clipath.Result
	err := installmachine.WithStandaloneLease(ctx, homes, nil, func() error {
		var err error
		result, err = clipath.Configure(ctx, options)
		return err
	})
	return result, err
}
