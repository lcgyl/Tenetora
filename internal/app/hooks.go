package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/lcgyl/tenetora/internal/githooks"
	"github.com/lcgyl/tenetora/internal/inputguard"
)

func runHooks(ctx context.Context, args []string, lang string, stdin io.ReadCloser, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora hooks", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project directory / 项目目录")
	flags.StringVar(root, "p", ".", "Project directory / 项目目录")
	action := flags.String("action", "status", "status, ensure, install, defer, decline")
	cli := flags.String("cli-command", "", "Verified native runtime / 已验证的原生运行时")
	output := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Help / 帮助")
	choices := map[string]*bool{}
	for _, name := range []string{"status", "ensure", "install", "defer", "decline"} {
		choices[name] = flags.Bool(name, false, name)
	}
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora hooks [-p <project>] [--status|--ensure|--install|--defer|--decline] [--action status|ensure|install|defer|decline] [--cli-command <native-executable>] [--json]"); err != nil {
			return 1
		}
		return 0
	}
	selected := ""
	for name, value := range choices {
		if *value {
			if selected != "" {
				return hooksFailure(stdout, stderr, *output, *root, errors.New("Hook action flags are mutually exclusive"))
			}
			selected = name
		}
	}
	if selected != "" {
		*action = selected
	}
	if choices[*action] == nil {
		return hooksFailure(stdout, stderr, *output, *root, errors.New("invalid Hook action"))
	}
	environment, err := environmentOptions(environmentFlags{root: *root, tools: "agents", scope: "project"})
	if err != nil {
		return hooksFailure(stdout, stderr, *output, *root, err)
	}
	options := githooks.Options{Root: environment.Root, Homes: environment.Homes, Environment: environment.Environment, Now: environment.Now, CLICommand: *cli}
	if *action == "ensure" {
		current, err := githooks.Status(ctx, options)
		if err != nil {
			return hooksFailure(stdout, stderr, *output, *root, err)
		}
		if !current.Installed && current.Decision != "decline" && current.Decision != "install" && hooksInteractive(stdin) {
			choice, err := promptHookDecision(ctx, stdin, stderr, lang)
			if err != nil {
				return hooksFailure(stdout, stderr, *output, *root, err)
			}
			if choice != "" {
				*action = choice
			}
		}
	}
	result, err := githooks.Apply(ctx, *action, options)
	if err != nil {
		if *output {
			value := struct {
				githooks.Result
				Message string `json:"message"`
			}{Result: result, Message: inputguard.RedactOutput(err.Error())}
			value.Status = "error"
			if json.NewEncoder(stdout).Encode(value) != nil {
				return 1
			}
		} else {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		}
		return 2
	}
	if *output {
		if json.NewEncoder(stdout).Encode(result) != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "%s\n%s: %s\n%s: %s\n%s: %t\n", localized(lang, "Tenetora Commit Hooks", "Tenetora 提交 Hook"), localized(lang, "Project", "项目"), result.Path, localized(lang, "Decision", "决策"), result.Decision, localized(lang, "Installed", "已安装"), result.Installed); err != nil {
			return 1
		}
		if result.Git.Shared {
			if _, err := fmt.Fprintln(stdout, localized(lang, "Hook scope: shared external directory selected by the current Git configuration.", "Hook 范围：当前 Git 配置选择的外部共享目录。")); err != nil {
				return 1
			}
		}
		for _, name := range []string{"pre-commit", "commit-msg"} {
			if hook, ok := result.Hooks[name]; ok {
				if _, err := fmt.Fprintf(stdout, "- %s: active=%t managed=%t configured=%t\n", name, hook.Active, hook.Managed, hook.Configured); err != nil {
					return 1
				}
			}
		}
		for _, recommendation := range result.Recommendations {
			if _, err := fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Next", "下一步"), recommendation); err != nil {
				return 1
			}
		}
	}
	return 0
}

func hooksInteractive(input io.ReadCloser) bool {
	file, ok := input.(*os.File)
	if !ok {
		return false
	}
	connection, err := file.SyscallConn()
	if err != nil {
		return false
	}
	terminal := false
	err = connection.Control(func(fd uintptr) { terminal = hooksTerminal(fd) })
	return err == nil && terminal
}

func promptHookDecision(ctx context.Context, input io.Reader, output io.Writer, lang string) (choice string, returned error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	owned, err := hooksPromptReader(input)
	if err != nil {
		return "", err
	}
	stopped := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = owned.Close()
		case <-stopped:
		}
	}()
	defer close(stopped)
	defer func() { returned = errors.Join(returned, owned.Close()) }()
	if _, err := fmt.Fprintln(output, localized(lang,
		"Choose local commit hooks: 1. Install now; 2. Defer; 3. Decline future reminders. tenetora hooks --install remains available.",
		"请选择本地提交 Hook：1. 立即安装；2. 下次再说；3. 不再提醒。以后仍可运行 tenetora hooks --install。")); err != nil {
		return "", err
	}
	scanner := bufio.NewScanner(io.LimitReader(owned, 4096))
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if choice := map[string]string{"1": "install", "2": "defer", "3": "decline"}[strings.TrimSpace(scanner.Text())]; choice != "" {
			return choice, nil
		}
		if _, err := fmt.Fprintln(output, localized(lang, "Enter 1, 2, or 3.", "请输入 1、2 或 3。")); err != nil {
			return "", err
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return "", scanner.Err()
}

func hooksFailure(stdout, stderr io.Writer, output bool, root string, err error) int {
	if output {
		if json.NewEncoder(stdout).Encode(map[string]any{"version": 1, "path": root, "status": "error", "message": inputguard.RedactOutput(err.Error())}) != nil {
			return 1
		}
	} else {
		fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
	}
	return 2
}
