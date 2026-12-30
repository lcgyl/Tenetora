package app

import (
	"fmt"
	"io"
	"strings"

	"github.com/lcgyl/tenetora/internal/shellcompletion"
)

func runShellCompletion(args []string, stdout, stderr io.Writer) int {
	usage := "tenetora completion <bash|zsh|fish|powershell>"
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		if _, err := fmt.Fprintln(stdout, usage); err != nil {
			return 1
		}
		return 0
	}
	if len(args) != 1 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	rendered, err := shellcompletion.Render(args[0])
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 2
	}
	if _, err := io.WriteString(stdout, rendered); err != nil {
		return 1
	}
	return 0
}

func nativeHelp(lang string) (string, error) {
	names, err := shellcompletion.Names()
	if err != nil {
		return "", err
	}
	separator := ", "
	if lang == "zh" {
		separator = "、"
	}
	return localized(lang, "Tenetora native Go development CLI\nUsage: tenetora [--lang en|zh] <command>\n\nCommands: ", "Tenetora 原生 Go 开发版 CLI\n用法：tenetora [--lang en|zh] <命令>\n\n命令：") + strings.Join(names, separator) + "\n", nil
}
