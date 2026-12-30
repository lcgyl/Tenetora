package app

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/buildinfo"
)

func runSkillInstructions(args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora skill-instructions", flag.ContinueOnError)
	flags.SetOutput(stderr)
	skill := flags.String("skill", "", "Whitelisted lifecycle skill / lifecycle skill白名单名称")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora skill-instructions --skill <lifecycle-skill>")
		return 0
	}
	if flags.NArg() != 0 || *skill == "" {
		fmt.Fprintln(stderr, "A lifecycle skill is required.")
		return 2
	}
	raw, err := tenetora.LifecycleInstruction(*skill)
	if err != nil {
		fmt.Fprintln(stderr, localized(lang, "Unknown or unavailable lifecycle skill.", "未知或不可用的lifecycle skill。"))
		return 2
	}
	_, err = fmt.Fprintf(stdout, "# Tenetora Skill Runtime Instructions\n\n- version: %s\n- skill: %s\n- source: embedded:skills/%s/SKILL.md\n\nThese instructions belong to the current native binary package. Upgrade the package to refresh them.\n\n%s\n", buildinfo.Version, *skill, *skill, strings.TrimRight(string(raw), "\r\n"))
	if err != nil {
		return 1
	}
	return 0
}
