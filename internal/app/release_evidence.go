package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/releaseevidence"
)

func runReleaseEvidence(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora release-evidence", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Evidence project / 证据项目")
	flags.StringVar(root, "p", ".", "Evidence project / 证据项目")
	artifact := flags.String("artifact", "", "Actual release ZIP / 实际发布ZIP")
	workflow := flags.String("workflow-url", "", "Public HTTPS workflow URL / 公开流水线地址")
	artifactURL := flags.String("artifact-url", "", "Public HTTPS artifact URL / 公开制品地址")
	commit := flags.String("commit", "", "Full lowercase40-character SHA-1 / 完整小写提交号")
	date := flags.String("verified-at", "", "UTC verification date YYYY-MM-DD / UTC验证日期")
	output := flags.String("output", "", "New evidence file / 新证据文件")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	var platforms alignmentStrings
	flags.Var(&platforms, "platform", "Repeat linux/macos/windows=passed / 三个平台显式声明")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora release-evidence --artifact <ZIP> --workflow-url <HTTPS> --artifact-url <HTTPS> --commit <full-SHA1> --verified-at <YYYY-MM-DD> --platform linux=passed --platform macos=passed --platform windows=passed --output <file> [-p <project>] [--json]")
		return 0
	}
	if flags.NArg() != 0 || *artifact == "" || *workflow == "" || *artifactURL == "" || *commit == "" || *date == "" || *output == "" {
		fmt.Fprintln(stderr, localized(lang, "Required release-evidence arguments are missing or inconsistent.", "发布证据参数缺失或组合无效。"))
		return 2
	}
	value, err := releaseevidence.Publish(ctx, releaseevidence.Request{Root: *root, Artifact: *artifact, WorkflowURL: *workflow, ArtifactURL: *artifactURL, Commit: *commit, VerifiedAt: *date, Platforms: []string(platforms), Output: *output}, time.Now().UTC())
	if err != nil {
		if *jsonOutput {
			json.NewEncoder(stdout).Encode(map[string]string{"status": "error", "error": inputguard.RedactOutput(err.Error())})
		} else {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		}
		return 1
	}
	if *jsonOutput {
		err = json.NewEncoder(stdout).Encode(value)
	} else {
		_, err = fmt.Fprintf(stdout, "%s: %s\n%s\n", localized(lang, "Release evidence", "发布证据"), value.Status, value.Output)
	}
	if err != nil {
		return 1
	}
	return 0
}
