package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/policyprofile"
)

func runProfile(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora profile", flag.ContinueOnError)
	flags.SetOutput(stderr)
	inspect := flags.Bool("inspect", false, "Inspect without writes / 只读检查")
	set := flags.Bool("set", false, "Set owned policy profile / 设置受管策略档案")
	root := flags.String("path", ".", "Selected project / 选择项目")
	name := flags.String("profile", "", "light|standard|strict")
	owner := flags.String("owner-id", "", "Profile owner / 档案owner")
	admin := flags.String("admin-id", "", "Configured administrator / 已配置管理员")
	confirmation := flags.String("admin-confirmation", "", "downgrade:<current revision>")
	revision := flags.Uint64("expected-revision", 0, "Required revision on existing profile / 既有档案版本")
	minimum := flags.String("ci-minimum", "standard", "light|standard|strict; first creation only")
	reason := flags.String("reason", "", "Concise safe reason / 简短安全原因")
	output := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	flags.BoolVar(help, "h", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora profile (--inspect|--set) [--path <project>] [--profile light|standard|strict] [--owner-id <id>] [--expected-revision <n>] [--admin-id <id> --admin-confirmation downgrade:<n>] [--ci-minimum <profile>] [--reason <text>] [--json]"); err != nil {
			return 1
		}
		return 0
	}
	if flags.NArg() != 0 || *inspect == *set {
		fmt.Fprintln(stderr, "Choose exactly one of --inspect or --set. / 请选择 --inspect 或 --set。")
		return 2
	}
	fail := func(err error, value *policyprofile.Mutation) int {
		message := inputguard.RedactOutput(err.Error())
		if *output {
			fields := map[string]any{"status": "error", "error": message, "operation_committed": false}
			if value != nil {
				raw, _ := json.Marshal(value)
				json.Unmarshal(raw, &fields)
				fields["error"] = message
			}
			json.NewEncoder(stdout).Encode(fields)
		} else {
			if value != nil && value.OperationCommitted {
				fmt.Fprintln(stdout, localized(lang, "Profile file committed; subsequent activity/cleanup is incomplete.", "档案文件已提交；后续记录或清理尚未完成。"))
			}
			fmt.Fprintln(stderr, message)
		}
		return 1
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return fail(err, nil)
	}
	store, err := governance.OpenProjectRoot(selected)
	if err != nil {
		return fail(err, nil)
	}
	defer store.Close()
	if *inspect {
		value, err := policyprofile.Inspect(ctx, store)
		if err != nil {
			return fail(err, nil)
		}
		if *output {
			if json.NewEncoder(stdout).Encode(value) != nil {
				return 1
			}
		} else {
			if _, err := fmt.Fprintf(stdout, "profile: %s\nrevision: %d\nci_minimum: %s\nprotected_gates_cannot_be_disabled: true\n", value.Profile, value.Revision, value.CIMinimum); err != nil {
				return 1
			}
		}
		return 0
	}
	request := policyprofile.SetRequest{Profile: *name, OwnerID: *owner, AdminID: *admin, ConfiguredAdminID: os.Getenv("TENETORA_PROFILE_ADMIN_ID"), AdminConfirmation: *confirmation, Reason: *reason, CIMinimum: *minimum}
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "expected-revision" {
			v := *revision
			request.ExpectedRevision = &v
		}
	})
	value, err := policyprofile.Set(ctx, store, request, time.Now().UTC())
	if err != nil {
		return fail(err, &value)
	}
	if !value.OperationCommitted {
		return fail(fmt.Errorf("profile mutation did not confirm a committed file"), &value)
	}
	if *output {
		if json.NewEncoder(stdout).Encode(value) != nil {
			fmt.Fprintln(stderr, localized(lang, "Profile file committed; output could not be written.", "档案文件已提交；输出未能写入。"))
			return 1
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "profile: %s\nrevision: %d\nci_minimum: %s\nactivity: %s\n", value.Profile, value.Revision, value.CIMinimum, value.Activity.Status); err != nil {
			fmt.Fprintln(stderr, localized(lang, "Profile file committed; output could not be written.", "档案文件已提交；输出未能写入。"))
			return 1
		}
	}
	return 0
}
