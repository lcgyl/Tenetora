package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/runtimeobservation"
)

func runObserve(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora observe", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Existing governed project / 已治理项目")
	var in runtimeobservation.Input
	flags.StringVar(&in.Platform, "platform", "", "Host platform / 宿主平台")
	flags.StringVar(&in.Event, "event", "plugin-apply", "Bounded event label / 有界事件标签")
	flags.StringVar(&in.SessionID, "session-id", "", "Opaque session id, hashed only / 会话标识仅存摘要")
	flags.StringVar(&in.DispatchEvent, "dispatch-event", "", "start|completed|failed|unavailable")
	flags.StringVar(&in.DispatchID, "dispatch-id", "", "Opaque dispatch id / 分发标识")
	flags.StringVar(&in.ChildID, "child-id", "", "Opaque child id / 子会话标识")
	flags.StringVar(&in.OwnerID, "owner-id", "", "Opaque owner id / 操作者标识")
	flags.StringVar(&in.ContinuityID, "continuity-id", "", "Opaque continuity id / 连续性标识")
	flags.StringVar(&in.Reason, "reason", "", "Safe unavailable reason code / 不可用原因代码")
	output := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Help / 帮助")
	if flags.Parse(args) != nil {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora observe --platform <platform> [--path <project>] [--event <label>] [--session-id <opaque>] [--dispatch-event start|completed|failed|unavailable] [--dispatch-id <opaque>] [--child-id <opaque>] [--owner-id <opaque>] [--continuity-id <opaque>] [--reason <safe-code>] [--json]"); err != nil {
			return 1
		}
		return 0
	}
	fail := func(err error, code int, result runtimeobservation.Result) int {
		if *output {
			if json.NewEncoder(stdout).Encode(map[string]any{"status": "error", "error": inputguard.RedactOutput(err.Error()), "result": result}) != nil {
				return 1
			}
		} else {
			if _, e := fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error())); e != nil {
				return 1
			}
		}
		return code
	}
	if flags.NArg() != 0 {
		return fail(errors.New("unexpected observe arguments"), 2, runtimeobservation.Result{})
	}
	in.Platform = strings.ToLower(strings.TrimSpace(in.Platform))
	if !runtimeobservation.Platform(in.Platform) {
		return fail(errors.New("unsupported observation platform"), 2, runtimeobservation.Result{})
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return fail(err, 2, runtimeobservation.Result{})
	}
	homes, err := installationHomes()
	if err != nil {
		return fail(err, 2, runtimeobservation.Result{})
	}
	in.Source, err = executingObservationSource(in.Platform)
	if err != nil {
		return fail(err, 1, runtimeobservation.Result{})
	}
	directory, err := observationDirectory(os.Getenv("TENETORA_OBSERVATION_DIR"), homes.UserHome)
	if err != nil {
		return fail(err, 2, runtimeobservation.Result{})
	}
	result, err := runtimeobservation.Record(ctx, runtimeobservation.Options{Home: homes.RuntimeHome, Directory: directory, Root: selected}, in)
	if err != nil {
		code := 1
		if errors.Is(err, runtimeobservation.ErrInput) || errors.Is(err, runtimeobservation.ErrProject) {
			code = 2
		}
		return fail(err, code, result)
	}
	if *output {
		if json.NewEncoder(stdout).Encode(result) != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintln(stdout, localized(lang, "Runtime observation recorded (ordinary data; host execution not attested).", "运行时观测已记录（普通数据，不证明宿主执行）。")); err != nil {
			return 1
		}
	}
	return 0
}
