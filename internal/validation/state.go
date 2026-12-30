package validation

import (
	"errors"
	"io/fs"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/stateformat"
)

func (v *validator) states(now time.Time) {
	if raw, ok := v.file(stateformat.Path, false); ok {
		if err := stateformat.Validate(raw, v.store); err != nil {
			v.add("invalid-native-state", stateformat.Path, "native execution state format or project identity is invalid")
			v.result.StateChecks = append(v.result.StateChecks, StateCheck{Name: "native-state-format", Status: "failed"})
		} else {
			v.result.StateChecks = append(v.result.StateChecks, StateCheck{Name: "native-state-format", Status: "passed"})
		}
	}
	// History is the common input for completion/alignment and control. Report
	// its actual failure once before asking dependent readers to validate state;
	// a damaged derived view is not independent alignment/control corruption.
	if v.nativeHistory() {
		inspection, err := alignment.Inspect(v.ctx, v.store, now)
		if err != nil {
			v.add("invalid-alignment-state", alignment.Directory, "native alignment namespace failed authoritative verification")
			v.result.StateChecks = append(v.result.StateChecks, StateCheck{Name: "alignment-namespace", Status: "failed"})
		} else if !inspection.Initialized {
			v.result.StateChecks = append(v.result.StateChecks, StateCheck{Name: "alignment-namespace", Status: "not-present"})
		} else {
			v.result.StateChecks = append(v.result.StateChecks, StateCheck{Name: "alignment-namespace", Status: "passed"})
			current := "not-present"
			if inspection.CurrentPresent {
				current = "passed"
			}
			v.result.StateChecks = append(v.result.StateChecks, StateCheck{Name: "alignment-current-pointer", Status: current})
		}
		if _, err := control.Read(v.ctx, v.store, control.Identity{}, now); err != nil {
			v.add("invalid-control-state", control.Path, "native loop, delegation or review state failed authoritative verification")
			v.result.StateChecks = append(v.result.StateChecks, StateCheck{Name: "loop-delegation-review", Status: "failed"})
		} else {
			v.result.StateChecks = append(v.result.StateChecks, StateCheck{Name: "loop-delegation-review", Status: "passed"})
		}
	} else {
		for _, name := range []string{"alignment-namespace", "loop-delegation-review"} {
			v.result.StateChecks = append(v.result.StateChecks, StateCheck{Name: name, Status: "blocked", Code: "native-history-not-verified"})
		}
	}
	for _, path := range []string{".tenetora/state/alignment-session.json", ".tenetora/state/alignment-sessions", ".tenetora/state/current-alignment.json", ".tenetora/state/alignment-lifecycle.json", ".tenetora/state/delegation-state.json", ".tenetora/state/loop-state.json"} {
		if _, err := v.store.EntryKind(path); !errors.Is(err, fs.ErrNotExist) {
			v.result.LegacyExecutionIgnored = true
		}
	}
}
