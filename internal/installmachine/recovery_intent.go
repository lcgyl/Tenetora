package installmachine

import (
	"errors"
	"reflect"
	"time"

	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installregistry"
)

const machineIntentFormat = "tenetora-go-machine-intent-v1"

// restartRequest is the explicit, private operation contract. In particular it
// never serializes the caller's environment, executable handles or checkpoints.
// Its values describe the request; authenticated producer records must still
// independently qualify every participant before recovery can mutate anything.
type restartRequest struct {
	Action                 string                `json:"action"`
	Root                   string                `json:"root"`
	Homes                  installregistry.Homes `json:"homes"`
	Tools                  string                `json:"tools"`
	Scope                  string                `json:"scope"`
	Existing               bool                  `json:"existing"`
	Version                string                `json:"version"`
	Mode                   string                `json:"mode"`
	Force                  bool                  `json:"force"`
	AllowSkillsOnly        bool                  `json:"allow_skills_only"`
	RequireFull            bool                  `json:"require_full"`
	TakeoverLegacy         bool                  `json:"takeover_legacy,omitempty"`
	PruneShadowed          bool                  `json:"prune_shadowed"`
	CodexHooks             string                `json:"codex_hooks"`
	CodexLegacyRepair      bool                  `json:"codex_legacy_repair,omitempty"`
	AllowTrackedCodexHooks bool                  `json:"allow_tracked_codex_hooks"`
	Now                    time.Time             `json:"now"`
}

type machineIntent struct {
	Format  string           `json:"format"`
	Request restartRequest   `json:"request"`
	Plan    installplan.Plan `json:"plan"`
}

func recoveryRequest(options installplan.Options) restartRequest {
	return restartRequest{
		Action: options.Action, Root: options.Root, Homes: options.Homes,
		Tools: options.Tools, Scope: options.Scope, Existing: options.Existing,
		Version: options.Version, Mode: options.Mode, Force: options.Force,
		AllowSkillsOnly: options.AllowSkillsOnly, RequireFull: options.RequireFull,
		TakeoverLegacy: options.TakeoverLegacy,
		PruneShadowed:  options.PruneShadowed, CodexHooks: options.CodexHooks, CodexLegacyRepair: options.CodexLegacyRepair,
		AllowTrackedCodexHooks: options.AllowTrackedCodexHooks, Now: options.Now,
	}
}

func (intent machineIntent) matchRequest(options installplan.Options) error {
	if intent.Format != machineIntentFormat || intent.Request.Now.IsZero() || options.DryRun {
		return errors.New("machine recovery requires its authenticated original request")
	}
	selected, requested := intent.Request, recoveryRequest(options)
	// The retry has a new observation clock. It must not change the original
	// operation's registration timestamps or any policy and selection choice.
	requested.Now = selected.Now
	if !reflect.DeepEqual(selected, requested) {
		return errors.New("machine recovery request differs from the original operation")
	}
	if intent.Plan.Format != installplan.Format || intent.Plan.Action != selected.Action || intent.Plan.Scope != selected.Scope || intent.Plan.Mode != selected.Mode || intent.Plan.PackageVersion != selected.Version || intent.Plan.ProjectPath != selected.Root {
		return errors.New("machine recovery intent and capability plan disagree")
	}
	return nil
}

func (intent machineIntent) originalOptions(current installplan.Options) (installplan.Options, error) {
	if err := intent.matchRequest(current); err != nil {
		return installplan.Options{}, err
	}
	current.Now = intent.Request.Now
	return current, nil
}
