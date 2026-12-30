package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"runtime/debug"
	"strings"
	"time"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

const upgradePreflightProtocol = "tenetora-go-upgrade-preflight-v1"
const upgradeCoverageLimitation = "upgrade-participant-coverage: "
const upgradeExtendedHooks = "TENETORA_UPGRADE_WORKER_PROJECT_HOOKS"
const upgradeDSHTargets = "TENETORA_UPGRADE_WORKER_DSH_TARGETS"

type upgradePreflightRequest struct {
	Format   string              `json:"format"`
	Resource string              `json:"resource_sha256"`
	Options  installplan.Options `json:"options"`
}

type upgradePreflightReply struct {
	Format   string           `json:"format"`
	Resource string           `json:"resource_sha256"`
	Plan     installplan.Plan `json:"plan"`
}

type upgradePlanBuffer struct {
	bytes.Buffer
	overflow bool
	limit    int
}

func (b *upgradePlanBuffer) Write(body []byte) (int, error) {
	limit := b.limit
	if limit == 0 {
		limit = strictjson.MaxBytes
	}
	if b.overflow || len(body) > limit-b.Len() {
		b.overflow = true
		return len(body), nil
	}
	return b.Buffer.Write(body)
}

func planUpgradeWithTarget(ctx context.Context, a selectedRuntimeInput, o installplan.Options) (installplan.Plan, error) {
	target, ok := a.(interface {
		RunImage(context.Context, func(string) (bool, error)) error
	})
	if !ok {
		return installplan.Plan{}, errors.New("verified upgrade source has no retained executable")
	}
	env := append(source.RepositoryEnv(), upgradeDSHTargets+"=1")
	// The verified child receives its normal host environment through the
	// process boundary. The private request carries only the selected plan.
	o.Environment, o.Discoveries = nil, nil
	request, err := json.Marshal(upgradePreflightRequest{upgradePreflightProtocol, a.ResourceSHA256(), o})
	if err != nil || len(request) > strictjson.MaxBytes {
		return installplan.Plan{}, errors.Join(errors.New("upgrade preflight request exceeds its bound"), err)
	}
	var reply upgradePreflightReply
	err = target.RunImage(ctx, func(executable string) (bool, error) {
		var output upgradePlanBuffer
		process, err := verification.RunProcess(ctx, o.Root, []string{executable, "__upgrade-preflight"},
			2*time.Minute, env, bytes.NewReader(request), &output, io.Discard)
		if err != nil || !process.Passed || process.ExitCode != 0 || !process.ProcessTreeClean {
			return process.ProcessTreeClean, errors.Join(errors.New("verified target preflight did not finish successfully"), err)
		}
		if output.overflow || strictjson.Decode(output.Bytes(), &reply) != nil ||
			reply.Format != upgradePreflightProtocol || reply.Resource != a.ResourceSHA256() ||
			reply.Plan.Format != installplan.Format || reply.Plan.PackageVersion != a.Version() ||
			reply.Plan.Action != o.Action || reply.Plan.Scope != o.Scope || reply.Plan.Mode != o.Mode ||
			!reply.Plan.ReadOnly || !reply.Plan.Existing || !reply.Plan.DryRun || reply.Plan.AuthorizationEligible {
			return true, errors.New("verified target preflight returned an invalid read-only plan")
		}
		return true, nil
	})
	return reply.Plan, err
}

func runUpgradePreflightWorker(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) int {
	raw, err := io.ReadAll(io.LimitReader(stdin, strictjson.MaxBytes+1))
	if err != nil || len(raw) > strictjson.MaxBytes {
		return 2
	}
	var request upgradePreflightRequest
	if strictjson.Decode(raw, &request) != nil || request.Format != upgradePreflightProtocol {
		return 2
	}
	o := request.Options
	if o.Action != "update" || !o.Existing || !o.DryRun || o.Version != buildinfo.Version || o.Environment != nil || len(o.Discoveries) != 0 {
		return 2
	}
	platform, _, err := tenetora.PlatformResource()
	if err != nil || platform != request.Resource {
		return 2
	}
	homes, err := installationHomes()
	if err != nil || !reflect.DeepEqual(homes, o.Homes) {
		return 2
	}
	o.Environment = map[string]string{}
	for _, entry := range source.RepositoryEnv() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			o.Environment[key] = value
		}
	}
	buildPlan := installplan.Build
	expandedDSH := o.Environment[upgradeDSHTargets] == "1"
	if expandedDSH {
		buildPlan = installplan.BuildUpgrade
	}
	plan, err := buildPlan(ctx, o)
	if err != nil {
		fmt.Fprintln(stderr, "target preflight could not assess its selected installation scope")
		return 1
	}
	if !expandedDSH {
		checkLegacyDSHUpgradeCoverage(ctx, o, &plan)
	}
	if plan.Ready {
		if err := installmachine.CheckUpgradePlanCoverage(ctx, o, plan); err != nil {
			plan.Overall, plan.Ready = "BLOCKED", false
			plan.Limitations = append(plan.Limitations, upgradeCoverageLimitation+installmachine.FailureDiagnostic(err))
		}
	}
	if err := json.NewEncoder(stdout).Encode(upgradePreflightReply{upgradePreflightProtocol, platform, plan}); err != nil {
		return 1
	}
	return 0
}

// A v1 controller that does not advertise the DSH set accepts only the
// original check schema and can reserve at most one DSH participant.
func checkLegacyDSHUpgradeCoverage(ctx context.Context, o installplan.Options, plan *installplan.Plan) {
	if !plan.Ready {
		return
	}
	var roots []string
	for _, unit := range plan.Units {
		for _, check := range unit.Checks {
			if check.Tool == "dsh" && check.Scope == "global" {
				roots = append(roots, check.InstallRoot)
			}
		}
	}
	err := installunit.CheckDSHMachineUpgradeTargets(ctx, o.Homes.RuntimeHome, roots)
	if err == nil {
		return
	}
	plan.Overall, plan.Ready = "BLOCKED", false
	if len(roots) == 0 {
		plan.Limitations = append(plan.Limitations, inputguard.RedactOutput(err.Error()))
		return
	}
	for n := range plan.Units {
		unit := &plan.Units[n]
		for c := range unit.Checks {
			check := &unit.Checks[c]
			if check.Tool != "dsh" || check.Scope != "global" {
				continue
			}
			check.Planned, check.DegradedReason = "BLOCKED", "dsh-runtime-upgrade-coverage"
			check.Blocker, check.FallbackAccepted = inputguard.RedactOutput(err.Error()), false
			unit.Overall, unit.Ready = "BLOCKED", false
		}
	}
}

type upgradeApplyRequest struct {
	Format        string                              `json:"format"`
	Options       installplan.Options                 `json:"options"`
	Authorization installmachine.UpgradeAuthorization `json:"authorization"`
	Directory     string                              `json:"directory"`
	Manifest      string                              `json:"manifest_sha256"`
}

func applyVerifiedUpgrade(ctx context.Context, a selectedRuntimeInput, o installplan.Options, plan installplan.Plan, active installownership.Report, maintainPATH bool) (out installmachine.Result, returned error) {
	out = installmachine.Result{Format: installmachine.Format, Action: "upgrade", Status: "BLOCKED", Units: []installmachine.UnitOutcome{}}
	target, ok := a.(interface {
		RunImage(context.Context, func(string) (bool, error)) error
		BinarySHA256() string
	})
	if !ok {
		return out, errors.New("verified upgrade source has no retained executable")
	}
	dir, err := a.Materialize(ctx)
	if err != nil {
		return out, err
	}
	wanted := installmachine.UpgradeIdentity{TargetVersion: a.Version(), TargetManifest: a.ManifestSHA256(),
		TargetSourceSHA: a.SourceSHA256(), TargetBinary: target.BinarySHA256(), MaintainPATH: maintainPATH}
	if maintainPATH {
		wanted.Shell = o.Environment["SHELL"]
	}
	authorization, err := installmachine.ReserveUpgrade(ctx, o, plan, active, wanted)
	if err != nil {
		return out, err
	}
	o.Environment, o.Discoveries = nil, nil
	raw, err := json.Marshal(upgradeApplyRequest{upgradePreflightProtocol, o, authorization, dir, a.ManifestSHA256()})
	if err != nil || len(raw) > strictjson.MaxBytes {
		out.RecoveryRequired = true
		return out, errors.Join(errors.New("upgrade worker request exceeds its bound"), err)
	}
	err = target.RunImage(ctx, func(executable string) (bool, error) {
		capture := upgradePlanBuffer{limit: installmachine.MaxUpgradeResultBytes}
		environment := append(source.RepositoryEnv(), upgradeExtendedHooks+"=1", upgradeDSHTargets+"=1")
		process, err := verification.RunProcess(ctx, o.Root, []string{executable, "__upgrade-apply"},
			10*time.Minute, environment, bytes.NewReader(raw), &capture, io.Discard)
		if capture.overflow || strictjson.DecodeBounded(capture.Bytes(), &out, installmachine.MaxUpgradeResultBytes) != nil || out.Format != installmachine.Format {
			out = installmachine.Result{Format: installmachine.Format, Action: "upgrade", Status: "BLOCKED", RecoveryRequired: true}
			return process.ProcessTreeClean, errors.Join(errors.New("upgrade worker did not return its authenticated result"), err)
		}
		if process.Passed && process.ProcessTreeClean && out.Action == "upgrade" && out.ActivationDeferred &&
			out.RecoveryRequired && !out.Committed && out.Status == "PARTIAL" {
			return true, nil
		}
		if err == nil && confirmedUpgradeCompensation(process, out) {
			return true, errors.New("upgrade failed and the previous installation was verified")
		}
		if err != nil || !process.Passed || process.ExitCode != 0 || !process.ProcessTreeClean ||
			out.Action != "upgrade" || out.Decision != "applied" || !out.Committed || !out.Durable ||
			out.RecoveryRequired || out.Activation == nil {
			out.RecoveryRequired = true
			return process.ProcessTreeClean, errors.Join(errors.New("upgrade worker did not confirm activation and machine completion"), err)
		}
		return true, nil
	})
	if err == nil && out.ActivationDeferred {
		return activatePreparedWindowsUpgrade(ctx, o, authorization, dir, a.ManifestSHA256())
	}
	return out, err
}

func confirmedUpgradeCompensation(process verification.ProcessResult, out installmachine.Result) bool {
	return process.ProcessTreeClean && !process.TimedOut && !process.Cancelled && !process.StartupError &&
		(process.ExitCode == 1 || process.ExitCode == 2) && out.Action == "upgrade" &&
		(out.Status == "PARTIAL" || out.Status == "BLOCKED") && out.OperationID != "" &&
		out.Decision == "compensated" && out.Committed && out.Durable && !out.RecoveryRequired && out.RecoveryPath == "" &&
		!out.Compensation.RecoveryRequired && out.Activation == nil && !out.ActivationDeferred
}

func runUpgradeApplyWorker(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) int {
	raw, err := io.ReadAll(io.LimitReader(stdin, strictjson.MaxBytes+1))
	if err != nil || len(raw) > strictjson.MaxBytes {
		return 2
	}
	var request upgradeApplyRequest
	if strictjson.Decode(raw, &request) != nil || request.Format != upgradePreflightProtocol {
		return 2
	}
	o := request.Options
	if o.Action != "update" || !o.Existing || o.DryRun || o.Version != buildinfo.Version || o.Environment != nil || len(o.Discoveries) != 0 {
		return 2
	}
	homes, err := installationHomes()
	if err != nil || !reflect.DeepEqual(homes, o.Homes) {
		return 2
	}
	o.Environment = map[string]string{}
	for _, entry := range source.RepositoryEnv() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			o.Environment[key] = value
		}
	}
	extendedHooks := o.Environment[upgradeExtendedHooks] == "1"
	// The launcher and its verified worker overlap while the worker checks
	// the old image and publishes the new one. Collect temporary buffers
	// sooner on small machines while respecting an explicit Go memory limit.
	if os.Getenv("GOMEMLIMIT") == "" {
		previousLimit := debug.SetMemoryLimit(160 << 20)
		defer debug.SetMemoryLimit(previousLimit)
	}
	result, err := installmachine.ExecuteUpgrade(ctx, o, request.Authorization, request.Directory, request.Manifest, extendedHooks, o.Environment[upgradeDSHTargets] == "1")
	if !extendedHooks {
		// Existing controllers decode the original result with unknown-field
		// rejection. They can still consume the current project's Hook outcome.
		result.ProjectHooks = nil
	}
	if err != nil && result.Error == "" {
		result.Error = installmachine.FailureDiagnostic(err)
	}
	if err == nil && result.ActivationDeferred {
		if json.NewEncoder(stdout).Encode(result) != nil {
			return 1
		}
		return 0
	}
	return writeMachineResult(result, err, "en", true, stdout, stderr)
}
