package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

// The bootstrap has verified its controller. The original installer still
// executes from the exact bundle selected by the fresh transaction journal.
func resumeOnlineFreshInstall(ctx context.Context, options installplan.Options, request upgradeSourceOptions, resume *installmachine.UpgradeResume, lang string, configurePath bool, shell string) (result installmachine.Result, returned error) {
	result = installmachine.Result{Format: installmachine.Format, Action: "install", Status: "BLOCKED", RecoveryRequired: true, Units: []installmachine.UnitOutcome{}}
	root, err := installregistry.NormalizePath(options.Root, options.Homes.UserHome)
	if err != nil {
		return result, err
	}
	// Resolve the caller-relative path before making it the child's cwd.
	options.Root = root
	if err := resume.CheckRequest(options, configurePath, shell); err != nil {
		return result, err
	}
	identity := resume.Identity
	current := installownership.Identity{Version: identity.BeforeVersion, ManifestSHA256: identity.BeforeManifest}
	selected, _, err := acquireUpgradeCheckSource(ctx, request, current, resume, false)
	if err != nil {
		return result, fmt.Errorf("pending installation requires release %s: %w", identity.TargetVersion, err)
	}
	defer func() {
		if err := selected.Close(); err != nil {
			returned = errors.Join(returned, err)
			result.RecoveryRequired = true
			if result.Committed {
				result.Status = "PARTIAL"
			}
		}
	}()
	bundle, ok := selected.(interface {
		RunImage(context.Context, func(string) (bool, error)) error
		BinarySHA256() string
	})
	if !ok || selected.SourceSHA256() != identity.TargetSourceSHA || bundle.BinarySHA256() != identity.TargetBinary {
		return result, errors.New("the downloaded release differs from the pending installation")
	}
	directory, err := selected.Materialize(ctx)
	if err != nil {
		return result, err
	}
	args := []string{"install", "--source-dir", directory, "--sha256", identity.TargetManifest,
		"--tools", options.Tools, "--mode", options.Mode, "--path", options.Root, "--codex-hooks", options.CodexHooks, "--lang", lang, "--json"}
	if options.Scope != "" {
		args = append(args, "--scope", options.Scope)
	}
	for _, option := range []struct {
		enabled bool
		flag    string
	}{{options.Force, "--force"}, {options.AllowSkillsOnly, "--allow-skills-only"},
		{options.RequireFull, "--require-full"}, {options.PruneShadowed, "--prune-shadowed"},
		{options.AllowTrackedCodexHooks, "--allow-tracked-codex-hooks"}, {configurePath, "--configure-path"}} {
		if option.enabled {
			args = append(args, option.flag)
		}
	}
	if shell != "" {
		args = append(args, "--shell", shell)
	}
	environment := source.RepositoryEnv()
	// Both Go processes are live during recovery. Set the same default soft
	// limit as the upgrade worker, including for an earlier installer image.
	if os.Getenv("GOMEMLIMIT") == "" {
		environment = append(environment, "GOMEMLIMIT=160MiB")
	}
	var reply installmachine.Result
	err = bundle.RunImage(ctx, func(executable string) (bool, error) {
		capture := upgradePlanBuffer{limit: installmachine.MaxUpgradeResultBytes}
		process, err := verification.RunProcess(ctx, options.Root, append([]string{executable}, args...), 10*time.Minute,
			environment, nil, &capture, io.Discard)
		if capture.overflow || strictjson.DecodeBounded(capture.Bytes(), &reply, installmachine.MaxUpgradeResultBytes) != nil ||
			reply.Format != installmachine.Format || reply.Action != "install" {
			return process.ProcessTreeClean, errors.Join(errors.New("original installer did not return a machine result"), err)
		}
		result = reply
		if err != nil || !process.Passed || process.ExitCode != 0 || !process.ProcessTreeClean || machineResultExit(reply, nil) != 0 {
			return process.ProcessTreeClean, errors.Join(errors.New("original installer did not confirm the resumed installation"), err)
		}
		return true, nil
	})
	if err != nil && result.Committed && !result.RecoveryRequired {
		result.Status = "PARTIAL"
		result.RecoveryRequired = true
	}
	return result, err
}
