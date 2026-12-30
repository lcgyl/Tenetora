//go:build windows

package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

const freshHandoffChildEnv = "TENETORA_FRESH_HANDOFF_CHILD"

// resumeFreshLocalHandoff performs one explicit continuation from the exact
// verified local bundle after the first fresh publication preserved its stage.
// The child reuses the machine journal's FreshPublication proof; it never
// creates a new stage or selects by prefix. A child failure leaves that proof
// available for the ordinary explicit recovery command and is never launched
// again by this path.
func resumeFreshLocalHandoff(ctx context.Context, options installplan.Options, directory, manifest string, maintainPATH bool, shell, lang string, prior installmachine.Result, priorErr error) (result installmachine.Result, returned error) {
	if os.Getenv(freshHandoffChildEnv) == "1" || prior.Activation == nil {
		return prior, priorErr
	}
	result = prior
	bundle, err := nativeinstall.Verify(directory, manifest)
	if err != nil {
		return result, errors.Join(priorErr, fmt.Errorf("fresh handoff source revalidation: %w", err))
	}
	image, err := safeio.NewPrivateTemp(ctx, "tenetora-fresh-handoff-")
	if err != nil {
		return prior, errors.Join(priorErr, err)
	}
	canClean := true
	defer func() {
		var cleanupErr error
		if canClean {
			cleanupErr = image.Cleanup(context.WithoutCancel(ctx))
		} else {
			cleanupErr = image.Close()
		}
		if cleanupErr != nil {
			result.Durable = false
			result.RecoveryRequired = true
			returned = errors.Join(returned, fmt.Errorf("fresh handoff temporary cleanup: %w", cleanupErr))
		}
	}()
	if err := image.Store().PublishModeContext(ctx, "tenetora.exe", bundle.Binary, 0600); err != nil {
		return prior, errors.Join(priorErr, err)
	}
	selected, err := image.Store().SelectInputDigest(ctx, "tenetora.exe", 64*1024*1024, safeio.InputAuthored)
	if err != nil {
		return prior, errors.Join(priorErr, err)
	}
	defer func() {
		if closeErr := selected.Close(); closeErr != nil {
			result.Durable = false
			result.RecoveryRequired = true
			returned = errors.Join(returned, fmt.Errorf("fresh handoff selected input close: %w", closeErr))
		}
	}()
	facts, err := selected.Facts()
	if err != nil || facts.Size != bundle.BinaryFile.Size || facts.SHA256 != bundle.BinaryFile.SHA256 {
		return prior, errors.Join(priorErr, safeio.ErrChanged, err)
	}
	if err := errors.Join(image.Check(ctx), selected.Check(ctx, image.Store(), "tenetora.exe")); err != nil {
		canClean = false
		return prior, errors.Join(priorErr, err)
	}
	executable := filepath.Join(image.Path(), "tenetora.exe")
	args := freshHandoffArguments(options, directory, manifest, maintainPATH, shell, lang)
	env := append(source.RepositoryEnv(), freshHandoffChildEnv+"=1")
	if os.Getenv("GOMEMLIMIT") == "" {
		env = append(env, "GOMEMLIMIT=160MiB")
	}
	capture := upgradePlanBuffer{limit: installmachine.MaxUpgradeResultBytes}
	process, runErr := verification.RunProcess(ctx, options.Root, append([]string{executable}, args...), 10*time.Minute, env, nil, &capture, io.Discard)
	canClean = process.ProcessTreeClean
	imageErr := errors.Join(image.Check(ctx), selected.Check(ctx, image.Store(), "tenetora.exe"))
	var child installmachine.Result
	decodeErr := strictjson.DecodeBounded(capture.Bytes(), &child, installmachine.MaxUpgradeResultBytes)
	if decodeErr != nil || child.Format != installmachine.Format || child.Action != "install" {
		return prior, errors.Join(priorErr, fmt.Errorf("fresh handoff child returned no authenticated result: %w", decodeErr), runErr, imageErr)
	}
	if runErr != nil || !process.Passed || !process.ProcessTreeClean || process.ExitCode != 0 {
		child.RecoveryRequired = true
		return child, errors.Join(priorErr, errors.New("fresh handoff child did not return a clean process result"), runErr, imageErr)
	}
	var recoverErr error
	var recovered installmachine.Result
	if child.Activation != nil && child.Activation.StoreOutcome != nil && child.Activation.StoreOutcome.Committed && child.Activation.StoreOutcome.Durable {
		if child.RecoveryRequired || !child.Committed || !child.Durable {
			// The child may have completed native publication but lost the
			// machine-surface continuation while both controllers overlapped.
			// Re-enter the existing pending journal once in this parent; this
			// is recovery of the same operation, never a new source selection.
			recovered, recoverErr = installmachine.Execute(ctx, installmachine.Request{Options: options, Now: options.Now, ExpectedRuntimeManifest: manifest})
			if recoverErr == nil && recovered.Committed && recovered.Durable && !recovered.RecoveryRequired {
				return recovered, nil
			}
		}
		if !child.RecoveryRequired && child.Committed && child.Durable {
			return child, nil
		}
	}
	child.RecoveryRequired = true
	return child, errors.Join(priorErr, errors.New("fresh handoff child did not confirm durable installation"), runErr, imageErr, recoverErr)
}

func freshHandoffArguments(options installplan.Options, directory, manifest string, maintainPATH bool, shell, lang string) []string {
	args := []string{"install", "--source-dir", directory, "--sha256", manifest, "--tools", options.Tools, "--mode", options.Mode, "--path", options.Root, "--lang", lang, "--json"}
	if options.Scope != "" {
		args = append(args, "--scope", options.Scope)
	}
	if options.Force {
		args = append(args, "--force")
	}
	if options.AllowSkillsOnly {
		args = append(args, "--allow-skills-only")
	}
	if options.RequireFull {
		args = append(args, "--require-full")
	}
	if options.PruneShadowed {
		args = append(args, "--prune-shadowed")
	}
	if options.CodexHooks != "" {
		args = append(args, "--codex-hooks", options.CodexHooks)
	}
	if options.AllowTrackedCodexHooks {
		args = append(args, "--allow-tracked-codex-hooks")
	}
	if maintainPATH {
		args = append(args, "--configure-path")
	}
	if shell != "" {
		args = append(args, "--shell", shell)
	}
	return args
}
