package installunit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
)

// Execute is called only for an explicit original install/apply invocation.
// This writer applies only the platform's intrinsic lifecycle skills scope;
// native registration, runtime hooks and trust remain separate installers.
func Execute(ctx context.Context, options Options) (result Result, returned error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	defer func() {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			result.Status = "RECOVERY_REQUIRED"
			result.RecoveryRequired = true
			returned = errors.Join(returned, err)
			result.Error = returned.Error()
		}
	}()
	if options.Action == "" {
		options.Action = "install"
	}
	result = Result{Format: Format, Action: options.Action, Status: "BLOCKED", Capability: "SKILLS_ONLY", Tool: options.Tool, Scope: options.Scope, Mode: options.Mode, Root: options.Root, TargetRoot: options.TargetRoot, Postflight: "not-run", RuntimeActivation: "unknown", HostAssociation: "unknown", AuthorizationEligible: false}
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return result, err
	}
	if runtimeAdapter(options.Tool) && options.RuntimeRole != RuntimeSkillsOnlyShadow {
		result.Capability = "ACTIVE_PARTIAL"
	}
	if options.Tool == "cursor" && options.RuntimeRole != RuntimeSkillsOnlyShadow {
		result.Capability, result.ProjectGitExclude = "ACTIVE", "unknown"
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	s, err := selectUnit(ctx, options)
	if err != nil {
		result.Error = err.Error()
		var transferFailure *zcodeTransferSelectionError
		if errors.As(err, &transferFailure) {
			result.OperationCommitted = transferFailure.Facts.OperationCommitted
			result.Durable = transferFailure.Facts.Durable
			result.TransactionID = transferFailure.Facts.TransactionID
			result, err = zcodeTransferRequired(result, err)
		}
		return result, err
	}
	defer func() {
		transferring := s.zcode != nil && s.zcode.transfer != nil
		result, returned = s.finishZcodeTransfer(ctx, result, returned)
		if transferring {
			closeErr := s.closeZcodeResources()
			if closeErr != nil || ctx.Err() != nil {
				result, returned = zcodeTransferRequired(result, errors.Join(returned, closeErr, ctx.Err()))
			}
		} else {
			s.close()
		}
	}()
	defer s.runtimeFeedback(&result)
	defer func() { s.lifecycleFeedback(&result); s.codexProjectFeedback(&result) }()
	return executeSelected(ctx, s, result)
}

// executeSelected reuses the original unit engine while its producer retains
// the selected roots and locks for a surrounding machine operation.
func executeSelected(ctx context.Context, s *selected, result Result) (Result, error) {
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		result.Status = "RECOVERY_REQUIRED"
		result.RecoveryRequired = true
		result.Error = err.Error()
		return result, err
	}
	options := s.options
	s.claudeFeedback(&result)
	s.codexFeedback(&result)
	s.zcodeFeedback(&result)
	s.dshFeedback(&result)
	result.Root, result.TargetRoot, result.Version = s.options.Root, s.options.TargetRoot, s.sourceIdentity().Version
	result.ResourceCount = len(s.resources)
	if options.Tool == "cursor" {
		result.ProjectGitExclude = "not-applicable"
		if options.Scope == "project" {
			result.ProjectGitExclude = cursorGitExclude(s.options.Root)
		}
	}
	previous, err := s.readOperation(ctx)
	if err != nil {
		result.Error = err.Error()
		result.RecoveryRequired = true
		result.Status = "RECOVERY_REQUIRED"
		return result, err
	}
	if previous != nil {
		defer func() { previous.wire.close() }()
	}
	recovery, err := s.recover(ctx, previous)
	if recovery.TransactionID != "" {
		sealed := recovery
		result.Recovery = &sealed
		result.TransactionID = sealed.TransactionID
		result.OperationCommitted, result.Durable = sealed.Committed, sealed.Durable
		result.RecoveryStatus = sealed.Status
	}
	if err != nil {
		result.Error = err.Error()
		result.RecoveryRequired = true
		result.Status = "RECOVERY_REQUIRED"
		return result, err
	}
	if runtime.GOOS == "windows" {
		// The recovered transaction remains in Recovery. Preparation or refusal
		// of this request must not inherit that earlier commit or durability.
		// A matching current request and a newly published operation set their
		// own result facts below after their complete checks have succeeded.
		result.OperationCommitted, result.Durable, result.TransactionID = false, false, ""
	}
	if previous != nil {
		result.ContainersPreserved = true
	}
	if runtimeAdapter(s.options.Tool) && previous != nil && !s.sameRuntimeRole(previous.Proposal.Runtime) {
		// Recovery facts belong to the prior transaction. A rejected desired
		// role cannot inherit that commit or durability as its own outcome.
		result.OperationCommitted, result.Durable, result.TransactionID = false, false, ""
	}
	if err := checkpoint(ctx, s.options, "after-recovery"); err != nil {
		result.Error = err.Error()
		result.Status = "RECOVERY_REQUIRED"
		result.RecoveryRequired = true
		return result, err
	}
	if err := s.validateMaterialized(ctx); err != nil {
		result.Error = err.Error()
		result.Status = "RECOVERY_REQUIRED"
		result.RecoveryRequired = true
		return result, fmt.Errorf("validate selected installation material: %w", err)
	}
	current, raw, err := s.loadCurrent(ctx)
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	if err := s.resumeTransactionMaintenanceIfPresent(ctx, previous, current, raw); err != nil {
		result.Status, result.RecoveryRequired = "RECOVERY_REQUIRED", true
		result.Error = err.Error()
		return result, err
	}
	if s.machinePrepared == nil {
		if err := s.maintainZcodePrefix(ctx); err != nil {
			result.Status, result.RecoveryRequired = "RECOVERY_REQUIRED", true
			result.Error = err.Error()
			return result, err
		}
	}
	if s.options.Action == "update" && len(raw) == 0 && (s.zcode == nil || s.zcode.transfer == nil && s.zcode.profilePeer == nil) && s.codexAdoption == nil {
		result.Error = ErrConflict.Error()
		return result, ErrConflict
	}
	if s.codexAdoption != nil && (len(raw) == 0 || emptyRestoredLifecycle(current)) {
		if err := s.prepareCodexAdoption(ctx); err != nil {
			result.Error = err.Error()
			return result, err
		}
		canonicalRevision := current.Revision
		current = s.codexAdoption.before
		if canonicalRevision > 0 {
			current.Revision = canonicalRevision
		}
	}
	if err := s.prepareRuntimeRole(ctx, current); err != nil {
		result.Error = err.Error()
		return result, err
	}
	if err := s.observeCursor(ctx, current, raw); err != nil {
		result.Error = err.Error()
		return result, err
	}
	if err := s.prepareClaudeNative(ctx, current, raw); err != nil {
		result.Error = err.Error()
		return result, err
	}
	if s.codexCanonicalNative() {
		// Retained recovery has its own outcome. A rejected new native request
		// cannot report the earlier fallback transaction as its own commit.
		result.OperationCommitted, result.Durable = false, false
		result.TransactionID = ""
	}
	if err := s.prepareCodexProject(ctx, current); err != nil {
		result.Error = err.Error()
		return result, err
	}
	if err := s.prepareCodexNative(ctx, current); err != nil {
		result.Error = err.Error()
		return result, err
	}
	if err := s.prepareZcodeNative(ctx, current); err != nil {
		result.Error = err.Error()
		return result, err
	}
	if err := s.observeDSH(ctx, current); err != nil {
		result.Error = err.Error()
		return result, err
	}
	if err := s.observeLifecycleGeneration(current); err != nil {
		result.Error = err.Error()
		return result, err
	}
	if err := s.prepareLifecycleConversions(ctx, current); err != nil {
		result.Error = err.Error()
		return result, err
	}
	result.ResourceCount = len(s.resources)

	if len(raw) > 0 {
		if previous == nil {
			return result, ErrConflict
		}
		if s.zcode == nil || !s.zcode.missingCache {
			if err := s.checkDirectories(ctx, previous, true); err != nil {
				result.Error = err.Error()
				return result, err
			}
		}
		match := current.Source == s.sourceIdentity() && s.sameRuntimeRole(current.Runtime) && len(current.Resources) == len(s.resources)
		for _, resource := range s.resources {
			found := false
			for _, proof := range current.Resources {
				if proof.Path == resource.Path && proof.SHA == resource.SHA256 {
					found = true
				}
			}
			match = match && found
		}
		match = match && sameLifecycleModes(current.Lifecycle, s.lifecycle)
		if s.codex != nil && s.codex.document != nil {
			match = match && bytes.Equal(s.codex.document.raw, s.codex.document.merged)
		}
		if s.zcode != nil {
			match = match && !s.zcode.missingCache
			for _, document := range s.zcode.documents {
				match = match && document.version != nil && bytes.Equal(document.raw, document.merged)
			}
		}
		if match {
			if runtime.GOOS == "windows" {
				if err := s.checkRoots(ctx, true); err != nil {
					return result, err
				}
			}
			if current.CodexProject != nil {
				if err := s.postflightCodexProject(ctx, current); err != nil {
					result.Error = err.Error()
					return result, err
				}
			}
			if current.DSH != nil {
				if err := s.postflightDSH(ctx, current, nil); err != nil {
					result.Error = err.Error()
					return result, err
				}
			}
			if current.Claude != nil {
				if err := s.postflightClaude(ctx, current, nil); err != nil {
					result.Error = err.Error()
					return result, err
				}
			}
			if current.Codex != nil {
				if err := s.postflightCodex(ctx, current, nil); err != nil {
					result.Error = err.Error()
					return result, err
				}
				if err := s.acceptCodexRequestedCapability(); err != nil {
					result.Error = err.Error()
					return result, err
				}
			}
			if current.ZCode != nil {
				if err := s.postflightZcode(ctx, current, nil); err != nil {
					result.Error = err.Error()
					return result, err
				}
			}
			if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
				return result, err
			}
			result.TransactionID = current.TransactionID
			result.Status, result.Current, result.Postflight, result.OperationCommitted, result.Durable = s.successStatus(), len(tenetora.LifecycleSkills()), "pass", true, true
			s.claudeFeedback(&result)
			s.codexFeedback(&result)
			s.zcodeFeedback(&result)
			s.dshFeedback(&result)
			return result, nil
		}
		if runtime.GOOS == "windows" && !windowsOwnedRevisionRequest(s.options) {
			result.Error = ErrUnsupported.Error()
			return result, ErrUnsupported
		}
	}
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return result, err
	}
	o, err := s.begin(ctx, previous, current, raw)
	if o == nil {
		result.Error = err.Error()
		var maintenanceFailure *transactionRetentionError
		if errors.As(err, &maintenanceFailure) {
			result.Status, result.RecoveryRequired = "RECOVERY_REQUIRED", true
		}
		return result, err
	}
	defer func() { o.wire.close() }()
	result.TransactionID = o.ID
	// The prior recovery remains separately reported. A new transaction cannot
	// inherit that earlier transaction's commit or durability facts.
	result.OperationCommitted, result.Durable = false, false
	result.ContainersPreserved = true
	var outCommitted, outDurable bool
	if err == nil {
		out, e := s.apply(ctx, o, current)
		err = e
		outCommitted, outDurable = out.Committed, out.Durable
	}
	if err != nil {
		recoverCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		recovered, recoveryErr := s.recover(recoverCtx, o)
		if recoveryErr != nil && errors.Is(recoveryErr, context.DeadlineExceeded) {
			// A removal callback may have observed its proof just as the
			// compensation budget expired. Preserve only those known facts;
			// target compensation keeps its original ten-second budget.
			journalCtx, journalCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			journalErr := s.preserveObservedJournal(journalCtx, o)
			journalCancel()
			recoveryErr = errors.Join(recoveryErr, journalErr)
		}
		result.OperationCommitted = outCommitted || recovered.Committed
		result.Durable = result.OperationCommitted && (outDurable || recovered.Durable)
		result.Error = errors.Join(err, recoveryErr).Error()
		if recoveryErr != nil {
			result.Status, result.RecoveryRequired = "RECOVERY_REQUIRED", true
			return result, errors.Join(err, recoveryErr)
		}
		if recovered.Committed {
			result.Status, result.Postflight, result.Durable = s.successStatus(), "pass", true
			s.claudeFeedback(&result)
			s.codexFeedback(&result)
			s.zcodeFeedback(&result)
			s.dshFeedback(&result)
		} else {
			result.Status, result.RecoveryStatus = "ROLLED_BACK", "rolled-back-files-containers-preserved"
		}
		return result, err
	}
	result.Status, result.Postflight, result.OperationCommitted, result.Durable = s.successStatus(), "pass", true, true
	s.claudeFeedback(&result)
	s.codexFeedback(&result)
	s.zcodeFeedback(&result)
	s.dshFeedback(&result)
	if len(raw) == 0 {
		result.Installed = len(tenetora.LifecycleSkills())
	} else {
		result.Updated = len(tenetora.LifecycleSkills())
	}
	return result, nil
}
