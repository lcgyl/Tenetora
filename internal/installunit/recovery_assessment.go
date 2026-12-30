package installunit

import (
	"context"
	"errors"
	"io/fs"
	"os"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// RecoveryAssessment is a read-only observation of one existing unit's recovery
// obligation. Eligible never grants target writes or replaces Execute checks.
type RecoveryAssessment struct {
	Status string `json:"status"`
	// UnitState is a namespace fact, never ownership or write eligibility.
	// Only absent proves there is no selected unit to recover. Missing files
	// inside an observed unit remain present+blocked, including ENOENT.
	UnitState             string `json:"unit_state"`
	Eligible              bool   `json:"eligible"`
	Kind                  string `json:"kind"`
	UnitID                string `json:"unit_id"`
	Tool                  string `json:"tool"`
	Scope                 string `json:"scope"`
	TargetRoot            string `json:"target_root"`
	AuthorizationEligible bool   `json:"authorization_eligible"`
}

// ErrZCodeStandaloneTransfer identifies a generation transfer that requires
// the standalone producer's two-root journal before a machine upgrade.
var ErrZCodeStandaloneTransfer = errors.New("prepare the selected ZCode storage or cache using a standalone update before upgrading")

// AssessZCodeUpgradeRecovery uses the same transfer route as the machine
// participant. A standalone plan continues to use AssessRecovery directly.
func AssessZCodeUpgradeRecovery(ctx context.Context, options Options) (RecoveryAssessment, error) {
	return AssessRecovery(machineSelectionContext(ctx, nil), options)
}

func AssessRecovery(ctx context.Context, options Options) (result RecoveryAssessment, returned error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	defer func() {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			result.Status, result.Eligible = "blocked", false
			returned = errors.Join(returned, err)
		}
	}()
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return result, err
	}
	result = RecoveryAssessment{Status: "none", UnitState: "unverified", Tool: options.Tool, Scope: options.Scope, TargetRoot: options.TargetRoot, AuthorizationEligible: false}
	if err := ctx.Err(); err != nil {
		result.Status = "blocked"
		return result, err
	}
	s, err := selectRecoveryAssessmentUnit(ctx, options)
	var missing *assessmentTargetAbsent
	if errors.As(err, &missing) {
		result.UnitState = "absent"
		if missing.prefixMaintenance {
			result.TargetRoot = missing.target
			result = assessedRequired(result, "zcode-prefix-maintenance")
		}
		return result, nil
	}
	if err != nil {
		result.Status = "blocked"
		if errors.Is(err, ErrUnsupported) {
			result.Status = "unsupported"
		}
		return result, err
	}
	defer s.close()
	defer func() {
		if returned == nil && s.zcode != nil && s.zcode.transfer != nil && s.zcode.transfer.persisted {
			if result.UnitState != "present" {
				result.Status, result.Eligible = "blocked", false
				returned = ErrRecovery
				return
			}
			result.Status, result.Eligible, result.Kind = "required", true, "zcode-cache-transfer"
		}
	}()
	defer func() {
		if returned == nil {
			if err := s.checkRoots(ctx, true); err != nil {
				result.Status, result.Eligible, result.Kind = "blocked", false, ""
				result.UnitState = "unverified"
				returned = err
			}
			if returned == nil && result.UnitState == "absent" {
				if _, err := s.home.EntryKind(s.unitDir); !recoveryInputMissing(err) {
					result.Status, result.UnitState = "blocked", "unverified"
					returned = errors.Join(ErrRecovery, err)
				}
			}
			if returned == nil && result.Kind == "empty-prejournal" {
				empty, err := s.emptyPreparedUnit(ctx)
				if err != nil || !empty {
					result.Status, result.Kind = "blocked", ""
					returned = errors.Join(ErrRecovery, err)
				}
			}
			// Principal maintenance precedes the next unit's first journal. An
			// empty/absent next unit cannot erase that independent obligation.
			if returned == nil && result.Status == "none" && (result.Kind == "empty-prejournal" || result.UnitState == "absent") {
				pending, err := s.assessZcodePrefixMaintenance(ctx)
				if err != nil {
					result.Status, result.Eligible, result.Kind = "blocked", false, ""
					returned = err
				} else if pending {
					result = assessedRequired(result, "zcode-prefix-maintenance")
				}
			}
		}
	}()
	result.UnitID, result.TargetRoot = s.binding.UnitID, s.options.TargetRoot
	if _, err := s.home.EntryKind(s.unitDir); recoveryInputMissing(err) {
		result.UnitState = "absent"
		return result, nil
	} else if err != nil {
		result.Status = "blocked"
		return result, err
	}
	result.UnitState = "present"
	if empty, err := s.emptyPreparedUnit(ctx); err != nil {
		result.Status = "blocked"
		return result, err
	} else if empty {
		result.Kind = "empty-prejournal"
		return result, nil
	}
	if err := s.checkSourcePeers(ctx); err != nil {
		result.Status = "blocked"
		return result, err
	}
	c, err := s.selectController(ctx)
	if err != nil {
		result.Status = "blocked"
		return result, err
	}
	defer c.close()
	if err := c.check(ctx, s); err != nil {
		result.Status = "blocked"
		return result, err
	}
	if _, err := s.home.EntryKind(s.operationPath); errors.Is(err, safeio.ErrFixedPending) {
		return assessedRequired(result, "own-controller-pending"), nil
	} else if err != nil {
		result.Status = "blocked"
		return result, err
	}
	op, err := s.readOperationReadonly(ctx)
	if err != nil {
		result.Status = "blocked"
		return result, err
	}
	if op == nil {
		result.Status = "blocked"
		return result, ErrRecovery
	}
	defer func() { op.wire.close() }()
	view, err := s.selectRecovery(ctx, op)
	if err != nil {
		result.Status = "blocked"
		return result, err
	}
	defer view.close()
	if err := view.check(ctx, s); err != nil {
		result.Status = "blocked"
		return result, err
	}
	if view.pending {
		return assessedRequired(result, "own-current-pending"), nil
	}
	maintenance, err := s.assessTransactionMaintenance(ctx, op, view.current, view.currentRaw)
	if err != nil {
		result.Status = "blocked"
		return result, err
	}
	if maintenance {
		return assessedRequired(result, "own-transaction-maintenance"), nil
	}
	prefixMaintenance, err := s.assessZcodePrefixMaintenance(ctx)
	if err != nil {
		result.Status = "blocked"
		return result, err
	}
	if prefixMaintenance {
		return assessedRequired(result, "zcode-prefix-maintenance"), nil
	}
	if view.terminalPresent && view.terminal.Status == "committed" {
		return result, nil
	}
	if view.terminalPresent && view.terminal.Status == "aborted" && op.Status == "rolled-back" {
		if view.current.Revision == 0 {
			i, err := s.decodeIntent(view.intentWire.raw, op.ID)
			if err != nil {
				result.Status = "blocked"
				return result, err
			}
			for _, r := range i.Resources {
				if before, shared := s.sharedBefore(i, r.Path); shared {
					if before != nil {
						if err := s.target.CheckPublication(ctx, *before); err != nil {
							result.Status = "blocked"
							return result, err
						}
						continue
					}
				}
				if _, err := s.target.EntryKind(r.Path); !recoveryInputMissing(err) {
					result.Status = "blocked"
					return result, errors.Join(ErrConflict, err)
				}
			}
		}
		if err := s.checkDirectories(ctx, op, true); err != nil {
			result.Status = "blocked"
			return result, err
		}
		if err := s.checkClaudeAbortedTrees(ctx, op, view.current); err != nil {
			result.Status = "blocked"
			return result, err
		}
		if err := s.checkCodexAbortedTrees(ctx, op, view.current); err != nil {
			result.Status = "blocked"
			return result, err
		}
		if err := s.checkZcodeAbortedTree(ctx, op, view.current); err != nil {
			result.Status = "blocked"
			return result, err
		}
		return assessedRequired(result, "owned-aborted-restart"), nil
	}
	return assessedRequired(result, "unfinished-unit"), nil
}

// This marker is created only after trusted source/root validation and a
// second observation of the missing target. Ordinary ENOENT from source or an
// already selected unit's internal files never supplies absence authority.
type assessmentTargetAbsent struct {
	cause             error
	prefixMaintenance bool
	target            string
}

func (e *assessmentTargetAbsent) Error() string { return e.cause.Error() }
func (e *assessmentTargetAbsent) Unwrap() error { return e.cause }

func (s *selected) assessmentTargetMissing(ctx context.Context, cause error) error {
	verified, err := installownership.Revalidate(ctx, installownership.Options{Home: s.options.Homes.RuntimeHome}, s.source.Snapshot)
	if err != nil {
		return err
	}
	_ = verified.Close()
	prefixMaintenance, err := s.assessMissingTargetZcodePrincipal(ctx)
	if err != nil {
		return err
	}
	canonical, err := installregistry.NormalizePath(s.options.TargetRoot, s.options.Homes.UserHome)
	if err != nil || canonical != s.options.TargetRoot {
		return errors.Join(safeio.ErrChanged, err)
	}
	if _, err := os.Lstat(canonical); !recoveryInputMissing(err) {
		return errors.Join(safeio.ErrChanged, err)
	}
	if _, machine := ctx.Value(machineSelectionKey{}).(machineSelectionKey); machine && s.zcode != nil && !machineZcodeProfileRoute(s.options) {
		transfer, err := s.zcodeCanPrepareMissingTarget(ctx)
		if err != nil {
			return err
		}
		if transfer {
			return ErrZCodeStandaloneTransfer
		}
	}
	return &assessmentTargetAbsent{cause: cause, prefixMaintenance: prefixMaintenance, target: canonical}
}

// The original writer may reuse its private empty preparation containers.
// No transaction/controller is inferred from their mere existence. Once any
// nonempty or unknown entry exists, full phase authentication is mandatory.
func (s *selected) emptyPreparedUnit(ctx context.Context) (bool, error) {
	// A known lifecycle name (including its pending fixed publication) is
	// nonempty. Let the existing controller/phase authenticator inspect it;
	// directory listing would deliberately reject pending before that proof.
	for _, name := range []string{s.operationPath, s.currentPath} {
		if _, err := s.home.EntryKind(name); err == nil || errors.Is(err, safeio.ErrFixedPending) {
			return false, nil
		} else if !recoveryInputMissing(err) {
			return false, err
		}
	}
	unit, err := s.home.SelectMetadata(ctx, s.unitDir, safeio.MetadataPrivateOwned)
	if err != nil {
		return false, err
	}
	defer unit.Close()
	facts, err := unit.Facts()
	if err != nil || !privateFactsMatch(facts, "directory", 0700) {
		return false, errors.Join(ErrConflict, err)
	}
	if err := unit.Check(ctx, s.home, s.unitDir); err != nil {
		return false, err
	}
	entries, err := s.home.ReadDirBounded(ctx, s.unitDir, maxTransactions)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		switch entry.Name() {
		case dshLocatorName:
			if s.dsh == nil {
				return false, nil
			}
			target, err := readDSHLocator(ctx, s.home, s.unitDir, s.binding)
			if err != nil || target != s.options.TargetRoot {
				return false, errors.Join(ErrRecovery, err)
			}
		case "transactions":
			name := s.unitDir + "/transactions"
			tx, err := s.home.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
			if err != nil {
				return false, err
			}
			facts, err := tx.Facts()
			if err != nil || !privateFactsMatch(facts, "directory", 0700) {
				_ = tx.Close()
				return false, ErrConflict
			}
			if err := tx.Check(ctx, s.home, name); err != nil {
				_ = tx.Close()
				return false, err
			}
			children, childErr := s.home.ReadDirBounded(ctx, name, maxTransactions)
			checkErr := tx.Check(ctx, s.home, name)
			_ = tx.Close()
			if err != nil || childErr != nil || checkErr != nil || !privateFactsMatch(facts, "directory", 0700) {
				return false, errors.Join(ErrConflict, err, childErr, checkErr)
			}
			if len(children) != 0 {
				return false, nil
			}
		case ".lock":
			name := s.unitDir + "/.lock"
			meta, err := s.home.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
			if err != nil {
				return false, err
			}
			private, err := meta.Facts()
			if err != nil || !privateFactsMatch(private, "file", 0600) {
				_ = meta.Close()
				return false, ErrConflict
			}
			raw, version, err := s.home.SelectInputFromMetadata(ctx, name, 32, meta)
			if err != nil {
				_ = meta.Close()
				return false, err
			}
			facts, err := version.Facts()
			checkErr := version.Check(ctx, s.home, name)
			metaErr := meta.Check(ctx, s.home, name)
			_ = version.Close()
			_ = meta.Close()
			if err != nil || checkErr != nil || metaErr != nil || len(raw) != 0 || facts.NativeID != private.NativeID {
				return false, errors.Join(ErrConflict, err, checkErr, metaErr)
			}
		default:
			return false, nil
		}
	}
	return true, unit.Check(ctx, s.home, s.unitDir)
}

func assessedRequired(result RecoveryAssessment, kind string) RecoveryAssessment {
	result.Status = "required"
	result.Eligible = true
	result.Kind = kind
	return result
}

func recoveryInputMissing(err error) bool {
	if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	// A selected namespace loss or unfinished publication is not an ordinary
	// unselected absence, even when an error chain also contains ENOENT.
	for _, strong := range []error{safeio.ErrChanged, safeio.ErrFixedPending, safeio.ErrFixedConflict, safeio.ErrFixedBusy, safeio.ErrFixedFinalizerRequired, ErrConflict, ErrRecovery, ErrUnsupported, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, strong) {
			return false
		}
	}
	_, fixed := safeio.FixedOutcomeFromError(err)
	return !fixed
}
