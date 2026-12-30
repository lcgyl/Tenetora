//go:build windows

package nativeinstall

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// These snapshots belong to the native transaction owner's original selected
// journal. Parsing one supplies no authority to adopt an unrelated home.
type windowsCurrentStoreState struct {
	beforeCheckpoint  func(string)                          // Same-package cancellation seam; nil in production.
	recordUnconfirmed bool                                  // Never serialized; same-process failed-save recovery fence.
	Descriptor        *safeio.PublicationProof              `json:"descriptor"`
	Receipt           *safeio.PublicationProof              `json:"receipt"`
	RootID            string                                `json:"root_id"`
	Origin            *WindowsCurrentOriginReference        `json:"origin,omitempty"`
	OriginIssued      *WindowsCurrentOriginCheckpoint       `json:"origin_issued,omitempty"`
	Current           *safeio.SymlinkProof                  `json:"current"`
	Bin               *safeio.SymlinkProof                  `json:"bin"`
	Source            *safeio.SymlinkProof                  `json:"source"`
	History           []safeio.SymlinkProof                 `json:"history"`
	Releases          []safeio.WindowsImmutableReleaseProof `json:"releases"`
	Pending           *windowsCurrentStoreOperation         `json:"pending"`
	Cleanup           *windowsCurrentCleanupRecordState     `json:"cleanup,omitempty"`
}
type windowsCurrentStoreOperation struct {
	Source           StoreCurrent                              `json:"source"`
	Stage            *safeio.WindowsImmutableReleaseStageProof `json:"stage,omitempty"`
	CurrentStage     *safeio.WindowsCurrentJunctionStageProof  `json:"current_stage,omitempty"`
	BinStage         *safeio.WindowsCurrentJunctionStageProof  `json:"bin_stage,omitempty"`
	SourceAliasStage *safeio.WindowsCurrentJunctionStageProof  `json:"source_alias_stage,omitempty"`
	Version          *safeio.WindowsImmutableReleaseProof      `json:"version"`
	Current          *safeio.SymlinkProof                      `json:"current"`
	Bin              *safeio.SymlinkProof                      `json:"bin"`
	SourceAlias      *safeio.SymlinkProof                      `json:"source_alias"`
	Phase            string                                    `json:"phase"`
}
type windowsCurrentStoreSave func(string) (safeio.ControlJournalOutcome, error)

// applyWindowsCurrentStore is called only while the enclosing transaction owns
// its original exclusion and has checked the complete home inventory. save must
// append this same state to that retained original journal, never a new path.
// The complete immutable version precedes current; stable aliases do not move.
func applyWindowsCurrentStore(ctx context.Context, s *safeio.Store, b Bundle, state *windowsCurrentStoreState, save windowsCurrentStoreSave, beforeActivate func() error) (out StoreOutcome, returned error) {
	out.SourceVerified = true
	out.Phase = "current-store-preflight"
	out.RecoveryPath = StoreStatePath
	defer func() {
		if returned != nil {
			out.Durable = false
			out.RecoveryRequired = out.RecoveryRequired || out.TargetWrites
			returned = storeFailure(out, returned)
		}
	}()
	if state == nil || save == nil || state.RootID == "" {
		return out, safeio.ErrChanged
	}
	if state.Cleanup != nil && !state.Cleanup.Complete {
		out.RecoveryRequired, out.Phase, out.RecoveryPath = true, "cleanup-pending", windowsCurrentCleanupPath
		return out, errWindowsCurrentCleanupPending
	}
	out.RecoveryRequired = state.Pending != nil || state.recordUnconfirmed
	root, err := s.SelectMetadata(ctx, ".", safeio.MetadataOwnedDirectory)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, root.Close()) }()
	facts, err := root.Facts()
	if err != nil || facts.NativeID != state.RootID {
		return out, errors.Join(safeio.ErrChanged, err)
	}
	checkpoint := func(phase string) (safeio.ControlJournalOutcome, error) {
		state.recordUnconfirmed = true
		if state.beforeCheckpoint != nil {
			state.beforeCheckpoint(phase)
		}
		out.Phase = phase
		if state.Pending != nil {
			state.Pending.Phase = phase
		}
		if err := root.CheckDirectory(ctx, s, "."); err != nil {
			return safeio.ControlJournalOutcome{}, err
		}
		result, err := save(phase)
		state.recordUnconfirmed = !result.Appended || !result.Durable
		out.TargetWrites = out.TargetWrites || result.Appended || result.RecoveryRequired
		out.RecoveryRequired = out.RecoveryRequired || result.RecoveryRequired
		if err != nil {
			return result, err
		}
		if !result.Appended || !result.Durable {
			return result, safeio.ErrChanged
		}
		return result, root.CheckDirectory(ctx, s, ".")
	}
	// All previously committed versions must still be their original complete
	// creations; a matching manifest alone cannot add an orphan to this cohort.
	var known *safeio.WindowsImmutableReleaseProof
	for index := range state.Releases {
		proof := &state.Releases[index]
		old, err := readStoredRelease(ctx, s, proof.ReleaseID)
		if err != nil {
			return out, err
		}
		if err := s.CheckWindowsImmutableRelease(ctx, windowsCurrentImage(old), *proof); err != nil {
			return out, err
		}
		if old.Manifest.Version == b.Manifest.Version && old.ManifestSHA256 != b.ManifestSHA256 {
			return out, errors.New("native version already contains a different original source")
		}
		if proof.ReleaseID == releaseID(b) {
			known = proof
		}
	}
	for _, alias := range []*safeio.SymlinkProof{state.Bin, state.Source} {
		if alias != nil {
			if err := s.CheckSymlinkFile(ctx, *alias, alias.Path); err != nil {
				return out, err
			}
		}
	}
	confirmedTerminal := false
	if state.Pending == nil && state.recordUnconfirmed {
		if state.Current == nil || state.Bin == nil || state.Source == nil {
			return out, safeio.ErrChanged
		}
		if err := s.CheckSymlink(ctx, *state.Current); err != nil {
			return out, err
		}
		for _, alias := range []*safeio.SymlinkProof{state.Bin, state.Source} {
			if err := s.CheckWindowsRuntimeAlias(ctx, *alias, *state.Current); err != nil {
				return out, err
			}
		}
		_, err := checkpoint("settled-confirmation")
		if err != nil {
			if state.Current.TargetRoot == "releases/"+releaseID(b) {
				out.Published = true
				// The previous terminal already appended; a failed confirmation
				// cannot erase that known effective commit.
				out.Committed = true
				out.ReleasePublished = true
			}
			return out, err
		}
		confirmedTerminal = true
	}
	if state.Pending == nil {
		if state.Current != nil {
			if err := s.CheckSymlink(ctx, *state.Current); err != nil {
				return out, err
			}
			if state.Current.TargetRoot == "releases/"+releaseID(b) {
				if known == nil || state.Bin == nil || state.Source == nil {
					return out, safeio.ErrChanged
				}
				for _, alias := range []*safeio.SymlinkProof{state.Bin, state.Source} {
					if err := s.CheckWindowsRuntimeAlias(ctx, *alias, *state.Current); err != nil {
						return out, err
					}
				}
				out.ReleasePublished = true
				out.Published = true
				out.Committed = true
				out.Durable = confirmedTerminal
				out.RecoveryRequired = false
				out.Phase = "already-current-no-barriers"
				if confirmedTerminal {
					out.Phase = "terminal-confirmed"
				}
				out.RecoveryPath = ""
				return out, nil
			}
		}
		if len(state.Releases) >= StoreReleaseLimit || len(state.History) >= StoreReleaseLimit {
			return out, errors.New("native original version or pointer proof capacity reached")
		}
		state.Pending = &windowsCurrentStoreOperation{Source: StoreCurrent{StoreCurrentFormat, releaseID(b), b.ManifestSHA256}}
		if _, err := checkpoint("prepared"); err != nil {
			return out, err
		}
	}
	if state.recordUnconfirmed {
		if _, err := checkpoint("resume-unsealed-checkpoint"); err != nil {
			return out, err
		}
	}
	operation := state.Pending
	if operation.Source != (StoreCurrent{StoreCurrentFormat, releaseID(b), b.ManifestSHA256}) {
		return out, errors.New("pending current transaction requires its original explicit bundle")
	}
	image := windowsCurrentImage(b)
	if operation.Stage != nil && operation.Version != nil {
		return out, safeio.ErrChanged
	}
	if operation.Version == nil && known != nil {
		copy := *known
		operation.Version = &copy
		if _, err := checkpoint("known-version"); err != nil {
			return out, err
		}
	}
	if operation.Version == nil {
		proof, native, err := s.PublishWindowsImmutableReleaseStaged(ctx, image, operation.Stage, func(p safeio.WindowsImmutableReleaseStageProof) error {
			operation.Stage = &p
			_, err := checkpoint("version-staged")
			return err
		})
		out.TargetWrites = out.TargetWrites || native.TargetWrites || native.MaybeCreated
		out.ReleasePublished = native.ReleasePublished
		if err != nil {
			return out, err
		}
		operation.Version = &proof
		operation.Stage = nil
		if _, err := checkpoint("version-checkpoint"); err != nil {
			return out, err
		}
	} else if len(operation.Version.Nodes) != 4 {
		proof, native, err := s.PublishWindowsImmutableRelease(ctx, image, operation.Version, func(p safeio.WindowsImmutableReleaseProof) error {
			operation.Version = &p
			_, err := checkpoint("version-checkpoint")
			return err
		})
		out.TargetWrites = out.TargetWrites || native.TargetWrites || native.MaybeCreated
		out.ReleasePublished = native.ReleasePublished

		if err != nil {
			return out, err
		}
		operation.Version = &proof
	}
	if err := s.CheckWindowsImmutableRelease(ctx, image, *operation.Version); err != nil {
		return out, err
	}
	out.ReleasePublished = true
	if operation.Current == nil {
		if beforeActivate != nil {
			if err := beforeActivate(); err != nil {
				return out, err
			}
		}
		proof, err := s.PrepareWindowsCurrentJunctionStaged(ctx, "releases/"+releaseID(b), state.RootID, operation.Version.Nodes[0].ID, state.Current, operation.CurrentStage, func(p safeio.WindowsCurrentJunctionStageProof) error {
			operation.CurrentStage = &p
			_, err := checkpoint("current-staged")
			return err
		})

		out.TargetWrites = out.TargetWrites || proof.Format != ""
		if err != nil {
			var applied interface{ NamespaceApplied() bool }
			var creation interface{ TargetWritesUncertain() bool }
			out.TargetWrites = out.TargetWrites || errors.As(err, &applied) && applied.NamespaceApplied() || errors.As(err, &creation) && creation.TargetWritesUncertain()
			if operation.Current != nil && s.CheckSymlink(context.Background(), *operation.Current) == nil {
				out.Published = true
			}
			return out, err
		}
		operation.Current = &proof
		operation.CurrentStage = nil
		if _, err := checkpoint("current-prepared"); err != nil {
			return out, err
		}
		changed, err := s.ResumeWindowsDirectoryJunction(ctx, proof, state.Current)
		out.TargetWrites = out.TargetWrites || changed
		if err != nil {
			return out, err
		}
	} else {
		changed, err := s.ResumeWindowsDirectoryJunction(ctx, *operation.Current, state.Current)
		out.TargetWrites = out.TargetWrites || changed
		if err != nil {
			if s.CheckSymlink(context.Background(), *operation.Current) == nil {
				out.Published = true
			}
			return out, err
		}
	}
	out.Published = true
	if _, err := checkpoint("current-active"); err != nil {
		return out, err
	}
	for _, item := range []struct {
		name     string
		active   **safeio.SymlinkProof
		prepared **safeio.SymlinkProof
		staged   **safeio.WindowsCurrentJunctionStageProof
	}{{"source", &state.Source, &operation.SourceAlias, &operation.SourceAliasStage}, {"bin", &state.Bin, &operation.Bin, &operation.BinStage}} {
		if *item.active != nil {
			if *item.staged != nil {
				return out, safeio.ErrChanged
			}
			if err := s.CheckWindowsRuntimeAlias(ctx, **item.active, *operation.Current); err != nil {
				return out, err
			}
			continue
		}
		if *item.prepared == nil {
			proof, err := s.PrepareWindowsRuntimeAliasStaged(ctx, item.name, *operation.Current, *item.staged, func(p safeio.WindowsCurrentJunctionStageProof) error {
				*item.staged = &p
				_, err := checkpoint(item.name + "-staged")
				return err
			})

			out.TargetWrites = out.TargetWrites || proof.Format != ""
			var creation interface{ TargetWritesUncertain() bool }
			out.TargetWrites = out.TargetWrites || errors.As(err, &creation) && creation.TargetWritesUncertain()
			if err != nil {
				return out, err
			}
			*item.prepared = &proof
			*item.staged = nil
			if _, err := checkpoint(item.name + "-prepared"); err != nil {
				return out, err
			}
		}
		if err := s.ResumeWindowsRuntimeAlias(ctx, **item.prepared, *operation.Current); err != nil {
			return out, err
		}
		if err := s.CheckWindowsRuntimeAlias(ctx, **item.prepared, *operation.Current); err != nil {
			return out, err
		}
		*item.active = *item.prepared
		if _, err := checkpoint(item.name + "-active"); err != nil {
			return out, err
		}
	}
	if err := s.CheckWindowsImmutableRelease(ctx, image, *operation.Version); err != nil {
		return out, err
	}
	if err := s.CheckSymlink(ctx, *operation.Current); err != nil {
		return out, err
	}
	prior := *state
	if known == nil {
		state.Releases = append(append([]safeio.WindowsImmutableReleaseProof(nil), state.Releases...), *operation.Version)
	}
	state.Current = operation.Current
	state.History = append(append([]safeio.SymlinkProof(nil), state.History...), *operation.Current)
	state.Pending = nil
	terminal, err := checkpoint("settled")
	out.Committed = terminal.Appended
	if err != nil {
		if !terminal.Appended {
			unconfirmed := state.recordUnconfirmed
			*state = prior
			state.recordUnconfirmed = unconfirmed
		}
		return out, err
	}
	out.Durable = terminal.Durable
	out.RecoveryRequired = false
	out.RecoveryPath = ""
	out.Phase = "complete"
	return out, nil
}
func windowsCurrentImage(b Bundle) safeio.WindowsReleaseStoreImage {
	return safeio.WindowsReleaseStoreImage{ReleaseID: releaseID(b), ManifestSHA256: b.ManifestSHA256, Binary: b.Binary, Manifest: b.ManifestBytes}
}
