//go:build windows

package nativeinstall

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"io/fs"
	"path/filepath"
	"strings"
)

const windowsCurrentOriginFormat = "tenetora-windows-current-origin-v1"

type windowsCurrentOrigin struct {
	Format      string            `json:"format"`
	Home        string            `json:"home"`
	Manifest    string            `json:"manifest"`
	Publication *FreshPublication `json:"publication"`
}

func windowsCurrentOriginName(home string) string {
	return ".tenetora-go-current-origin-" + digest([]byte(strings.ToLower(filepath.Clean(home)))) + ".json"
}

// Runtime-only calls supply the same original publication-owner boundary as
// machine installation. The original private sibling record and its native
// lock are retained; this never treats the containing parent as owned data.
func installWindowsCurrentRuntime(ctx context.Context, source, home, expected string, beforeActivate func() error, keepCurrent bool) (Result, error) {
	return installWindowsCurrentRuntimeWithHooks(ctx, source, home, expected, beforeActivate, keepCurrent, nil)
}
func installWindowsCurrentRuntimeWithHooks(ctx context.Context, source, home, expected string, beforeActivate func() error, keepCurrent bool, hooks *windowsStoreInstallHooks) (returned Result, returnedErr error) {
	// Once the receipt is public, its original journal carries the proposal
	// needed to recover a pending parent origin before any generic origin read.
	if current, err := windowsCurrentHome(ctx, home); err != nil {
		return returned, err
	} else if current {
		return installWindowsCurrentExisting(ctx, source, home, expected, beforeActivate, hooks, keepCurrent)
	}
	controlWrites := false
	defer func() {
		if returned.StoreOutcome == nil && controlWrites {
			returned.StoreOutcome = &StoreOutcome{SourceVerified: true, Phase: "bootstrap-control-unconfirmed", RecoveryPath: StoreStatePath}
		}
		if returned.StoreOutcome != nil {
			out := *returned.StoreOutcome
			out.TargetWrites = out.TargetWrites || controlWrites
			if returnedErr != nil {
				out.Durable = false
				out.RecoveryRequired = out.RecoveryRequired || out.TargetWrites
				returnedErr = storeFailure(out, returnedErr)
			}
			returned.StoreOutcome = &out
		}
	}()
	bundle, err := Verify(source, expected)
	if err != nil {
		return returned, err
	}
	returned = result(bundle, "activation-pending")
	returned.StoreOutcome = &StoreOutcome{SourceVerified: true, Phase: "bootstrap-control", RecoveryPath: StoreStatePath}
	absolute, err := installregistry.NormalizePath(home, "")
	if err != nil {
		return returned, err
	}
	if err := installcoord.CheckMaintenance(ctx, absolute); err != nil {
		return returned, err
	}
	parent, err := safeio.Open(filepath.Dir(absolute))
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, parent.Close()) }()
	name := windowsCurrentOriginName(absolute)
	origin := windowsCurrentOrigin{Format: windowsCurrentOriginFormat, Home: digest([]byte(absolute)), Manifest: expected}
	var original *safeio.InputVersion
	var raw []byte
	originalPath := name
	bootstrap, err := lookupWindowsCurrentOrigin(ctx, absolute)
	if err != nil {
		return returned, err
	}
	selectOrigin := func() ([]byte, *safeio.InputVersion, error) {
		if bootstrap != nil {
			originalPath = bootstrap.Reference.After.Anchor
			return parent.SelectPublicationAnchorInput(ctx, bootstrap.Reference.After, strictjson.MaxBytes)
		}
		metadata, err := parent.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
		if err != nil {
			return nil, nil, err
		}
		raw, input, err := parent.SelectInputFromMetadata(ctx, name, strictjson.MaxBytes, metadata)
		return raw, input, errors.Join(err, metadata.Close())
	}
	raw, original, err = selectOrigin()
	if err == nil {
		if err := decodeStoreControl(raw, &origin, map[string]bool{"publication": true}, "format", "home", "manifest", "publication"); err != nil {
			return returned, errors.Join(err, original.Close())
		}
		returned.StoreOutcome.RecoveryRequired = origin.Publication != nil
		if origin.Format != windowsCurrentOriginFormat || origin.Home != digest([]byte(absolute)) || origin.Manifest != expected {
			return returned, errors.Join(safeio.ErrChanged, original.Close())
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		if original != nil {
			err = errors.Join(err, original.Close())
		}
		return returned, err
	}
	defer func() {
		if original != nil {
			returnedErr = errors.Join(returnedErr, original.Close())
		}
	}()
	_, lockBefore := parent.EntryKind(name + ".lock")
	var held *safeio.NativeLock
	if original != nil {
		held, err = parent.LockExistingNative(ctx, name+".lock")
	} else {
		if _, err := parent.EntryKind(filepath.Base(absolute)); !errors.Is(err, fs.ErrNotExist) {
			return returned, errors.Join(safeio.ErrChanged, err)
		}
		// A fresh origin's lock is already a write. Run the caller's repeatable
		// fence before creating it; later publication fences remain required.
		if beforeActivate != nil {
			if err := beforeActivate(); err != nil {
				return returned, err
			}
		}
		if err := ctx.Err(); err != nil {
			return returned, err
		}
		held, err = parent.LockNative(ctx, name+".lock")
	}
	if original == nil && errors.Is(lockBefore, fs.ErrNotExist) {
		if _, after := parent.EntryKind(name + ".lock"); after == nil {
			controlWrites = true
		}
	}
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, held.Close()) }()
	if err := installcoord.CheckMaintenance(ctx, absolute); err != nil {
		return returned, err
	}
	if original != nil {
		if err := original.Check(ctx, parent, originalPath); err != nil {
			return returned, err
		}
	} else if _, err := parent.EntryKind(name); !errors.Is(err, fs.ErrNotExist) {
		return returned, safeio.ErrChanged
	}
	var currentProposal *safeio.PublicationProof
	initialCheckpoint := bootstrap
	var storeLock *safeio.WindowsRetirementFile
	var checkpointObserver func(WindowsCurrentOriginCheckpoint) error
	save := func(publication *FreshPublication, observe windowsOriginObserver) error {
		if err := held.Check(ctx); err != nil {
			return err
		}
		origin.Publication = publication
		next, err := json.Marshal(origin)
		if err != nil {
			return err
		}
		var proposal safeio.PublicationProof
		var reference WindowsCurrentOriginReference
		if observe == nil && checkpointObserver != nil && publication != nil {
			observe = func(ref WindowsCurrentOriginReference) error {
				return checkpointObserver(WindowsCurrentOriginCheckpoint{Reference: ref, Publication: *publication, StoreLock: *storeLock})
			}
		}
		if observe == nil && publication != nil && publication.Journal != nil {
			observe = func(ref WindowsCurrentOriginReference) error {
				checkpoint := WindowsCurrentOriginCheckpoint{Reference: ref, Publication: *publication, StoreLock: *storeLock}
				if ref.Confirmed {
					initialCheckpoint = &checkpoint
					return nil
				}
				if initialCheckpoint != nil || ref.Before.Format == "" {
					return safeio.ErrChanged
				}
				data, err := json.Marshal(windowsOriginBootstrap{Format: windowsOriginBootstrapFormat, Checkpoint: checkpoint})
				if err != nil {
					return err
				}
				if err := parent.PublishModeContext(ctx, windowsOriginBootstrapName(absolute, publication.RootID), data, 0600, nil); err != nil {
					return err
				}
				initialCheckpoint = &checkpoint
				return held.Check(ctx)
			}
		}
		if observe != nil {
			if publication == nil || publication.Skeleton == nil || currentProposal == nil || storeLock == nil {
				return safeio.ErrChanged
			}
			lock, err := held.SelectWindowsFile(ctx)
			if err != nil {
				return err
			}
			reference = WindowsCurrentOriginReference{Format: windowsCurrentOriginReferenceFormat, Parent: parent.Fingerprint(), Home: origin.Home, RootID: publication.RootID, Manifest: origin.Manifest, Lock: lock}
			if currentProposal != nil {
				reference.Before = *currentProposal
			}
		}
		authorize := func(p safeio.PublicationProof) error {
			proposal = p
			if err := held.Check(ctx); err != nil {
				return err
			}
			if observe != nil {
				reference.After = p
				if err := observe(reference); err != nil {
					return safeio.RetainIssuedPublication(p, err)
				}
			}
			if err := held.Check(ctx); err != nil {
				if observe != nil {
					return safeio.RetainIssuedPublication(p, err)
				}
				return err
			}
			return nil
		}
		if original == nil {
			err = parent.PublishModeContext(ctx, name, next, 0600, authorize)
		} else {
			err = parent.ReplaceInput(ctx, name, digest(raw), 0600, original, next, 0600, strictjson.MaxBytes, authorize)
		}
		var creation interface{ TargetWritesUncertain() bool }
		controlWrites = controlWrites || proposal.Format != "" || errors.As(err, &creation) && creation.TargetWritesUncertain()
		if err != nil {
			return err
		}
		selected, version, err := parent.SelectPublicationInput(ctx, proposal, name, strictjson.MaxBytes)
		if err != nil {
			return err
		}
		if digest(selected) != digest(next) {
			return errors.Join(safeio.ErrChanged, version.Close())
		}
		if original != nil {
			if err := original.Close(); err != nil {
				return errors.Join(err, version.Close())
			}
		}
		original = version
		raw = selected
		currentProposal = &proposal
		if observe != nil {
			native, err := parent.SelectWindowsRetirementFile(ctx, name, version)
			if err != nil {
				return err
			}
			reference.Confirmed = true
			reference.Native = &native
			if err := observe(reference); err != nil {
				return err
			}
			if err := parent.CheckWindowsRetirementFile(ctx, native, name, version); err != nil {
				return err
			}
		}
		return held.Check(ctx)
	}
	if original == nil {
		if err := save(nil, nil); err != nil {
			return returned, err
		}
	}
	issue := func(p FreshPublication) error { return save(&p, nil) }
	check := func() error {
		if err := held.Check(ctx); err != nil {
			return err
		}
		if err := original.Check(ctx, parent, originalPath); err != nil {
			return err
		}
		if beforeActivate != nil {
			return beforeActivate()
		}
		return ctx.Err()
	}
	previous := origin.Publication
	freshCtx := context.WithValue(ctx, freshPublisherKey{}, freshPublisher{issue: issue, previous: previous})
	checkReference := func(reference WindowsCurrentOriginReference) error {
		if origin.Publication == nil || currentProposal == nil || reference.After != *currentProposal || !reference.Confirmed || reference.Native == nil {
			return safeio.ErrChanged
		}
		if _, err := validateWindowsCurrentOriginReference(parent, absolute, *origin.Publication, reference); err != nil {
			return err
		}
		return errors.Join(held.CheckWindowsFile(ctx, reference.Lock), parent.CheckPublication(ctx, reference.After), parent.CheckWindowsRetirementFile(ctx, *reference.Native, name, original))
	}
	freshCtx = withWindowsOriginPublisher(freshCtx, windowsOriginPublisher{
		storeLock: func(original safeio.WindowsRetirementFile) error {
			if storeLock != nil || origin.Publication == nil {
				return safeio.ErrChanged
			}
			if err := validateWindowsOriginStoreLock(original, origin.Publication.RootID); err != nil {
				return err
			}
			storeLock = &original
			return nil
		},
		initial: func() *WindowsCurrentOriginCheckpoint { return initialCheckpoint },
		bind: func(prior *WindowsCurrentOriginCheckpoint, observe func(WindowsCurrentOriginCheckpoint) error) (*FreshPublication, error) {
			if observe == nil || checkpointObserver != nil {
				return nil, safeio.ErrChanged
			}
			if prior != nil {
				if _, err := validateWindowsCurrentOriginReference(parent, absolute, prior.Publication, prior.Reference); err != nil {
					return nil, err
				}
				lease := &windowsCurrentOriginLease{parent: parent, held: held, ref: prior.Reference, publication: prior.Publication}
				writes, err := lease.Confirm(ctx, func(ref WindowsCurrentOriginReference) error {
					return observe(WindowsCurrentOriginCheckpoint{Reference: ref, Publication: prior.Publication, StoreLock: prior.StoreLock})
				})
				controlWrites = controlWrites || writes
				if err != nil {
					if lease.input != nil {
						err = errors.Join(err, lease.input.Close())
					}
					return nil, err
				}
				if original != nil {
					if err := original.Close(); err != nil {
						return nil, errors.Join(err, lease.input.Close())
					}
				}
				original, raw = lease.input, lease.raw
				originalPath = name
				origin.Publication = &prior.Publication
				proposal := lease.ref.After
				currentProposal = &proposal
				checkpointObserver = observe
				return &prior.Publication, nil
			}
			checkpointObserver = observe
			return nil, nil
		},
		seal: func(reference WindowsCurrentOriginReference, observe windowsOriginObserver) error {
			return sealWindowsCurrentOrigin(func() error { return checkReference(reference) }, reference, observe)
		},
		check: checkReference,
	})
	returned, returnedErr = installWindowsCurrentFresh(freshCtx, source, absolute, expected, check, hooks, keepCurrent)
	if returnedErr == nil {
		returnedErr = errors.Join(original.Check(ctx, parent, name), held.Check(ctx))
	}
	return returned, returnedErr
}
