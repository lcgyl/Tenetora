package environmentstatus

import (
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/nativeinstall"
)

// Keep the original active selection through every dependent tool projection.
// An observation is a diagnostic fact, never recovery or mutation authority.
type runtimeStoreSelection struct {
	applicable bool
	selected   *nativeinstall.StoreSelection
}

func storeFailureObservation(err error) nativeinstall.StoreObservation {
	out := nativeinstall.StoreObservation{Format: nativeinstall.StoreObservationFormat, State: "unknown", StoreStatePath: nativeinstall.StoreStatePath}
	if errors.Is(err, nativeinstall.ErrStorePending) {
		out.State = "pending"
		out.RecoveryPath = nativeinstall.StoreTransactionPath
	}
	return out
}

func selectRuntimeStore(ctx context.Context, home string, out *Runtime) (runtimeStoreSelection, error) {
	selected, err := nativeinstall.SelectStore(ctx, home)
	if errors.Is(err, nativeinstall.ErrNotStore) {
		return runtimeStoreSelection{}, nil
	}
	retained := runtimeStoreSelection{applicable: true, selected: selected}
	observation := storeFailureObservation(err)
	if err == nil {
		observation, err = selected.Observation(ctx)
	}
	if err != nil {
		observation = storeFailureObservation(err)
	}
	*out = Runtime{Status: "unverified", HostIntegrations: "not-inferred", Store: &observation}
	if observation.State == "pending" {
		out.Status = "recovery-required"
	} else if err == nil && observation.State == "terminal" && observation.SourceVerified {
		out.Status = "verified"
		out.Version = observation.Version
		out.ManifestSHA256 = observation.ManifestSHA256
		out.SourceSHA256 = selected.Bundle.Manifest.SourceSHA256
	}
	var finalizer *nativeinstall.StoreSelectionFinalizerError
	if errors.As(err, &finalizer) {
		return retained, err
	}
	return retained, nil
}

func (s *runtimeStoreSelection) close() error {
	if s.selected == nil {
		return nil
	}
	selected := s.selected
	s.selected = nil
	return selected.Close()
}

func (s *runtimeStoreSelection) finish(ctx context.Context, out *Runtime) error {
	observation, observationErr := s.selected.Observation(ctx)
	return finishRuntimeStore(out, observation, observationErr, s.close())
}

func finishRuntimeStore(out *Runtime, observation nativeinstall.StoreObservation, observationErr, closeErr error) error {
	err := errors.Join(observationErr, closeErr)
	if err != nil {
		// A stale selection or failed finalizer cannot leave an earlier verified
		// runtime or committed observation in the returned partial report.
		observation = storeFailureObservation(nil)
		if closeErr == nil {
			observation = storeFailureObservation(observationErr)
		}
		*out = Runtime{Status: "unverified", HostIntegrations: "not-inferred", Store: &observation}
		if observation.State == "pending" {
			out.Status = "recovery-required"
		}
		return err
	}
	out.Store = &observation
	return nil
}

func assessRuntimeStore(report *Report) {
	if report.Runtime.Store == nil || report.Runtime.Store.State == "terminal" {
		return
	}
	if report.Runtime.Store.State == "pending" {
		addFinding(report, "native-store-recovery-required", "blocking", "all", "global", "The native release store has a pending transaction; repeat the same explicit setup source to recover it.", []string{"store=pending", "recovery-path=" + report.Runtime.Store.RecoveryPath}, true)
		return
	}
	addFinding(report, "native-store-unverified", "blocking", "all", "global", "The native release store could not be verified; inspect its retained source and control records before changing it.", []string{"store=unknown"}, true)
}
