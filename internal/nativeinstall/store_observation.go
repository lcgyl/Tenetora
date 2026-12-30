package nativeinstall

import (
	"context"
	"errors"
)

const StoreObservationFormat = "tenetora-native-store-observation-v1"

var ErrNotStore = errors.New("native installation does not use the v3 release store")

// StoreObservation is a static, read-only observation. Durable is always null:
// reading persisted bytes cannot repeat or attest a prior writer's barriers or
// finalizers. Pending may occur before or after commit, so it leaves Committed
// unknown. Only a fully verified terminal store establishes Committed=true.
type StoreObservation struct {
	Format         string `json:"format"`
	State          string `json:"state"`
	SourceVerified bool   `json:"source_verified"`
	Version        string `json:"version,omitempty"`
	ReleaseID      string `json:"release_id,omitempty"`
	ManifestSHA256 string `json:"manifest_sha256,omitempty"`
	StoreStatePath string `json:"store_state_path"`
	RecoveryPath   string `json:"recovery_path,omitempty"`
	Committed      *bool  `json:"committed"`
	Durable        *bool  `json:"durable"`
}

// ObserveStore never recovers or writes. A pending result accompanies
// ErrStorePending; other failures return State=unknown with their real error.
func ObserveStore(ctx context.Context, home string) (out StoreObservation, returnedErr error) {
	out = StoreObservation{Format: StoreObservationFormat, State: "unknown", StoreStatePath: StoreStatePath}
	selected, err := SelectStore(ctx, home)
	if errors.Is(err, ErrNotStore) {
		out.State = "not-applicable"
		return out, nil
	}
	if errors.Is(err, ErrStorePending) {
		out.State = "pending"
		out.RecoveryPath = StoreTransactionPath
		return out, err
	}
	if err != nil {
		return out, err
	}
	defer func() {
		out, returnedErr = finishStoreObservation(out, returnedErr, selected.Close())
	}()
	return selected.Observation(ctx)
}

// Observation derives facts from this original retained selection and never closes it.
func (s *StoreSelection) Observation(ctx context.Context) (out StoreObservation, returnedErr error) {
	out = StoreObservation{Format: StoreObservationFormat, State: "unknown", StoreStatePath: StoreStatePath}
	if err := s.Check(ctx); err != nil {
		return out, err
	}
	committed := true
	out.State = "terminal"
	out.SourceVerified = true
	out.Version = s.Bundle.Manifest.Version
	out.ReleaseID = s.Receipt.ReleaseID
	out.ManifestSHA256 = s.Receipt.ManifestSHA256
	out.Committed = &committed
	return out, nil
}

// StoreSelectionFinalizerError keeps a cleanup failure distinct from ordinary
// legacy/pending classification. Unwrap intentionally exposes only its actual
// finalizer cause; callers must treat this failed selection as unknown.
type StoreSelectionFinalizerError struct{ Original, Cause error }

func (e *StoreSelectionFinalizerError) Error() string {
	if e.Original != nil {
		return e.Original.Error() + "; native store selection close failed: " + e.Cause.Error()
	}
	return "native store selection close failed: " + e.Cause.Error()
}
func (e *StoreSelectionFinalizerError) Unwrap() error { return e.Cause }

func storeSelectionCloseResult(original, closeErr error) error {
	if closeErr == nil {
		return original
	}
	return &StoreSelectionFinalizerError{Original: original, Cause: closeErr}
}
func finishStoreObservation(out StoreObservation, original, closeErr error) (StoreObservation, error) {
	if closeErr == nil {
		return out, original
	}
	out.State = "unknown"
	out.SourceVerified = false
	out.Committed = nil
	out.Durable = nil
	return out, storeSelectionCloseResult(original, closeErr)
}
