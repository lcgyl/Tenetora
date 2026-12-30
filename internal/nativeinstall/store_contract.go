package nativeinstall

import (
	"encoding/json"
	"errors"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const ReceiptFormatV3 = "tenetora-native-install-v3"
const StoreActivationPOSIX = "posix-current-v1"
const StoreActivationWindows = "windows-copy-v1"
const StoreActivationWindowsCurrent = "windows-current-v1"
const StoreCurrentFormat = "tenetora-native-current-v1"
const StoreStatePath = "state/go-v1/release-store/store.json"
const StoreTransactionPath = "state/go-v1/release-store/transaction.json"
const StoreLockPath = "state/go-v1/release-store/lock"
const StoreReleaseLimit = 64

// StoreCurrent is an exact bounded source locator. A parsed value confers no
// filesystem ownership; callers verify the complete release and namespace.
type StoreCurrent struct {
	Format         string `json:"format"`
	ReleaseID      string `json:"release_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

func DecodeStoreCurrent(raw []byte) (StoreCurrent, error) {
	var p StoreCurrent
	if err := strictjson.DecodeFields(raw, &p, "format", "release_id", "manifest_sha256"); err != nil {
		return p, err
	}
	if p.Format != StoreCurrentFormat || !validReleaseID(p.ReleaseID, p.ManifestSHA256) {
		return StoreCurrent{}, errors.New("native current pointer identity is invalid")
	}
	return p, nil
}
func EncodeStoreCurrent(p StoreCurrent) ([]byte, error) {
	raw, err := json.Marshal(p)
	if err == nil {
		_, err = DecodeStoreCurrent(raw)
	}
	return raw, err
}

// StoreOutcome deliberately separates publication from confirmed durability.
// A failure can leave a complete release and effective activation while still
// requiring the exact recorded recovery; status text never supplies these facts.
type StoreOutcome struct {
	SourceVerified bool `json:"source_verified"`
	TargetWrites   bool `json:"target_writes"`
	// ReleasePublished means the complete requested immutable image has its final name.
	ReleasePublished bool `json:"release_published"`
	// Published means the requested activation has become publicly effective; it does not imply a completed journal.
	Published bool `json:"published"`
	// Committed means the activation protocol terminal is effective and ordinary recovery will not roll it back.
	Committed bool `json:"committed"`
	// Durable requires confirmed file and supported namespace barriers for the committed activation.
	Durable          bool   `json:"durable"`
	RecoveryRequired bool   `json:"recovery_required"`
	Phase            string `json:"phase"`
	RecoveryPath     string `json:"recovery_path"`
}
type StoreError struct {
	Outcome StoreOutcome
	Cause   error
}

func (e *StoreError) Error() string {
	if e == nil || e.Cause == nil {
		return "native release store failed"
	}
	return "native release store " + e.Outcome.Phase + ": " + e.Cause.Error()
}
func (e *StoreError) Unwrap() error { return e.Cause }
func storeFailure(out StoreOutcome, err error) error {
	if err == nil {
		return nil
	}
	out.RecoveryRequired = out.RecoveryRequired || out.TargetWrites
	if out.RecoveryRequired && out.RecoveryPath == "" {
		if out.Committed {
			out.RecoveryPath = StoreStatePath
		} else {
			out.RecoveryPath = StoreTransactionPath
		}
	}
	return &StoreError{out, err}
}

type receiptV3Wire struct {
	Format          string `json:"format"`
	HomeFingerprint string `json:"home_fingerprint"`
	Activation      string `json:"activation"`
}

func decodeReceiptV3(raw []byte) (Receipt, error) {
	var w receiptV3Wire
	if err := strictjson.DecodeFields(raw, &w, "format", "home_fingerprint", "activation"); err != nil {
		return Receipt{}, err
	}
	if w.Format != ReceiptFormatV3 || !digestPattern.MatchString(w.HomeFingerprint) || (w.Activation != StoreActivationPOSIX && w.Activation != StoreActivationWindows && w.Activation != StoreActivationWindowsCurrent) {
		return Receipt{}, errors.New("native store receipt identity or activation is invalid")
	}
	return Receipt{Format: w.Format, HomeFingerprint: w.HomeFingerprint, Activation: w.Activation}, nil
}
func marshalReceiptV3(r Receipt) ([]byte, error) {
	raw, err := json.Marshal(receiptV3Wire{r.Format, r.HomeFingerprint, r.Activation})
	if err == nil {
		_, err = decodeReceiptV3(raw)
	}
	return raw, err
}
