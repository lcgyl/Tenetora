//go:build darwin || linux

package nativeinstall

import "github.com/lcgyl/tenetora/internal/safeio"

// enterInitialStoreConversion changes protocol scope only after an initial v1
// publisher or resumer has actually succeeded. Its known image/publication facts
// remain sticky, but its v1 terminal and barriers cannot certify the v3 store.
// Errors from the initial protocol are returned before entering this function.
func enterInitialStoreConversion(out StoreOutcome, probe func(string) error) (StoreOutcome, error) {
	out.Committed = false
	out.Durable = false
	out.Phase = "fresh-published"
	out.RecoveryPath = ReceiptPath
	if probe != nil {
		if err := probe("fresh-published"); err != nil {
			return out, err
		}
	}
	return out, nil
}

// storeTransactionPublicationFacts consumes the actual first-save result.
// A typed late publication error can establish the recovery record just as a
// successful save does. Its control-file terminal/barriers never certify the
// runtime store, and existence or a matching pathname supplies no authority.
func storeTransactionPublicationFacts(out StoreOutcome, saveErr error) StoreOutcome {
	published := saveErr == nil
	if saveErr != nil {
		facts, ok := safeio.FixedOutcomeFromError(saveErr)
		published = ok && facts.Target == StoreTransactionPath && facts.Published
	}
	if published {
		out.TargetWrites = true
		out.RecoveryRequired = true
		out.RecoveryPath = StoreTransactionPath
	}
	return out
}
