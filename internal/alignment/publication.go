package alignment

import (
	"context"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// recoverPublications runs only while a mutator owns the alignment lock. A
// captured public name may be absent, so listing only surviving JSON files is
// not a complete input set. Recovery validates its own bounded private records.
func recoverPublications(ctx context.Context, store *safeio.Store) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// A transfer acceptance is a committed cross-file decision. Validate the
	// Go namespace before any generic publication recovery can project it.
	if kind, err := store.EntryKind(TransferDirectory); err == nil {
		if !kind.IsDir() {
			return errors.New("transfer namespace is not a directory; preserved")
		}
		if err := transferMarker(store); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) || errors.Is(err, safeio.ErrChanged) || errors.Is(err, safeio.ErrFixedPending) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	for _, parent := range []string{Directory, Directory + "/sessions", Directory + "/handoffs", Directory + "/routes", TransferDirectory} {
		if _, err := store.RecoverFixedDirectory(ctx, parent, 256); err != nil {
			return err
		}
	}
	return RecoverTransfersLocked(ctx, store)
}

func publicationCommitted(err error) bool {
	outcome, ok := safeio.FixedOutcomeFromError(err)
	return ok && outcome.Committed
}

// writeLoaded replaces only the exact serialized input that produced the
// business proposal. Callers pass their first load, never a writer-entry read.
// A nil input means a genuinely missing target and requires exclusive publish.
func writeLoaded(ctx context.Context, store *safeio.Store, target string, loaded, content []byte) error {
	if loaded == nil {
		return store.PublishNewContext(ctx, target, content)
	}
	return store.ReplaceIfDigest(ctx, target, rawDigest(loaded), content, 1024*1024)
}
