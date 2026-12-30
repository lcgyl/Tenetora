package app

import (
	"context"
	"errors"
	"io/fs"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/updatehint"
)

type homeHint = updatehint.Hint
type homeHintPayload = updatehint.Payload

func readHomeHint(store *safeio.Store, current string) homeHint {
	return readHomeHintAt(store, current, time.Now())
}
func readHomeHintAt(store *safeio.Store, current string, now time.Time) homeHint {
	hint, _ := updatehint.ReadAt(context.Background(), store, current, now)
	return hint
}

func isMissingHomeFile(err error) bool { return errors.Is(err, fs.ErrNotExist) }
