//go:build !darwin && !linux

package nativeinstall

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/safeio"
	"os"
)

func emptyDirectory(*os.Root) error {
	return errors.New("POSIX empty-home activation is unavailable on this platform")
}
func emptyHomeRecordName(string) string { return "" }
func activateSelectedEmptyHome(context.Context, *safeio.Store, string, string, string, *os.Root, *os.Root, Bundle, func(string) error) (StoreOutcome, error) {
	return StoreOutcome{}, errors.New("POSIX empty-home activation is unavailable on this platform")
}
