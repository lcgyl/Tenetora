//go:build !windows

package safeio

import (
	"context"
	"io/fs"
	"os"
)

func openSelectedControlJournal(ctx context.Context, parent *os.Root, name string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return parent.OpenFile(name, os.O_RDWR|os.O_APPEND|nonblockingFlag(), 0)
}

func checkSelectedControlJournalMode(_ *os.File, info fs.FileInfo) error {
	if info.Mode().Perm() != 0600 {
		return ErrChanged
	}
	return nil
}
