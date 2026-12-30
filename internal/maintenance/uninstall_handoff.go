package maintenance

import (
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
)

var ErrUninstallHandoff = errors.New("uninstall continuation is ready; the original process must exit")

// Only the continuation signal may be hidden from ordinary failure feedback.
// A joined owner/lease/source Close error remains a real failure even while
// the original process continuation exists and may finish independently.
func UninstallHandoffReady(err error) bool { return uninstallHandoffOnly(err, 0) }

func uninstallHandoffOnly(err error, depth int) bool {
	if err == ErrUninstallHandoff {
		return true
	}
	if err == nil || depth >= 32 {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		children := joined.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !uninstallHandoffOnly(child, depth+1) {
				return false
			}
		}
		return true
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return uninstallHandoffOnly(wrapped.Unwrap(), depth+1)
	}
	return false
}

type UninstallHandoffRef struct {
	Format    string                   `json:"format"`
	Home      string                   `json:"home"`
	Directory string                   `json:"directory"`
	Stream    safeio.ControlJournalRef `json:"stream"`
}

type UninstallHandoffResult struct {
	Owner   UninstallHandoffRef          `json:"owner"`
	Process safeio.WindowsUninstallStart `json:"process"`
}

type uninstallHandoffHooks struct {
	beforeControlWrite func(context.Context, *safeio.Store, string, *safeio.InputVersion) error
	publication        func(context.Context, *safeio.Store, string, safeio.PublicationProof) error
	beforeRetire       func(context.Context, *safeio.Store, uninstallJournal, *runtimeUninstall, UninstallOptions, *UninstallResult) error
}

func beforeUninstallControlWrite(ctx context.Context, store *safeio.Store, name string, input *safeio.InputVersion) error {
	hooks, _ := ctx.Value(uninstallHandoffKey{}).(uninstallHandoffHooks)
	if hooks.beforeControlWrite != nil {
		return hooks.beforeControlWrite(ctx, store, name, input)
	}
	return nil
}

type uninstallHandoffKey struct{}
type uninstallCleanupKey struct{}

func uninstallPublicationAuthorizers(ctx context.Context, store *safeio.Store, name string) []func(safeio.PublicationProof) error {
	hooks, _ := ctx.Value(uninstallHandoffKey{}).(uninstallHandoffHooks)
	if hooks.publication == nil {
		return nil
	}
	return []func(safeio.PublicationProof) error{func(p safeio.PublicationProof) error { return hooks.publication(ctx, store, name, p) }}
}
func beforeUninstallRetirement(ctx context.Context, store *safeio.Store, journal uninstallJournal, record *runtimeUninstall, opts UninstallOptions, result *UninstallResult) error {
	hooks, _ := ctx.Value(uninstallHandoffKey{}).(uninstallHandoffHooks)
	if hooks.beforeRetire != nil {
		return hooks.beforeRetire(ctx, store, journal, record, opts, result)
	}
	if record.Worker != nil {
		return errors.New("uninstall has an original process continuation; use its verified recovery entry")
	}
	return nil
}
