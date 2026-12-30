//go:build windows

package installmachine

import (
	"context"
	"errors"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// A read-held application settlement can leave its exact fixed replacement
// pending. Only name discovery in the adjacent reservation/runtime domains
// borrows an authenticated read observation around that original pair. Loading
// journal handles and all request/source checks retain the ordinary context.
func readMachineJournalNames(ctx context.Context, store *safeio.Store, prefix string, qualify func(context.Context, string) error) (_ []string, returned error) {
	list := func(readCtx context.Context) ([]string, error) {
		return store.ReadRootNamesMatching(readCtx, prefix, 10000, prefix+"active.json", ".descriptor.json", ".activation.json")
	}
	applicationPrefix := ""
	for _, domain := range []string{"upgrade-", "runtime-"} {
		if strings.HasPrefix(prefix, domain+".tenetora-go-machine-v3-") {
			applicationPrefix = strings.TrimPrefix(prefix, domain)
			break
		}
	}
	if applicationPrefix == "" {
		return list(ctx)
	}
	pending, err := store.PendingFixedPublication(ctx, applicationPrefix+"active.json")
	if err != nil {
		return nil, err
	}
	if !pending {
		return list(ctx)
	}
	selected, err := selectRestartJournal(ctx, store, applicationPrefix, qualify)
	if err != nil || selected == nil {
		return nil, errors.Join(ErrRecovery, err, selected.close())
	}
	defer func() { returned = errors.Join(returned, selected.close()) }()
	if selected.terminal == nil || selected.terminal.Decision != "applied" || len(selected.journal.transitions) != 2 {
		return nil, ErrRecovery
	}
	last := selected.journal.transitions[1]
	if last.Before == nil {
		return nil, ErrRecovery
	}
	var names []string
	err = store.WithFixedPublicationObservation(ctx, *last.Before, last.After, func(readCtx context.Context) error {
		var err error
		names, err = list(readCtx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return names, nil
}
