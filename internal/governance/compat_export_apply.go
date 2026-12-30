package governance

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func compatExportNamespace(store *safeio.Store) error {
	if _, err := store.EntryKind(stateformat.Directory); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	raw, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err != nil {
		return errors.New("existing native execution namespace requires explicit recovery; export will not reconstruct its marker")
	}
	return stateformat.Validate(raw, store)
}
func compatExportRoot(input *compatExportInput) error {
	store := input.store
	if _, err := lexicalProjectRoot(store.Path()); err != nil {
		return err
	}
	live, err := os.Stat(store.Path())
	if err != nil || !os.SameFile(input.rootInfo, live) {
		return errors.New("export selected project root changed")
	}
	directory, err := store.OpenDirectory(Canonical)
	if err != nil {
		return err
	}
	defer directory.Close()
	actual, err := directory.Stat(".")
	if err != nil || !os.SameFile(input.canonicalInfo, actual) {
		return errors.New("export governance directory changed")
	}
	return localenv.ValidateSnapshot(store, input.protection)
}

func compatExportActivity(ctx context.Context, input *compatExportInput, result *CompatExportResult, adopted bool) error {
	result.ActivityStatus = "failed"
	raw, err := input.store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		result.ActivityStatus = "not-recorded-native-namespace-absent"
		return nil
	}
	if err != nil {
		return err
	}
	if err := stateformat.Validate(raw, input.store); err != nil {
		return err
	}
	_, err = history.Append(ctx, input.store, "compatibility-export", "", "compatibility-export", jsonDocument(map[string]any{"action": "write", "status": "pass", "format": "agents-md", "managed_block": true, "adopted": adopted}))
	if err != nil {
		result.ActivityStatus = "failed"
		return err
	}
	result.ActivityStatus = "recorded"
	return nil
}

func applyCompatExport(ctx context.Context, input *compatExportInput, options CompatExportOptions, now time.Time, candidate []byte, result CompatExportResult) (CompatExportResult, error) {
	if now.IsZero() {
		return result, errors.New("export write requires an observed time")
	}
	store := input.store
	if err := input.check(nil); err != nil {
		return result, err
	}
	_, dirErr := store.EntryKind(initTransactions)
	possibleRecovery := dirErr == nil
	if dirErr != nil && !errors.Is(dirErr, fs.ErrNotExist) {
		return result, dirErr
	}
	if !result.Changed && !possibleRecovery {
		result.Status = "clean"
		if err := compatExportActivity(ctx, input, &result, false); err != nil {
			return result, err
		}
		return result, nil
	}
	if err := compatExportNamespace(store); err != nil {
		return result, err
	}
	for _, relative := range []string{Canonical + "/.gitignore", stateformat.Directory} {
		if protectedProjectPath(relative, input.protection.Paths) {
			return result, errors.New("export recovery storage overlaps registered local data")
		}
	}
	if options.boundary != nil {
		if err := options.boundary("before-privacy", 0); err != nil {
			return result, err
		}
	}
	if err := input.check(nil); err != nil {
		return result, err
	}
	result.PrivateStateRetained = true
	if err := ensureInitPrivacy(ctx, store); err != nil {
		return result, err
	}
	if err := source.VerifyLifecyclePrivateStorage(ctx, store.Path(), stateformat.Directory); err != nil {
		return result, err
	}
	release, err := store.Lock(ctx, initTransactions+"/.init.lock")
	if err != nil {
		return result, err
	}
	defer release()
	if err := input.check(nil); err != nil {
		return result, err
	}
	pointer, previous, _, err := loadInitTransaction(ctx, store)
	if err != nil {
		result.Status = "recovery-required"
		return result, err
	}
	pending := pointer.ID != "" && pointer.State != "applied" && pointer.State != "rolled-back"
	if pending {
		for _, operation := range previous.Operations {
			if protectedProjectPath(operation.Path, input.protection.Paths) {
				result.Status = "recovery-required"
				return result, errors.New("pending native recovery overlaps protected local data")
			}
		}
		err = rollbackInitTransaction(ctx, store, pointer, previous, func(initOperation) error { return compatExportRoot(input) })
	} else {
		err = recoverPendingInit(ctx, store)
	}
	if err != nil {
		result.Status = "recovery-required"
		return result, err
	}
	if pending {
		fresh, err := readCompatExportInput(store)
		if err != nil {
			return result, err
		}
		defer fresh.close()
		if !os.SameFile(input.rootInfo, fresh.rootInfo) || !os.SameFile(input.canonicalInfo, fresh.canonicalInfo) {
			return result, errors.New("export project identity changed during recovery")
		}
		candidate, result.Managed, result.Ownership, err = compatAgentsCandidate(ctx, fresh)
		if err != nil {
			return result, err
		}
		result.Changed = !bytes.Equal(candidate, fresh.raw)
		if fresh.exists && !result.Managed && !options.Adopt {
			result.Status = "unmanaged"
			return result, errors.New("recovered AGENTS.md is unmanaged; explicit --adopt remains required")
		}
		input = fresh
	}
	if err := input.check(nil); err != nil {
		return result, err
	}
	if !result.Changed {
		result.Status = "clean"
		if err := compatExportActivity(ctx, input, &result, false); err != nil {
			return result, err
		}
		return result, nil
	}
	id, err := initIdentifier()
	if err != nil {
		return result, err
	}
	result.TransactionID = id
	backupID := "export-" + now.UTC().Format("20060102T150405Z") + "-" + id[len(id)-8:]
	writes := []initWrite{}
	if input.exists {
		result.Backup = Canonical + "/changes/backups/" + backupID + "/entrypoints/AGENTS.md"
		if protectedProjectPath(result.Backup, input.protection.Paths) {
			return result, errors.New("export backup overlaps registered local data")
		}
		if _, _, exists, err := readInitVersion(store, result.Backup); err != nil || exists {
			return result, errors.New("export backup collision; original existing data preserved")
		}
		writes = append(writes, initWrite{Path: result.Backup, After: append([]byte{}, input.raw...), AfterMode: 0600})
	}
	mode := input.mode
	if !input.exists {
		mode = 0600
	}
	writes = append(writes, initWrite{Path: "AGENTS.md", Before: input.raw, After: candidate, BeforePresent: input.exists, BeforeMode: input.mode, AfterMode: mode, Entrypoint: input.exists})
	privacyPaths := []string{"AGENTS.md", Canonical + "/.gitignore"}
	if result.Backup != "" {
		privacyPaths = append(privacyPaths, result.Backup)
	}
	privacy, err := source.ObserveLifecyclePrivacyWithFencedPolicies(ctx, store.Path(), privacyPaths, []string{Canonical + "/.gitignore"})
	if err != nil {
		return result, err
	}
	fence := func(own map[string]string) error {
		if err := input.check(own); err != nil {
			return err
		}
		if err := source.ValidateLifecyclePrivacyIndex(ctx, store.Path(), privacy.Index); err != nil {
			return err
		}
		if err := source.VerifyLifecyclePrivateStorage(ctx, store.Path(), stateformat.Directory); err != nil {
			return err
		}
		if result.Backup != "" {
			raw, actualMode, exists, err := readInitExpectedVersion(ctx, store, result.Backup, 0600)
			if sum, done := own[result.Backup]; done {
				if err != nil || !exists || actualMode != 0600 || digest(raw) != sum {
					return errors.New("export original backup changed before completion")
				}
			} else if err != nil || exists {
				return errors.New("export backup collision before publication")
			}
		}
		return nil
	}
	before := func(n int) error {
		if options.boundary != nil {
			if err := options.boundary("before-file", n); err != nil {
				return err
			}
		}
		own := map[string]string{}
		for _, write := range writes[:n] {
			own[write.Path] = digest(write.After)
		}
		return fence(own)
	}
	adopted := input.exists && !result.Managed
	beforeCommit := func() error {
		if options.boundary != nil {
			return options.boundary("before-commit", len(writes))
		}
		return nil
	}
	state, err := applyInitWritesReferenced(ctx, store, id, writes, nil, fence, before, beforeCommit)
	result.Status = state
	result.OperationCommitted = state == "applied" || state == "applied-private-cleanup-required"
	if result.OperationCommitted {
		result.Managed = true
		result.Status = "written"
		if state == "applied-private-cleanup-required" {
			result.Status = state
		}
		if activityErr := compatExportActivity(ctx, input, &result, adopted); activityErr != nil {
			return result, errors.Join(err, activityErr)
		}
	}
	return result, err
}
