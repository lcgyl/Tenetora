package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/configaudit"
	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
)

// ConfigReconcileResult describes candidate publication, never entrypoint
// replacement or semantic approval. Paths contains committed artifacts, or
// still-owned publications when recovery is required; PlannedPaths is explicit.
type ConfigReconcileResult struct {
	Plan                 configaudit.Plan `json:"plan"`
	Paths                []string         `json:"paths"`
	PlannedPaths         []string         `json:"planned_paths"`
	TransactionID        string           `json:"transaction_id,omitempty"`
	Status               string           `json:"status"`
	OperationCommitted   bool             `json:"operation_committed"`
	PrivateStateRetained bool             `json:"private_state_retained"`
}

type configReconcileInput struct {
	path string
	sha  string
	mode fs.FileMode
	file *os.File
	info fs.FileInfo
}

func captureConfigReconcileInputs(store *safeio.Store, plan configaudit.Plan) ([]configReconcileInput, error) {
	paths := append([]string{}, plan.SourceOfTruth...)
	for _, entry := range plan.Entries {
		paths = append(paths, entry.Path)
	}
	inputs := []configReconcileInput{}
	closeOnError := func(err error) ([]configReconcileInput, error) {
		for _, input := range inputs {
			if input.file != nil {
				input.file.Close()
			}
		}
		return nil, err
	}
	for _, relative := range uniqueSorted(paths) {
		input := configReconcileInput{path: relative}
		file, err := store.OpenReadFile(relative, 8*1024*1024)
		if errors.Is(err, fs.ErrNotExist) {
			inputs = append(inputs, input)
			continue
		}
		if err != nil {
			return closeOnError(errors.New("config reconcile input is unsafe or unreadable"))
		}
		input.file = file
		inputs = append(inputs, input)
		info, err := file.Stat()
		if err != nil {
			return closeOnError(err)
		}
		raw, err := store.ReadFileExpected(relative, 8*1024*1024, info)
		if err != nil {
			return closeOnError(err)
		}
		inputs[len(inputs)-1].info = info
		inputs[len(inputs)-1].mode = info.Mode().Perm()
		inputs[len(inputs)-1].sha = digest(raw)
	}
	return inputs, nil
}

func checkConfigReconcileInputs(store *safeio.Store, inputs []configReconcileInput) error {
	for _, input := range inputs {
		if input.file == nil {
			if _, err := store.EntryKind(input.path); !errors.Is(err, fs.ErrNotExist) {
				return errors.New("config reconcile input appeared after planning")
			}
			continue
		}
		raw, err := store.ReadFileExpected(input.path, 8*1024*1024, input.info)
		mode, modeErr := store.EntryKind(input.path)
		if err != nil || modeErr != nil || mode.Perm() != input.mode || digest(raw) != input.sha {
			return errors.New("config reconcile input changed after planning; rerun audit-configs")
		}
	}
	return nil
}

func sameConfigReconcilePlan(a, b configaudit.Plan) bool {
	first, _ := json.Marshal(a)
	second, _ := json.Marshal(b)
	return bytes.Equal(first, second)
}

// PublishConfigReconcile publishes only the fixed proposals from a freshly
// revalidated configaudit plan. Existing user entrypoints are never write targets.
// It shares init's lock, journal and recovery; it creates no execution authority.
func PublishConfigReconcile(ctx context.Context, root string, expected configaudit.Plan, now time.Time) (ConfigReconcileResult, error) {
	return publishConfigReconcile(ctx, root, expected, now, nil)
}

func publishConfigReconcile(ctx context.Context, root string, expected configaudit.Plan, now time.Time, boundary func(string, int) error) (result ConfigReconcileResult, returned error) {
	result = ConfigReconcileResult{Plan: expected, Paths: []string{}, PlannedPaths: []string{}, Status: "not-applied"}
	// Artifacts validates the closed path/template contract before any filesystem
	// mutation. The caller cannot supply arbitrary target paths or candidate bytes.
	artifacts, err := configaudit.Artifacts(expected, now)
	if err != nil {
		return result, err
	}
	writes := []initWrite{}
	for _, artifact := range artifacts {
		if !strings.HasPrefix(artifact.Path, changesRoot+"/") || !initTargetAllowed(artifact.Path) {
			return result, errors.New("config reconcile artifact escaped its namespace")
		}
		writes = append(writes, initWrite{Path: artifact.Path, After: artifact.Content, AfterMode: 0600})
		result.PlannedPaths = append(result.PlannedPaths, artifact.Path)
	}
	store, err := openClassificationRoot(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	rootInfo, err := store.RootInfo()
	if err != nil {
		return result, err
	}
	canonical, err := store.OpenDirectory(Canonical)
	if err != nil {
		return result, errors.New("config reconcile requires an existing safe .tenetora directory")
	}
	defer canonical.Close()
	canonicalInfo, err := canonical.Stat(".")
	if err != nil {
		return result, err
	}
	checkRoot := func() error {
		if _, err := lexicalProjectRoot(store.Path()); err != nil {
			return err
		}
		live, err := os.Stat(store.Path())
		if err != nil || !os.SameFile(rootInfo, live) {
			return errors.New("config reconcile selected project root changed")
		}
		current, err := store.OpenDirectory(Canonical)
		if err != nil {
			return errors.New("config reconcile governance directory changed")
		}
		defer current.Close()
		actual, err := current.Stat(".")
		if err != nil || !os.SameFile(canonicalInfo, actual) {
			return errors.New("config reconcile governance directory identity changed")
		}
		return ctx.Err()
	}
	checkPlan := func() error {
		if err := checkRoot(); err != nil {
			return err
		}
		actual, err := configaudit.BuildPlan(ctx, store.Path())
		if err != nil {
			return err
		}
		if err := checkRoot(); err != nil {
			return err
		}
		if !sameConfigReconcilePlan(expected, actual) {
			return errors.New("config reconcile plan changed; rerun audit-configs")
		}
		return nil
	}
	if err := checkPlan(); err != nil {
		return result, err
	}
	protection, err := localenv.ReadSnapshot(store)
	if err != nil {
		return result, err
	}
	for _, relative := range append(append([]string{}, result.PlannedPaths...), Canonical+"/.gitignore", stateformat.Directory) {
		if protectedProjectPath(relative, protection.Paths) {
			return result, errors.New("config reconcile target overlaps registered local data")
		}
	}
	checkTargets := func(own map[string]string) error {
		for _, write := range writes {
			if expected, written := own[write.Path]; written {
				raw, mode, exists, err := readInitExpectedVersion(ctx, store, write.Path, write.AfterMode)
				if err != nil || !exists || mode != write.AfterMode || digest(raw) != expected {
					return errors.New("config reconcile publication changed")
				}
			} else if _, err := store.EntryKind(write.Path); !errors.Is(err, fs.ErrNotExist) {
				return errors.New("config reconcile artifact collision; existing content was preserved")
			}
		}
		return nil
	}
	// With no native namespace there cannot be an interrupted native write.
	// Otherwise defer collision inspection until recovery holds the shared
	// lock: loadInitTransaction may repair its derived pointer as it reads.
	if _, err := store.EntryKind(stateformat.Directory); errors.Is(err, fs.ErrNotExist) {
		if err := checkTargets(nil); err != nil {
			return result, err
		}
	} else if err != nil {
		return result, err
	}
	if boundary != nil {
		if err := boundary("before-privacy", 0); err != nil {
			return result, err
		}
	}
	if err := checkRoot(); err != nil {
		return result, err
	}
	result.PrivateStateRetained = true
	if err := ensureInitPrivacy(ctx, store); err != nil {
		return result, err
	}
	if err := source.VerifyLifecyclePrivateStorage(ctx, store.Path(), stateformat.Directory); err != nil {
		return result, err
	}
	unlock, err := store.Lock(ctx, initTransactions+"/.init.lock")
	if err != nil {
		return result, err
	}
	defer unlock()
	if err := checkRoot(); err != nil {
		return result, err
	}
	if err := recoverPendingInit(ctx, store); err != nil {
		result.Status = "recovery-required"
		return result, err
	}
	inputs, err := captureConfigReconcileInputs(store, expected)
	if err != nil {
		return result, err
	}
	defer func() {
		for _, input := range inputs {
			if input.file != nil {
				input.file.Close()
			}
		}
	}()
	if err := checkPlan(); err != nil {
		return result, err
	}
	paths := []string{}
	for _, input := range inputs {
		paths = append(paths, input.path)
	}
	privacy, err := source.ObserveLifecyclePrivacy(ctx, store.Path(), paths)
	if err != nil {
		return result, err
	}
	fence := func(own map[string]string) error {
		if err := checkRoot(); err != nil {
			return err
		}
		if err := localenv.ValidateSnapshot(store, protection); err != nil {
			return err
		}
		if err := checkConfigReconcileInputs(store, inputs); err != nil {
			return err
		}
		if err := source.ValidateLifecyclePrivacyIndex(ctx, store.Path(), privacy.Index); err != nil {
			return err
		}
		if err := source.VerifyLifecyclePrivateStorage(ctx, store.Path(), stateformat.Directory); err != nil {
			return err
		}
		return checkTargets(own)
	}
	if err := fence(nil); err != nil {
		return result, err
	}
	id, err := initIdentifier()
	if err != nil {
		return result, err
	}
	result.TransactionID = id
	beforeFile := func(n int) error {
		if boundary != nil {
			if err := boundary("before-file", n); err != nil {
				return err
			}
		}
		own := map[string]string{}
		for _, write := range writes[:n] {
			own[write.Path] = digest(write.After)
		}
		return fence(own)
	}
	state, err := applyInitWritesReferenced(ctx, store, id, writes, nil, func(own map[string]string) error {
		if err := fence(own); err != nil {
			return err
		}
		return checkPlan()
	}, beforeFile)
	result.Status = state
	result.OperationCommitted = state == "applied" || state == "applied-private-cleanup-required"
	if result.OperationCommitted {
		result.Paths = append([]string{}, result.PlannedPaths...)
	} else if state == "recovery-required" {
		// A foreign replacement, even with identical bytes, is not our publication.
		if pointer, plan, _, loadErr := loadInitTransaction(context.WithoutCancel(ctx), store); loadErr == nil && pointer.ID == id {
			if proofs, proofErr := initPublicationProofs(context.WithoutCancel(ctx), store, pointer, plan); proofErr == nil {
				for _, operation := range plan.Operations {
					if proof, ok := proofs[operation.Index]; ok && store.CheckPublication(context.WithoutCancel(ctx), proof) == nil {
						result.Paths = append(result.Paths, operation.Path)
					}
				}
			}
		}
	}
	return result, err
}
