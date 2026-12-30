package governance

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type MigrationResult struct {
	Format                string             `json:"format"`
	Status                string             `json:"status"`
	Classification        Classification     `json:"classification"`
	Applied               bool               `json:"applied"`
	Backup                string             `json:"backup,omitempty"` // installation-home-relative, never an absolute machine path
	PreservedLegacy       bool               `json:"preserved_legacy"`
	TransactionID         string             `json:"transaction_id,omitempty"`
	Changed               []string           `json:"changed_adapters"`
	AuthorizationEligible bool               `json:"authorization_eligible"`
	SemanticReview        string             `json:"semantic_review"`
	JournalStatus         string             `json:"journal_status,omitempty"`
	Warnings              []string           `json:"warnings,omitempty"`
	RewriteReport         []MigrationRewrite `json:"rewrite_report"`
	journalAttempt        bool
}

type legacyRetirement struct {
	ID          string `json:"transaction_id"`
	PlanSHA     string `json:"plan_sha256"`
	TreeSHA     string `json:"tree_sha256"`
	DirectoryID string `json:"directory_id"`
	State       string `json:"state"`
}
type legacyAdapterVersion struct {
	Path    string `json:"path"`
	SHA     string `json:"sha256"`
	Mode    uint32 `json:"mode"`
	Present bool   `json:"present"`
}
type legacyMigrationIntent struct {
	Retirement   legacyRetirement              `json:"retirement"`
	Adapters     []legacyAdapterVersion        `json:"adapters"`
	PrivacyIndex source.LifecyclePrivacyIndex  `json:"privacy_index"`
	Source       safeio.LegacyRetirementSource `json:"source,omitempty,omitzero"`
}

func retirementHandoff(ctx context.Context, store *safeio.Store, plan initTransaction, guards []legacyAdapterVersion, indices ...source.LifecyclePrivacyIndex) error {
	for _, index := range indices {
		if err := source.ValidateLifecyclePrivacyIndex(ctx, store.Path(), index); err != nil {
			return err
		}
	}
	actualAdapters, err := legacyAdapterInputs(ctx, store)
	if err != nil || len(actualAdapters) != len(guards) {
		return errors.New("migration adapter inventory changed before legacy retirement")
	}
	for n, file := range actualAdapters {
		if file.Path != guards[n].Path {
			return errors.New("migration adapter inventory changed before legacy retirement")
		}
	}
	for _, operation := range plan.Operations {
		expectedMode := fs.FileMode(operation.AfterMode)
		raw, mode, exists, err := readInitExpectedVersion(ctx, store, operation.Path, expectedMode)
		if err != nil || !exists || mode != expectedMode || digest(raw) != operation.AfterSHA {
			return errors.New("migration destination changed before legacy retirement; preserve both trees")
		}
	}
	for _, guard := range guards {
		if !legacyAdapterPath(guard.Path) && guard.Path != ".gitignore" {
			return errors.New("invalid migration adapter snapshot")
		}
		raw, mode, exists, err := readInitExpectedVersion(ctx, store, guard.Path, fs.FileMode(guard.Mode))
		if err != nil || exists != guard.Present || uint32(mode) != guard.Mode || exists && digest(raw) != guard.SHA {
			return errors.New("migration adapter changed before legacy retirement")
		}
	}
	if err := source.VerifyLifecyclePrivateStorage(ctx, store.Path(), stateformat.Directory); err != nil {
		return err
	}
	private := []string{}
	for _, operation := range plan.Operations {
		if legacyPrivatePath(operation.Path) || operation.PreservePrivate {
			private = append(private, operation.Path)
		}
	}
	if len(private) > 0 {
		return source.VerifyLifecyclePrivateFiles(ctx, store.Path(), private)
	}
	return nil
}

const legacyRetirementKind = "legacy-directory-retirement-v1"

func retiredLegacyPath(id string) string {
	return Canonical + "/changes/backups/" + id + "/legacy-source"
}

// recoverLegacyRetirement does not infer authority from copied manifest fields.
// A native authenticated event and its applied file transaction are both needed.
func recoverLegacyRetirement(ctx context.Context, store *safeio.Store, beforeMove func() error) (bool, error) {
	return recoverLegacyRetirementBound(ctx, store, beforeMove, nil, nil)
}

func recoverLegacyRetirementBound(ctx context.Context, store *safeio.Store, beforeMove, machineBackupCheck func() error, machineSource *safeio.LegacyRetirementSource) (bool, error) {
	pointer, plan, _, err := loadInitTransaction(ctx, store)
	if err != nil {
		return false, err
	}
	var intent *legacyRetirement
	var sourceVersion safeio.LegacyRetirementSource
	var intentOperation int
	var guards []legacyAdapterVersion
	var privacyIndex source.LifecyclePrivacyIndex
	if pointer.State == "applied" {
		for _, operation := range plan.Operations {
			if operation.Path != legacyIntentPath(plan.ID) {
				continue
			}
			raw, err := store.ReadFile(initOperationAssetPath(plan, operation, false), strictjson.MaxBytes)
			var document legacyMigrationIntent
			if err != nil || digest(raw) != operation.AfterSHA || strictjson.Decode(raw, &document) != nil {
				return false, errors.New("invalid authenticated legacy retirement intent")
			}
			value := document.Retirement
			if value.ID != plan.ID || value.State != "pending" || value.PlanSHA != "" || len(value.TreeSHA) != 64 || value.DirectoryID == "" || document.Adapters == nil {
				return false, errors.New("invalid authenticated legacy retirement intent")
			}
			value.PlanSHA = pointer.SHA
			intent = &value
			intentOperation = operation.Index
			sourceVersion = document.Source
			guards = document.Adapters
			privacyIndex = document.PrivacyIndex
		}
	}
	retained, err := history.ReadRetained(ctx, store)
	if err != nil {
		return false, err
	}
	var latest *legacyRetirement
	for _, event := range retained.Events {
		if event.Body.OwnerID != initOwner || event.Body.Kind != legacyRetirementKind {
			continue
		}
		var record legacyRetirement
		if strictjson.DecodeFields(event.Body.Data, &record, "transaction_id", "plan_sha256", "tree_sha256", "directory_id", "state") != nil || !initIDPattern.MatchString(record.ID) || len(record.PlanSHA) != 64 || len(record.TreeSHA) != 64 || record.DirectoryID == "" || !slices.Contains([]string{"pending", "retired"}, record.State) {
			return false, errors.New("invalid native legacy retirement event")
		}
		if latest != nil && (record.ID != latest.ID || record.PlanSHA != latest.PlanSHA || record.TreeSHA != latest.TreeSHA || record.DirectoryID != latest.DirectoryID || latest.State != "pending" || record.State != "retired") {
			return false, errors.New("conflicting legacy retirement lineage")
		}
		copy := record
		latest = &copy
	}
	if latest != nil && latest.State == "retired" && (intent == nil || latest.ID == intent.ID) {
		return false, nil
	}
	if intent != nil && runtime.GOOS == "windows" && (!sourceVersion.Valid() || sourceVersion.DirectoryID != intent.DirectoryID) {
		return false, errors.New("legacy retirement has no authenticated original Windows access profile")
	}
	if intent != nil && plan.MachineLegacy {
		if machineBackupCheck == nil || machineSource == nil {
			return false, errors.New("legacy retirement is part of an unfinished machine update; retry the original machine command")
		}
		if *machineSource != sourceVersion {
			return false, errors.New("legacy retirement source differs from the authenticated machine Before")
		}
		if err := machineBackupCheck(); err != nil {
			return false, err
		}
	}
	if latest == nil || latest.State == "retired" {
		if intent == nil {
			return false, nil
		}
		latest = intent
		if _, err := history.Append(ctx, store, initOwner, "", legacyRetirementKind, jsonDocument(latest)); err != nil {
			return false, err
		}
	}
	if intent == nil || *latest != *intent {
		return false, errors.New("legacy retirement has no matching applied native transaction")
	}
	if err := retirementHandoff(ctx, store, plan, guards, privacyIndex); err != nil {
		return false, err
	}
	selectedPath := retiredLegacyPath(latest.ID)
	directory, err := store.OpenDirectory(selectedPath)
	if errors.Is(err, fs.ErrNotExist) {
		selectedPath = Legacy
		directory, err = store.OpenDirectory(selectedPath)
	}
	if err != nil {
		return false, err
	}
	defer directory.Close()
	id, err := safeio.DirectoryIdentity(directory)
	if err != nil || id != latest.DirectoryID {
		return false, errors.New("legacy original directory identity changed; preserve both trees")
	}
	tree, err := captureLegacyTree(ctx, store, selectedPath)
	if err != nil || legacyTreeDigest(tree) != latest.TreeSHA {
		return false, errors.New("legacy original tree changed; preserve both trees")
	}
	target := retiredLegacyPath(latest.ID)
	var intentProof safeio.PublicationProof
	if runtime.GOOS == "windows" {
		proofs, err := initPublicationProofsFromEvents(retained.Events, pointer, plan)
		var exists bool
		intentProof, exists = proofs[intentOperation]
		if err != nil || !exists {
			return false, errors.Join(errors.New("legacy retirement intent has no authenticated publication"), err)
		}
	}
	if selectedPath == Legacy {
		if beforeMove != nil {
			if err := beforeMove(); err != nil {
				return false, err
			}
		}
		if machineBackupCheck != nil {
			if err := machineBackupCheck(); err != nil {
				return false, err
			}
		}
		tree, err = captureLegacyTree(ctx, store, Legacy)
		if err != nil || legacyTreeDigest(tree) != latest.TreeSHA {
			return false, errors.New("legacy original changed before retirement")
		}
		if err := source.VerifyLifecyclePrivateStorage(ctx, store.Path(), target); err != nil {
			return false, err
		}
		if err := retirementHandoff(ctx, store, plan, guards, privacyIndex); err != nil {
			return false, err
		}
		if runtime.GOOS == "windows" {
			err = store.RetireLegacyDirectory(ctx, directory, sourceVersion, intentProof)
		} else {
			err = store.MoveDirectory(ctx, Legacy, target, directory)
		}
		if err != nil {
			return false, err
		}
		tree, err = captureLegacyTree(ctx, store, target)
		if err != nil || legacyTreeDigest(tree) != latest.TreeSHA {
			return false, errors.New("retired original changed; retained for explicit recovery")
		}
	}
	if err := retirementHandoff(ctx, store, plan, guards, privacyIndex); err != nil {
		return false, err
	}
	if _, err := store.EntryKind(Legacy); !errors.Is(err, fs.ErrNotExist) {
		return false, errors.Join(errors.New("legacy retirement source is still occupied; preserve both trees"), err)
	}
	if selectedPath != Legacy {
		if err := source.VerifyLifecyclePrivateStorage(ctx, store.Path(), selectedPath); err != nil {
			return false, err
		}
		if runtime.GOOS == "windows" {
			err = store.RetireLegacyDirectory(ctx, directory, sourceVersion, intentProof)
		} else {
			err = store.ConfirmDirectoryMoveDurable(ctx, Legacy, selectedPath, directory)
		}
		if err != nil {
			return false, err
		}
		tree, err = captureLegacyTree(ctx, store, selectedPath)
		if err != nil || legacyTreeDigest(tree) != latest.TreeSHA {
			return false, errors.New("retired original changed before recovery completed")
		}
	}
	latest.State = "retired"
	_, err = history.Append(ctx, store, initOwner, "", legacyRetirementKind, jsonDocument(latest))
	return err == nil, err
}

func backupLegacy(ctx context.Context, home *safeio.Store, rootSHA, id string, tree legacyTree, adapters []legacyFile) (string, error) {
	base := "backups/go-governance-migrations/" + rootSHA[:20] + "/" + id
	return backupLegacyAt(ctx, home, base, tree, adapters)
}

func backupLegacyAt(ctx context.Context, home *safeio.Store, base string, tree legacyTree, adapters []legacyFile) (string, error) {
	for _, selection := range []struct {
		prefix string
		files  []legacyFile
	}{{".harness", tree}, {"adapters", adapters}} {
		for _, file := range selection.files {
			relative := selection.prefix
			if file.Path != "" {
				relative += "/" + file.Path
			}
			if file.Directory || file.Mode == 0 && file.Raw == nil {
				continue
			}
			if err := home.PublishModeContext(ctx, base+"/"+relative, file.Raw, 0600); err != nil {
				return "", err
			}
			raw, err := home.ReadFile(base+"/"+relative, maxInitFileBytes)
			if err != nil || !bytes.Equal(raw, file.Raw) {
				return "", errors.New("external migration backup verification failed")
			}
		}
	}
	if err := home.PublishNewContext(ctx, base+"/inventory.json", legacyBackupInventory(tree, adapters)); err != nil {
		return "", err
	}
	return base, nil
}

func legacyBackupInventory(tree legacyTree, adapters []legacyFile) []byte {
	metadata := []map[string]any{}
	for _, selection := range []struct {
		prefix string
		files  []legacyFile
	}{{".harness", tree}, {"adapters", adapters}} {
		for _, file := range selection.files {
			relative := selection.prefix
			if file.Path != "" {
				relative += "/" + file.Path
			}
			metadata = append(metadata, map[string]any{"path": relative, "directory": file.Directory, "mode": uint32(file.Mode), "sha256": digest(file.Raw)})
		}
	}
	return jsonDocument(metadata)
}

func verifyLegacyBackup(ctx context.Context, home *safeio.Store, base string, tree legacyTree, adapters []legacyFile) error {
	inventory := legacyBackupInventory(tree, adapters)
	got, err := home.ReadFile(base+"/inventory.json", int64(len(inventory)))
	if err != nil || !bytes.Equal(got, inventory) {
		return errors.New("external original backup inventory changed during migration")
	}
	for _, selection := range []struct {
		prefix string
		files  []legacyFile
	}{{".harness", tree}, {"adapters", adapters}} {
		for _, file := range selection.files {
			if err := ctx.Err(); err != nil {
				return err
			}
			if file.Directory || file.Mode == 0 && file.Raw == nil {
				continue
			}
			raw, err := home.ReadFile(base+"/"+selection.prefix+"/"+file.Path, maxInitFileBytes)
			if err != nil || !bytes.Equal(raw, file.Raw) {
				return errors.New("external original backup changed during migration")
			}
		}
	}
	return nil
}

func ApplyLegacyMigration(ctx context.Context, root, home string, allowMixed bool, now time.Time) (MigrationResult, error) {
	return applyLegacyMigrationObserved(ctx, root, home, allowMixed, now, nil)
}

type migrationRootBinding struct {
	Root           fs.FileInfo
	CheckSelection func() error
}

func applyLegacyMigrationObserved(ctx context.Context, root, home string, allowMixed bool, now time.Time, binding *migrationRootBinding) (MigrationResult, error) {
	result, operationErr := applyLegacyMigrationBound(ctx, root, home, allowMixed, now, binding, nil, nil)
	journalAttempt := result.journalAttempt || result.Applied && result.Status == "migrated"
	if !journalAttempt && operationErr == nil && result.Status == "current" {
		var projectionErr error
		journalAttempt, projectionErr = completedMigrationProjection(ctx, root, &result, now)
		if projectionErr != nil {
			result.JournalStatus = "warning"
			result.Warnings = append(result.Warnings, "machine-migration-journal-evidence-unavailable")
		}
	}
	if journalAttempt {
		if err := recordMachineMigration(ctx, root, home, &result, operationErr, now); err != nil {
			if result.JournalStatus == "" {
				result.JournalStatus = "warning"
			}
			result.Warnings = append(result.Warnings, "machine-migration-journal-unavailable")
		} else {
			result.JournalStatus = "recorded"
		}
	}
	return result, operationErr
}
func legacyIntentPath(id string) string {
	return Canonical + "/changes/backups/" + id + "/legacy-retirement.json"
}

func nativeMigrationShell(ctx context.Context, store *safeio.Store) bool {
	pointer, _, _, err := inspectInitTransaction(ctx, store)
	if err != nil || pointer.State != "rolled-back" {
		return false
	}
	entries, err := inspectTree(ctx, store, Canonical, false)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.Mode.IsDir() {
			continue
		}
		if entry.Path != Canonical+"/.gitignore" && !strings.HasPrefix(entry.Path, stateformat.Directory+"/") {
			return false
		}
	}
	return true
}
func applyLegacyMigration(ctx context.Context, root, home string, allowMixed bool, now time.Time, beforeFile func(int) error, beforeMove func() error, afterPlan ...func() error) (MigrationResult, error) {
	return applyLegacyMigrationBound(ctx, root, home, allowMixed, now, nil, beforeFile, beforeMove, afterPlan...)
}
func applyLegacyMigrationBound(ctx context.Context, root, home string, allowMixed bool, now time.Time, binding *migrationRootBinding, beforeFile func(int) error, beforeMove func() error, afterPlan ...func() error) (MigrationResult, error) {
	result := MigrationResult{Format: "tenetora-go-governance-migration-v1", Status: "blocked", Changed: []string{}, SemanticReview: "required; layout migration is not semantic review"}
	store, err := openClassificationRoot(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	checkBinding := func() error {
		if binding == nil {
			return nil
		}
		actual, err := store.RootInfo()
		if err != nil || binding.Root == nil || !os.SameFile(binding.Root, actual) {
			return errors.New("original selected migration root identity changed")
		}
		live, err := os.Stat(store.Path())
		if err != nil || !os.SameFile(binding.Root, live) {
			return errors.New("selected migration root path changed")
		}
		if binding.CheckSelection != nil {
			return binding.CheckSelection()
		}
		return ctx.Err()
	}
	if err := checkBinding(); err != nil {
		return result, err
	}
	selectedRoot, err := os.Stat(store.Path())
	if err != nil {
		return result, err
	}
	// This root-level lock is shared by migration invocations and never unlinked.
	release, err := store.Lock(ctx, ".tenetora.migration.lock")
	if err != nil {
		return result, err
	}
	defer release()
	if err := checkBinding(); err != nil {
		return result, err
	}
	if _, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes); err == nil {
		if err := stateformat.Ensure(store); err != nil {
			return result, err
		}
		unlock, err := store.Lock(ctx, initTransactions+"/.init.lock")
		if err != nil {
			return result, err
		}
		err = recoverPendingInit(ctx, store)
		if err == nil {
			var recovered bool
			recovered, err = recoverLegacyRetirement(ctx, store, beforeMove)
			if recovered {
				result.Status = "migrated"
				result.Applied = true
			}
		}
		unlock()
		if err != nil {
			result.Status = "recovery-required"
			return result, err
		}
	}
	value, err := classifyAtStore(ctx, store, home)
	result.Classification = value
	if err != nil {
		return result, err
	}
	recoveredShell := value.Status == "canonical-invalid" && value.Code == "canonical-manifest-missing" && nativeMigrationShell(ctx, store)
	if recoveredShell {
		value, err = classifyLegacy(ctx, store, store.Path(), home)
		result.Classification = value
		if err != nil {
			return result, err
		}
	}
	if slices.Contains([]string{"canonical", "canonical-with-foreign", "canonical-with-preserved-legacy"}, value.Status) {
		return normalizeCanonicalMigration(ctx, store, result, now, checkBinding, beforeFile, afterPlan...)
	}
	if !slices.Contains([]string{"legacy-owned", "legacy-mixed", "legacy-ambiguous"}, value.Status) {
		return result, errors.New("governance classification blocks migration: " + value.Status)
	}
	if value.Status != "legacy-owned" && !allowMixed {
		result.Status = "review-required"
		return result, errors.New("review mixed/ambiguous ownership and explicitly select --allow-mixed")
	}
	original, err := store.OpenDirectory(Legacy)
	if err != nil {
		return result, err
	}
	defer original.Close()
	tree, err := captureLegacyTree(ctx, store, Legacy)
	if err != nil {
		return result, err
	}
	adapters, err := legacyAdapterInputs(ctx, store)
	if err != nil {
		return result, err
	}
	beforeIgnore, beforeIgnoreMode, beforeIgnorePresent, err := readInitVersion(store, Canonical+"/.gitignore")
	if err != nil {
		return result, err
	}
	tracked, err := source.LifecycleTracked(ctx, store.Path(), Legacy)
	if err != nil {
		return result, err
	}
	id, err := initIdentifier()
	if err != nil {
		return result, err
	}
	result.TransactionID = id
	writes, err := legacyMigrationWrites(tree, adapters, value, id, tracked, now)
	if err != nil {
		return result, err
	}
	var privacyIndex source.LifecyclePrivacyIndex
	ownedSourcePaths := []string{}
	if value.Status == "legacy-owned" {
		for _, file := range tree {
			if !file.Directory {
				ownedSourcePaths = append(ownedSourcePaths, Legacy+"/"+file.Path)
			}
		}
	}
	if err := preserveMigratedSkillPrivacy(ctx, store, &writes, ownedSourcePaths, &privacyIndex); err != nil {
		return result, err
	}
	result.RewriteReport, err = legacyRewriteReport(tree, adapters, value)
	if err != nil {
		return result, err
	}
	for n := range writes {
		if writes[n].Path == Canonical+"/manifest.json" {
			writes[n].MigrationReport = result.RewriteReport
		}
	}
	if recoveredShell {
		raw, exists := beforeIgnore, beforeIgnorePresent
		if exists {
			for n := range writes {
				if writes[n].Path == Canonical+"/.gitignore" {
					preserved := append([]byte{}, raw...)
					if len(preserved) > 0 && preserved[len(preserved)-1] != '\n' {
						preserved = append(preserved, '\n')
					}
					writes[n].After = append(preserved, writes[n].After...)
				}
			}
		}
	}
	var retirementSource safeio.LegacyRetirementSource
	if value.Status == "legacy-owned" {
		directoryID, err := safeio.DirectoryIdentity(original)
		if err != nil {
			return result, err
		}
		if runtime.GOOS == "windows" {
			retirementSource, err = store.CaptureLegacyRetirementSource(ctx, original)
			if err != nil {
				return result, err
			}
			if retirementSource.DirectoryID != directoryID {
				return result, safeio.ErrChanged
			}
		}
		guards := []legacyAdapterVersion{}
		for _, file := range adapters {
			guard := legacyAdapterVersion{file.Path, digest(file.Raw), uint32(file.Mode), file.Raw != nil}
			for _, write := range writes {
				if write.Path == file.Path {
					guard.SHA = digest(write.After)
					guard.Mode = uint32(write.AfterMode)
					guard.Present = true
				}
			}
			guards = append(guards, guard)
		}
		intent := legacyMigrationIntent{Retirement: legacyRetirement{ID: id, TreeSHA: legacyTreeDigest(tree), DirectoryID: directoryID, State: "pending"}, Adapters: guards, PrivacyIndex: privacyIndex, Source: retirementSource}
		manifest := writes[len(writes)-1]
		writes = append(writes[:len(writes)-1], initWrite{Path: legacyIntentPath(id), After: jsonDocument(intent), AfterMode: 0600}, manifest)
		if len(writes) > 512 {
			return result, errors.New("migration exceeds native transaction file bound")
		}
	}
	if !slices.ContainsFunc(tree, func(file legacyFile) bool {
		return file.Path == "README.md" || file.Path == "INDEX.md" || file.Path == "state" || file.Path == "changes"
	}) {
		return result, errors.New("legacy migration lacks a recognizable governance record")
	}
	total := 0
	for _, write := range writes {
		if len(write.After) > maxInitFileBytes {
			return result, errors.New("migration output exceeds file byte bound")
		}
		total += len(write.Before) + len(write.After)
	}
	// Reserve the exact privacy preparation that becomes the before asset for
	// the canonical ignore operation, including its bounded recovery-shell text.
	privacyBefore := len(initPrivacyContent(beforeIgnore))
	if len(writes) > 512 || total+privacyBefore > 32*1024*1024 {
		return result, errors.New("migration exceeds native transaction resource bound")
	}
	homeAbsolute, err := filepath.Abs(home)
	if err != nil {
		return result, err
	}
	homeRelative, err := filepath.Rel(store.Path(), homeAbsolute)
	if err != nil || homeRelative == "." || homeRelative != ".." && !strings.HasPrefix(homeRelative, ".."+string(filepath.Separator)) {
		return result, errors.New("migration backup home must be outside selected project")
	}
	homeStore, err := openMigrationBackupHome(ctx, home)
	if err != nil {
		return result, errors.New("selected installation home is unavailable or redirected")
	}
	defer homeStore.Close()
	relative, err := filepath.Rel(store.Path(), homeStore.Path())
	if err != nil || relative == "." || relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return result, errors.New("migration backup home must be outside selected project")
	}
	result.journalAttempt = true
	if err := checkBinding(); err != nil {
		return result, err
	}
	result.Backup, err = backupLegacy(ctx, homeStore, store.Fingerprint(), id, tree, adapters)
	if err != nil {
		return result, err
	}
	privacyPrepared := false
	fence := func(own map[string]string) error {
		if err := checkBinding(); err != nil {
			return err
		}
		if err := checkMigrationWriteVersions(ctx, store, writes, own); err != nil {
			return err
		}
		if err := source.ValidateLifecyclePrivacyIndex(ctx, store.Path(), privacyIndex); err != nil {
			return err
		}
		live, err := os.Stat(store.Path())
		if err != nil || !os.SameFile(selectedRoot, live) {
			return errors.New("migration project root identity changed")
		}
		current, err := store.OpenDirectory(Legacy)
		if err != nil {
			return err
		}
		defer current.Close()
		before, err := original.Stat(".")
		actual, afterErr := current.Stat(".")
		if err != nil || afterErr != nil || !os.SameFile(before, actual) {
			return errors.New("legacy directory identity changed")
		}
		if retirementSource.Valid() {
			if err := store.CheckLegacyRetirementSource(ctx, original, retirementSource); err != nil {
				return err
			}
		}
		after, err := captureLegacyTree(ctx, store, Legacy)
		if err != nil || legacyTreeDigest(after) != legacyTreeDigest(tree) {
			return errors.New("legacy tree changed before migration handoff")
		}
		afterAdapters, err := legacyAdapterInputs(ctx, store)
		if err != nil || len(afterAdapters) != len(adapters) {
			return errors.New("legacy adapter inventory changed")
		}
		for n, file := range afterAdapters {
			expected := adapters[n]
			if file.Path != expected.Path {
				return errors.New("legacy adapter inventory changed")
			}
			if sha, ok := own[file.Path]; ok {
				if digest(file.Raw) != sha || file.Mode != expected.Mode {
					return errors.New("published adapter changed")
				}
			} else if !bytes.Equal(file.Raw, expected.Raw) || file.Mode != expected.Mode {
				return errors.New("legacy adapter input changed")
			}
		}
		afterTracked, err := source.LifecycleTracked(ctx, store.Path(), Legacy)
		if err != nil || afterTracked != tracked {
			return errors.New("legacy tracking changed during migration")
		}
		expectedIgnore, expectedMode, expectedPresent := beforeIgnore, beforeIgnoreMode, beforeIgnorePresent
		if privacyPrepared {
			expectedIgnore = initPrivacyContent(beforeIgnore)
			expectedPresent = true
			if !beforeIgnorePresent {
				expectedMode = 0600
			}
		}
		if sha, own := own[Canonical+"/.gitignore"]; own {
			for _, write := range writes {
				if write.Path == Canonical+"/.gitignore" {
					expectedIgnore = write.After
					expectedMode = write.AfterMode
				}
			}
			if digest(expectedIgnore) != sha {
				return errors.New("canonical ignore plan changed")
			}
		}
		actualIgnore, actualMode, actualPresent, err := readInitExpectedVersion(ctx, store, Canonical+"/.gitignore", expectedMode)
		if err != nil || actualPresent != expectedPresent || actualMode != expectedMode || !bytes.Equal(actualIgnore, expectedIgnore) {
			return errors.New("canonical ignore input changed during migration")
		}
		if err := verifyLegacyBackup(ctx, homeStore, result.Backup, tree, adapters); err != nil {
			return err
		}
		if _, err := store.EntryKind(stateformat.Directory); err == nil {
			if err := source.VerifyLifecyclePrivateStorage(ctx, store.Path(), stateformat.Directory); err != nil {
				return err
			}
			private := []string{}
			for _, write := range writes {
				if legacyPrivatePath(write.Path) {
					private = append(private, write.Path)
				}
			}
			if len(private) > 0 {
				return source.VerifyLifecyclePrivateFiles(ctx, store.Path(), private)
			}
		}
		return nil
	}
	if err := fence(map[string]string{}); err != nil {
		return result, err
	}
	for _, hook := range afterPlan {
		if err := hook(); err != nil {
			return result, err
		}
	}
	if err := checkBinding(); err != nil {
		return result, err
	}
	if err := ensureInitPrivacyVersion(ctx, store, beforeIgnore, beforeIgnoreMode, beforeIgnorePresent); err != nil {
		return result, err
	}
	privacyPrepared = true
	unlock, err := store.Lock(ctx, initTransactions+"/.init.lock")
	if err != nil {
		return result, err
	}
	defer unlock()
	if err := recoverPendingInit(ctx, store); err != nil {
		return result, err
	}
	// Preserve empty authored directories as well. Native copies use private
	// directory permissions; exact original modes remain in both backup records.
	for _, entry := range tree {
		if !entry.Directory || entry.Path == "" {
			continue
		}
		top := strings.Split(entry.Path, "/")[0]
		if value.Status != "legacy-owned" && (!slices.Contains(knownTop, top) || top == ".cache" || top == "tmp") {
			continue
		}
		relative := entry.Path
		if relative == "state/go-v1" || strings.HasPrefix(relative, "state/go-v1/") {
			relative = "changes/backups/" + id + "/legacy-native-state/" + strings.TrimPrefix(relative, "state/")
		}
		if err := store.EnsureDirectory(ctx, Canonical+"/"+relative); err != nil {
			return result, err
		}
	}
	// Privacy preparation is the sole allowed pre-existing destination file.
	for n := range writes {
		write := &writes[n]
		if write.Path == Canonical+"/.gitignore" {
			write.Before, write.BeforeMode, write.BeforePresent = initPrivacyContent(beforeIgnore), beforeIgnoreMode, true
			if !beforeIgnorePresent {
				write.BeforeMode = 0600
			}
			if runtime.GOOS == "windows" {
				write.AfterMode = write.BeforeMode
			}
		} else if !write.BeforePresent {
			if _, err := store.EntryKind(write.Path); !errors.Is(err, fs.ErrNotExist) {
				return result, errors.New("migration target appeared before application")
			}
		}
	}
	state, err := applyInitWrites(ctx, store, id, writes, fence, beforeFile)
	if err != nil {
		result.Status = state
		result.Applied = state == "applied-private-cleanup-required"
		return result, err
	}
	result.Applied = true
	for _, write := range writes {
		if write.BeforePresent && write.Path != Canonical+"/.gitignore" {
			result.Changed = append(result.Changed, write.Path)
		}
	}
	result.PreservedLegacy = value.Status != "legacy-owned"
	if !result.PreservedLegacy {
		if _, err := recoverLegacyRetirement(ctx, store, beforeMove); err != nil {
			result.Status = "recovery-required"
			return result, err
		}
	}
	result.Status = "migrated"
	return result, ctx.Err()
}

func openMigrationBackupHome(ctx context.Context, selected string) (*safeio.Store, error) {
	for _, part := range strings.Split(filepath.ToSlash(selected), "/") {
		if part == ".." {
			return nil, errors.New("migration home contains parent traversal")
		}
	}
	absolute, err := filepath.Abs(selected)
	if err != nil {
		return nil, err
	}
	parent := absolute
	missing := []string{}
	for {
		_, err := os.Lstat(parent)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		missing = append([]string{filepath.Base(parent)}, missing...)
		next := filepath.Dir(parent)
		if next == parent {
			return nil, err
		}
		parent = next
	}
	store, err := openClassificationRoot(parent)
	if err != nil {
		return nil, err
	}
	relative := ""
	for _, part := range missing {
		if relative != "" {
			relative += "/"
		}
		relative += part
		if err := store.EnsureDirectory(ctx, relative); err != nil {
			store.Close()
			return nil, err
		}
	}
	store.Close()
	return openClassificationRoot(absolute)
}
