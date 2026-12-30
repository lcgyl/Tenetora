package governance

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type InitFileResult struct {
	Path   string `json:"path"`
	Action string `json:"action"`
}
type InitProjectResult struct {
	OperationCommitted   bool               `json:"operation_committed"`
	ArtifactMaintenance  *ChangeMaintenance `json:"artifact_maintenance,omitempty"`
	Scope                string             `json:"repository_scope"`
	Status               string             `json:"status"`
	TransactionID        string             `json:"transaction_id"`
	Files                []InitFileResult   `json:"files"`
	PrivateStateRetained bool               `json:"private_state_retained"`
	SemanticReview       string             `json:"semantic_review"`
	Migration            *MigrationResult   `json:"governance_migration,omitempty"`
}
type InitResult struct {
	Format                string              `json:"format"`
	Status                string              `json:"status"`
	Projects              []InitProjectResult `json:"projects"`
	AuthorizationEligible bool                `json:"authorization_eligible"`
	Limitations           []string            `json:"limitations"`
}

func initIdentifier() (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return "ginit-" + hex.EncodeToString(nonce[:]), nil
}
func preflightInitWrite(project InitProjectPreview, options InitOptions) error {
	if options.Gitignore == "ask" {
		return errors.New("non-interactive initialization write requires --gitignore yes|no")
	}
	if options.Migrate == "ask" && len(project.Sources) > 0 {
		return errors.New("existing sources require explicit --migrate plan|ignore|transfer|merge")
	}
	if (options.Migrate == "merge" || options.Migrate == "transfer") && HasBlockedRuleImports(project.Sources) {
		return errors.New("rule import blocked by safety preflight; use --migrate plan; force cannot bypass this check")
	}
	allowed := slices.Contains([]string{"absent", "foreign", "canonical", "canonical-with-foreign", "canonical-with-preserved-legacy"}, project.Governance.Status) || project.Governance.Status == "canonical-invalid" && project.Governance.Code == "canonical-manifest-missing"
	if project.Governance.Status == "legacy-owned" || options.AllowMixed && slices.Contains([]string{"legacy-mixed", "legacy-ambiguous"}, project.Governance.Status) {
		if options.ManagedHome == "" {
			return errors.New("legacy initialization requires an explicit managed home for the original backup")
		}
		allowed = true
	}
	if !allowed {
		return errors.New("governance ownership/conflict must be resolved before native initialization write")
	}
	return nil
}

// Private ignore metadata is retained whenever recovery state may remain. It
// only appends missing native-private patterns, preserving all authored bytes.
func initPrivacyContent(raw []byte) []byte {
	block := "# TENETORA_NATIVE_PRIVATE_BEGIN\n" + privateInitIgnore + "# TENETORA_NATIVE_PRIVATE_END\n"
	if strings.HasSuffix(string(raw), block) {
		return append([]byte{}, raw...)
	}
	next := append([]byte{}, raw...)
	if len(next) > 0 && next[len(next)-1] != '\n' {
		next = append(next, '\n')
	}
	return append(next, []byte(block)...)
}
func ensureInitPrivacy(ctx context.Context, store *safeio.Store) error {
	raw, mode, exists, err := readInitVersion(store, Canonical+"/.gitignore")
	if err != nil {
		return err
	}
	return ensureInitPrivacyVersion(ctx, store, raw, mode, exists)
}

// The captured version remains independent of later reads. Callers that have
// already planned its final bytes may allow only this deterministic append.
func ensureInitPrivacyVersion(ctx context.Context, store *safeio.Store, raw []byte, mode fs.FileMode, exists bool) (returned error) {
	marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err == nil {
		if err := stateformat.Validate(marker, store); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, err := history.ReadRetained(ctx, store); err != nil {
		return err
	}
	relative := Canonical + "/.gitignore"
	actual, selected, err := store.SelectInput(ctx, relative, maxInitFileBytes, safeio.InputAuthored)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if selected != nil {
		defer func() { returned = errors.Join(returned, selected.Close()) }()
		facts, err := selected.Facts()
		if err != nil || facts.Mode.Perm() != mode {
			return errors.Join(errors.New("governance privacy input changed after planning"), err)
		}
	}
	if exists != (selected != nil) || !bytes.Equal(raw, actual) {
		return errors.New("governance privacy input changed after planning")
	}
	if !utf8.Valid(raw) {
		return errors.New("governance ignore file has invalid encoding")
	}
	next := initPrivacyContent(raw)
	if !bytes.Equal(raw, next) {
		if exists {
			return store.ReplaceInput(ctx, relative, digest(raw), mode, selected, next, mode, maxInitFileBytes)
		}
		return store.PublishModeContext(ctx, relative, next, 0600)
	}
	return ctx.Err()
}
func planInitWrites(ctx context.Context, store *safeio.Store, files []BaselineFile, options InitOptions, project *InitProjectPreview) ([]initWrite, []InitFileResult, error) {
	writes := []initWrite{}
	outcomes := []InitFileResult{}
	ruleView := map[string]string{}
	if project.metadataInputs == nil {
		project.metadataInputs = map[string]string{}
	}
	if !initIDPattern.MatchString(project.generationID) {
		return nil, nil, errors.New("initialization update plan has no generation identity")
	}
	records := []initUpdateRecord{}
	patch := []byte{}
	semanticChanged := false
	project.rulePaths = []string{}
	protection, err := localenv.ReadSnapshot(store)
	if err != nil {
		return nil, nil, err
	}
	ownedModules, err := knownInitDerivedOutputs(ctx, store)
	if err != nil {
		return nil, nil, err
	}
	expectedModules := map[string]bool{}
	for _, file := range files {
		if moduleEvidencePath(file.Path) || file.Path == modulesIndexPath {
			expectedModules[file.Path] = true
		}
		if file.Path == Canonical+"/.gitignore" || file.Path == changesIndex {
			continue
		}
		if !initTargetAllowed(file.Path) || protectedProjectPath(file.Path, protection.Paths) {
			return nil, nil, errors.New("initialization target is outside its namespace or registered local data")
		}
		before, mode, exists, err := readInitVersion(store, file.Path)
		if err != nil {
			return nil, nil, err
		}
		if strings.HasPrefix(file.Path, Canonical+"/rules/") && strings.HasSuffix(file.Path, ".md") {
			if exists {
				ruleView[file.Path] = string(before)
				project.metadataInputs[file.Path] = digest(before)
			} else {
				ruleView[file.Path] = string(file.Content)
				project.metadataInputs[file.Path] = ""
			}
		}
		if exists {
			if owned, ok := ownedModules[file.Path]; ok && owned.SHA == digest(before) && store.CheckPublication(ctx, owned.Proof) == nil && (file.Path != Canonical+"/state/current-evidence.json" || options.UpdateStrategy != "skip" || options.Force) {
				project.metadataInputs[file.Path] = digest(before)
				if moduleContentEqual(before, file.Content) {
					outcomes = append(outcomes, InitFileResult{file.Path, "unchanged"})
				} else {
					proof := owned.Proof
					writes = append(writes, initWrite{Path: file.Path, Before: before, After: file.Content, BeforePresent: true, BeforeMode: owned.Mode, AfterMode: file.Mode, BeforePublication: &proof})
					action := "refresh-derived-module-evidence"
					if file.Path == factCachePath {
						action = "refresh-native-hash-cache"
					}
					outcomes = append(outcomes, InitFileResult{file.Path, action})
					records = append(records, initUpdateRecord{Path: file.Path, Strategy: "refresh", Outcome: action, BeforeSHA: digest(before), AfterSHA: digest(file.Content)})
				}
				continue
			}
			if file.Path == Canonical+"/profile.json" && options.Profile != "" && !bytes.Equal(before, file.Content) {
				writes = append(writes, initWrite{Path: file.Path, Before: before, After: file.Content, BeforePresent: true, BeforeMode: mode, AfterMode: file.Mode})
				outcomes = append(outcomes, InitFileResult{file.Path, "update-explicit-profile"})
				continue
			}
			decision, err := decideInitUpdate(file, before, options, project.generationID)
			if err != nil {
				return nil, nil, err
			}
			createdArtifact := false
			for _, artifact := range decision.Artifacts {
				created, err := appendInitArtifact(ctx, store, artifact, project, &writes, &outcomes)
				if err != nil {
					return nil, nil, err
				}
				createdArtifact = createdArtifact || created
				if strings.HasPrefix(artifact.Path, Canonical+"/changes/backups/") {
					meta := initUpdateArtifact{artifact.Path + ".metadata.json", jsonDocument(map[string]any{"version": 1, "path": file.Path, "sha256": digest(before), "mode": uint32(mode)}), true}
					if _, err := appendInitArtifact(ctx, store, meta, project, &writes, &outcomes); err != nil {
						return nil, nil, err
					}
				}
			}
			if decision.After != nil {
				project.metadataInputs[file.Path] = digest(before)
				writes = append(writes, initWrite{Path: file.Path, Before: before, After: decision.After, BeforePresent: true, BeforeMode: mode, AfterMode: file.Mode})
				if _, rule := ruleView[file.Path]; rule {
					ruleView[file.Path] = string(decision.After)
				}
				semanticChanged = semanticChanged || decision.SemanticChange
			}
			if len(decision.Patch) > 0 {
				patch = append(patch, decision.Patch...)
			}
			if decision.Record != nil && (createdArtifact || decision.After != nil || len(decision.Patch) > 0) {
				records = append(records, *decision.Record)
			}
			if !createdArtifact && decision.After == nil && (decision.Action == "semantic-candidate" || decision.Action == "candidate") {
				decision.Action = "reuse-update-candidate"
			}
			outcomes = append(outcomes, InitFileResult{file.Path, decision.Action})
			continue
		}
		writes = append(writes, initWrite{Path: file.Path, Before: before, After: file.Content, BeforePresent: exists, BeforeMode: mode, AfterMode: file.Mode})
		outcomes = append(outcomes, InitFileResult{file.Path, "create"})
	}
	sourceChanged, err := planSourceApplication(ctx, store, project, options, ruleView, &writes, &outcomes)
	if err != nil {
		return nil, nil, err
	}
	semanticChanged = semanticChanged || sourceChanged
	if semanticChanged {
		relative := Canonical + "/manifest.json"
		generated := generatedBaselineFile(files, relative)
		if generated == nil {
			return nil, nil, errors.New("semantic update has no project manifest")
		}
		var fields map[string]json.RawMessage
		if strictjson.Decode(generated.Content, &fields) != nil {
			return nil, nil, errors.New("invalid semantic review manifest")
		}
		fields["semantic_review_status"] = json.RawMessage(`"required"`)
		after := jsonDocument(fields)
		before, mode, exists, err := readInitVersion(store, relative)
		if err != nil {
			return nil, nil, err
		}
		found := false
		for n := range writes {
			if writes[n].Path == relative {
				writes[n].After = after
				found = true
				break
			}
		}
		if !found && !bytes.Equal(before, after) {
			writes = append(writes, initWrite{Path: relative, Before: before, After: after, BeforePresent: exists, BeforeMode: mode, AfterMode: 0600})
			outcomes = append(outcomes, InitFileResult{relative, "require-project-semantic-review"})
		}
	}
	// Semantic-review invalidation can change a planned manifest after the
	// initial policy decision. Reports bind to finalized publication bytes.
	for n := range records {
		for _, write := range writes {
			if write.Path == records[n].Path && !write.Delete {
				records[n].AfterSHA = digest(write.After)
				break
			}
		}
	}
	for _, artifact := range updateReportArtifacts(project.generationID, records, patch) {
		if _, err := appendInitArtifact(ctx, store, artifact, project, &writes, &outcomes); err != nil {
			return nil, nil, err
		}
	}
	obsolete := []string{}
	for relative := range ownedModules {
		if moduleEvidencePath(relative) && !expectedModules[relative] {
			obsolete = append(obsolete, relative)
		}
	}
	slices.Sort(obsolete)
	for _, relative := range obsolete {
		before, _, exists, err := readInitVersion(store, relative)
		if err != nil {
			return nil, nil, err
		}
		if !exists {
			continue
		}
		owned := ownedModules[relative]
		if owned.SHA != digest(before) || store.CheckPublication(ctx, owned.Proof) != nil || protectedProjectPath(relative, protection.Paths) || moduleHintReferences(project.moduleHints, relative) {
			outcomes = append(outcomes, InitFileResult{relative, "preserve-unowned-or-referenced-module-evidence"})
			continue
		}
		project.metadataInputs[relative] = digest(before)
		proof := owned.Proof
		writes = append(writes, initWrite{Path: relative, Before: before, After: before, BeforePresent: true, BeforeMode: owned.Mode, AfterMode: owned.Mode, Delete: true, BeforePublication: &proof})
		outcomes = append(outcomes, InitFileResult{relative, "remove-obsolete-derived-module-evidence"})
	}
	entries, readErr := store.ReadDirBounded(ctx, Canonical+"/rules", 1000)
	if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
		return nil, nil, readErr
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".md") {
			continue
		}
		relative := Canonical + "/rules/" + entry.Name()
		raw, _, exists, err := readInitVersion(store, relative)
		if err != nil || !exists {
			return nil, nil, errors.New("rule ownership source is unsafe")
		}
		project.rulePaths = append(project.rulePaths, relative)
		project.metadataInputs[relative] = digest(raw)
		if _, selected := ruleView[relative]; !selected {
			ruleView[relative] = string(raw)
		}
	}
	_, defaults, err := tenetora.ProjectDefaultPack()
	if err != nil {
		return nil, nil, err
	}
	ruleNames := []string{}
	for relative := range ruleView {
		ruleNames = append(ruleNames, relative)
	}
	slices.Sort(ruleNames)
	rules := []map[string]any{}
	for _, relative := range ruleNames {
		rules = append(rules, ruleOwnership(relative, ruleView[relative], defaults))
	}
	inventoryBody := jsonDocument(map[string]any{"version": 1, "policy": map[string]bool{"tenetora_managed_only_when_exact_default": true, "project_owned_rules_are_never_overwritten_by_defaults": true, "similar_defaults_are_advisory": true}, "rules": rules})
	inventoryPath := Canonical + "/state/rules-inventory.json"
	before, mode, exists, err := readInitVersion(store, inventoryPath)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(before, inventoryBody) {
		writes = append(writes, initWrite{Path: inventoryPath, Before: before, After: inventoryBody, BeforePresent: exists, BeforeMode: mode, AfterMode: 0600})
		outcomes = append(outcomes, InitFileResult{inventoryPath, "refresh-derived-rule-ownership"})
	}
	if options.Gitignore == "yes" {
		if err := appendPlannedIgnore(store, Canonical+"/", project, &writes); err != nil {
			return nil, nil, err
		}
		outcomes = append(outcomes, InitFileResult{".gitignore", "ensure-owned-ignore"})
	}
	if runtime.GOOS == "windows" {
		for i := range writes {
			write := &writes[i]
			if write.BeforePresent && write.BeforePublication == nil &&
				write.Path != factCachePath && !privateInitPublication(write.Path, true, digest(write.After)) {
				// The typed replacement verifies and carries the existing native
				// profile. The generated file's private mode is a creation policy.
				write.AfterMode = write.BeforeMode
			}
		}
	}
	// Manifest is the final public publication, after the source/scope fence.
	slices.SortStableFunc(writes, func(a, b initWrite) int {
		aBackup, bBackup := strings.HasPrefix(a.Path, Canonical+"/changes/backups/"), strings.HasPrefix(b.Path, Canonical+"/changes/backups/")
		if aBackup != bBackup {
			if aBackup {
				return -1
			}
			return 1
		}
		if a.Path == Canonical+"/manifest.json" {
			return 1
		}
		if b.Path == Canonical+"/manifest.json" {
			return -1
		}
		if a.Entrypoint != b.Entrypoint {
			if a.Entrypoint {
				return 1
			}
			return -1
		}
		return strings.Compare(a.Path, b.Path)
	})
	return writes, outcomes, nil
}

func Initialize(ctx context.Context, root string, options InitOptions, now time.Time) (InitResult, error) {
	return initialize(ctx, root, options, now, nil)
}
func initialize(ctx context.Context, root string, options InitOptions, now time.Time, beforeFile func(int) error, afterOwnerLock ...func() error) (InitResult, error) {
	result := InitResult{Format: "tenetora-go-initialization-v1", Status: "error", Projects: []InitProjectResult{}, Limitations: []string{"native-host-installation-is-separate", "file-generation-does-not-complete-project-semantic-review"}}
	options = defaultInitOptions(options)
	if err := validateInitOptions(options); err != nil {
		return result, err
	}
	if options.Gitignore == "ask" {
		return result, errors.New("non-interactive initialization write requires --gitignore yes|no")
	}
	selector, err := openClassificationRoot(root)
	if err != nil {
		return result, err
	}
	defer selector.Close()
	selectorInfo, err := selector.RootInfo()
	if err != nil {
		return result, err
	}
	if err := recoverInitializationBeforePreview(ctx, selector.Path(), options); err != nil {
		return result, err
	}
	if options.deferRefreshGitignore {
		options, err = refreshInitOptionsMode(ctx, selector.Path(), options, false)
		if err != nil {
			return result, err
		}
		options.deferRefreshGitignore = false
	}
	pins := map[string]*os.File{}
	defer func() {
		for _, file := range pins {
			file.Close()
		}
	}()
	preview, err := previewInitialization(ctx, root, options, pins)
	if err != nil {
		return result, err
	}
	checkSelection := func() error {
		live, err := os.Stat(selector.Path())
		if err != nil || !os.SameFile(selectorInfo, live) {
			return errors.New("initialization selection root identity changed")
		}
		selected, err := selectedInitTargets(ctx, root, options)
		if err != nil {
			return err
		}
		if len(selected) != len(preview.Projects) {
			return errors.New("initialization repository selection changed before migration")
		}
		for _, project := range preview.Projects {
			file := pins[project.Scope]
			if file == nil {
				return errors.New("initialization selected root is not pinned")
			}
			original, err := file.Stat()
			current, currentErr := os.Stat(project.root)
			if err != nil || currentErr != nil || project.rootInfo == nil || !os.SameFile(original, current) || !os.SameFile(original, project.rootInfo) || selected[project.Scope] != project.root {
				return errors.New("initialization selected root identity or scope changed")
			}
		}
		return ctx.Err()
	}
	if err := checkSelection(); err != nil {
		return result, err
	}
	for _, project := range preview.Projects {
		if err := preflightInitWrite(project, options); err != nil {
			return result, err
		}
	}
	for _, project := range preview.Projects {
		outcome := InitProjectResult{Scope: project.Scope, Status: "not-applied", Files: []InitFileResult{}, SemanticReview: "required; generation is not model review"}
		if slices.Contains([]string{"legacy-owned", "legacy-mixed", "legacy-ambiguous"}, project.Governance.Status) {
			if options.migrationBoundary != nil {
				if err := options.migrationBoundary("before-migration"); err != nil {
					return result, err
				}
			}
			original, rootErr := pins[project.Scope].Stat()
			if rootErr != nil {
				return result, rootErr
			}
			migration, migrationErr := applyLegacyMigrationObserved(ctx, project.root, options.ManagedHome, options.AllowMixed, now, &migrationRootBinding{Root: original, CheckSelection: checkSelection})
			outcome.Migration = &migration
			if migrationErr != nil {
				outcome.Status = "governance-migration-failed"
				result.Projects = append(result.Projects, outcome)
				return result, migrationErr
			}
			if options.migrationBoundary != nil {
				if err := options.migrationBoundary("after-migration"); err != nil {
					outcome.Status = "migration-applied-initialization-handoff-failed"
					result.Projects = append(result.Projects, outcome)
					return result, err
				}
			}
			refreshOptions := options
			refreshOptions.RepositoryScope = "parent"
			refreshed, refreshErr := PreviewInitialization(ctx, project.root, refreshOptions)
			if refreshErr != nil {
				outcome.Status = "migration-applied-initialization-preflight-failed"
				result.Projects = append(result.Projects, outcome)
				return result, refreshErr
			}
			fresh := refreshed.Projects[0]
			if project.rootInfo == nil || fresh.rootInfo == nil || !os.SameFile(project.rootInfo, fresh.rootInfo) {
				outcome.Status = "migration-applied-selected-root-changed"
				result.Projects = append(result.Projects, outcome)
				return result, errors.New("selected initialization project changed during migration")
			}
			fresh.Scope = project.Scope
			fresh.Facts.RepositoryScope = project.Scope
			project = fresh
			if err := preflightInitWrite(project, options); err != nil {
				outcome.Status = "migration-applied-initialization-preflight-failed"
				result.Projects = append(result.Projects, outcome)
				return result, err
			}
		}
		if options.migrationBoundary != nil && outcome.Migration != nil {
			if err := options.migrationBoundary("before-initialization-open"); err != nil {
				outcome.Status = "migration-applied-initialization-open-failed"
				result.Projects = append(result.Projects, outcome)
				return result, err
			}
		}
		store, err := openClassificationRoot(project.root)
		if err != nil {
			if outcome.Migration != nil {
				outcome.Status = "migration-applied-initialization-root-unavailable"
				result.Projects = append(result.Projects, outcome)
			}
			return result, err
		}
		run := func() error {
			if err := checkSelection(); err != nil {
				return err
			}
			if err := CheckInitializationInputs(ctx, project, options, map[string]string{}); err != nil {
				return err
			}
			release, err := store.Lock(ctx, initTransactions+"/.init.lock")
			if err != nil {
				return err
			}
			defer release()
			for _, hook := range afterOwnerLock {
				if err := hook(); err != nil {
					return err
				}
			}
			if err := recoverPendingInit(ctx, store); err != nil {
				outcome.Status = "recovery-required"
				return err
			}
			// Logical privacy/source preflight follows original-WAL recovery. It
			// must not prevent recovery merely because its old input was captured.
			outcome.PrivateStateRetained = true
			if _, err := store.RecoverFixed(ctx, Canonical+"/.gitignore"); err != nil {
				outcome.Status = "recovery-required"
				return err
			}
			if err := ensureInitPrivacy(ctx, store); err != nil {
				return err
			}
			if err := source.VerifyLifecyclePrivateStorage(ctx, project.root, stateformat.Directory); err != nil {
				return err
			}
			if _, err := recoverLegacyRetirement(ctx, store, nil); err != nil {
				outcome.Status = "recovery-required"
				return err
			}
			selected, err := selectedInitTargets(ctx, root, options)
			if err != nil {
				return err
			}
			if len(selected) != len(preview.Projects) {
				return errors.New("initialization repository selection changed during recovery")
			}
			for _, expected := range preview.Projects {
				if selected[expected.Scope] != expected.root {
					return errors.New("initialization repository selection changed during recovery")
				}
			}
			// Recovery may have removed generated inputs visible in the first
			// preview. Rebuild the selected project under the same owner lock.
			refreshOptions := options
			refreshOptions.RepositoryScope = "parent"
			refreshed, err := PreviewInitialization(ctx, project.root, refreshOptions)
			if err != nil {
				return err
			}
			fresh := refreshed.Projects[0]
			if project.rootInfo == nil || fresh.rootInfo == nil || !os.SameFile(project.rootInfo, fresh.rootInfo) {
				return errors.New("selected initialization root changed during recovery")
			}
			fresh.Scope = project.Scope
			fresh.Facts.RepositoryScope = project.Scope
			if project.Governance.Status == "absent" && fresh.Governance.Code == "canonical-manifest-missing" {
				fresh.Governance = project.Governance
			}
			project = fresh
			if err := preflightInitWrite(project, options); err != nil {
				return err
			}
			if err := CheckInitializationInputs(ctx, project, options, map[string]string{}); err != nil {
				return err
			}
			id, err := initIdentifier()
			if err != nil {
				return err
			}
			outcome.TransactionID = id
			project.generationID = id
			var existing *Manifest
			if raw, err := store.ReadFile(Canonical+"/manifest.json", strictjson.MaxBytes); err == nil {
				manifest, err := ParseManifest(raw)
				if err != nil {
					return err
				}
				existing = &manifest
			} else if !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			files, writes, actions, err := buildInitWritePlan(ctx, store, &project, options, now, id, existing)
			if err != nil {
				return err
			}
			outcome.Files = actions
			if len(writes) == 0 {
				outcome.Status = "unchanged"
				outcome.OperationCommitted = true
				maintenance := maintainChangeArtifacts(ctx, store, id, files, options, true, nil)
				outcome.ArtifactMaintenance = &maintenance
				return nil
			}
			state, err := applyInitWritesReferenced(ctx, store, id, writes, project.candidateRefs, func(own map[string]string) error {
				if err := CheckInitializationInputs(ctx, project, options, own); err != nil {
					return err
				}
				if len(project.reusedPrivateArtifacts) > 0 {
					if err := source.VerifyLifecyclePrivateFiles(ctx, project.root, project.reusedPrivateArtifacts); err != nil {
						return err
					}
				}
				if len(project.privateSourceTargets) > 0 {
					if err := source.VerifyLifecyclePrivateFiles(ctx, project.root, project.privateSourceTargets); err != nil {
						return err
					}
				}
				return source.VerifyLifecyclePrivateStorage(ctx, project.root, stateformat.Directory)
			}, beforeFile)
			outcome.Status = state
			outcome.OperationCommitted = state == "applied" || state == "applied-private-cleanup-required"
			if err == nil {
				outcome.OperationCommitted = true
				maintenance := maintainChangeArtifacts(ctx, store, id, files, options, true, nil)
				outcome.ArtifactMaintenance = &maintenance
			}
			return err
		}
		err = run()
		store.Close()
		result.Projects = append(result.Projects, outcome)
		if err != nil {
			return result, err
		}
	}
	result.Status = "applied"
	return result, ctx.Err()
}
