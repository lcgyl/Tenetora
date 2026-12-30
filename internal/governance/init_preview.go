package governance

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
)

type InitOptions struct {
	ToolsSpecified                                                                                   bool
	Mode, Tools, RepositoryScope, Gitignore, Migrate, Entrypoints, Defaults, Profile, UpdateStrategy string
	UserHome                                                                                         string
	ManagedHome                                                                                      string
	migrationBoundary                                                                                func(string) error
	deferRefreshGitignore                                                                            bool
	IncludeGlobal, SkipGlobal, AllowMixed, Force                                                     bool
}
type InitProjectPreview struct {
	ArtifactMaintenance    *ChangeMaintenance   `json:"artifact_maintenance,omitempty"`
	Scope                  string               `json:"repository_scope"`
	RootSHA256             string               `json:"root_sha256"`
	Governance             Classification       `json:"governance"`
	Tools                  []string             `json:"tools"`
	Profile                string               `json:"profile"`
	Facts                  Evidence             `json:"facts"`
	Sources                []MigrationCandidate `json:"migration_sources"`
	Decisions              []string             `json:"decisions_required_before_apply"`
	SemanticReview         string               `json:"semantic_review"`
	Files                  []InitFileResult     `json:"files"`
	root                   string
	metadataInputs         map[string]string
	metadataLimits         map[string]int64
	reusedPrivateArtifacts []string
	candidateRefs          []string
	privateSourceTargets   []string
	harnessIgnored         bool
	rootInfo               fs.FileInfo
	rulePaths              []string
	moduleHints            []moduleUnitHint
	generationID           string
}
type InitPreview struct {
	BaselineWriteImplemented bool                 `json:"baseline_write_implemented"`
	Format                   string               `json:"format"`
	Status                   string               `json:"status"`
	Action                   string               `json:"action"`
	Projects                 []InitProjectPreview `json:"projects"`
	ApplyImplemented         bool                 `json:"apply_implemented"`
	AuthorizationEligible    bool                 `json:"authorization_eligible"`
}

func defaultInitOptions(options InitOptions) InitOptions {
	if options.Mode == "" {
		options.Mode = "auto"
	}
	if options.Tools == "" && !options.ToolsSpecified {
		options.Tools = "auto"
	}
	if options.RepositoryScope == "" {
		options.RepositoryScope = "ask"
	}
	if options.Gitignore == "" {
		options.Gitignore = "ask"
	}
	if options.Migrate == "" {
		options.Migrate = "ask"
	}
	if options.Entrypoints == "" {
		options.Entrypoints = "plan"
	}
	if options.Defaults == "" {
		options.Defaults = "missing"
	}
	if options.UpdateStrategy == "" {
		options.UpdateStrategy = "skip"
	}
	return options
}
func validateInitOptions(options InitOptions) error {
	gitignoreChoices := []string{"ask", "yes", "no"}
	if options.deferRefreshGitignore {
		gitignoreChoices = append(gitignoreChoices, "auto")
	}
	for _, item := range []struct {
		value   string
		allowed []string
	}{{options.Mode, []string{"auto", "extract", "scaffold"}}, {options.Gitignore, gitignoreChoices}, {options.Migrate, []string{"ask", "plan", "ignore", "transfer", "merge"}}, {options.Entrypoints, []string{"plan", "backup", "merge"}}, {options.Defaults, []string{"off", "missing", "suggest"}}, {options.UpdateStrategy, []string{"skip", "diff", "backup", "merge", "replace"}}} {
		if !slices.Contains(item.allowed, item.value) {
			return errors.New("invalid initialization option")
		}
	}
	if options.Profile != "" && !slices.Contains([]string{"full", "minimal"}, options.Profile) {
		return errors.New("invalid governance profile")
	}
	if options.Tools != "auto" {
		provided := false
		for _, name := range strings.Split(options.Tools, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if !toolName.MatchString(name) {
				return errors.New("invalid tool identity")
			}
			provided = true
		}
		if !provided {
			return errors.New("initialization tools must not be empty")
		}
	}
	scope := strings.TrimSpace(options.RepositoryScope)
	if !slices.Contains([]string{"ask", "parent", "root", ".", "all"}, scope) {
		for _, relative := range strings.Split(scope, ",") {
			relative = strings.TrimSpace(strings.ReplaceAll(relative, "\\", "/"))
			if !validReference(relative) || relative == "." {
				return errors.New("invalid selected repository scope")
			}
		}
	}
	return nil
}
func selectedInitTargets(ctx context.Context, root string, options InitOptions) (map[string]string, error) {
	selected := map[string]string{".": root}
	pending := []string{"."}
	count := 0
	for len(pending) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		relative := pending[0]
		pending = pending[1:]
		project := selected[relative]
		store, err := openClassificationRoot(project)
		if err != nil {
			return nil, err
		}
		var units []FactUnit
		if options.Mode == "scaffold" || relative != "." {
			units, err = repositoryFactUnits(ctx, project, store)
		} else {
			var inventory projectInventory
			inventory, err = inventoryProject(ctx, project, store)
			units = inventory.Units
		}
		for _, unit := range units {
			mode, inspectErr := store.EntryKind(unit.Path)
			if inspectErr != nil || !mode.IsDir() {
				continue
			}
			child := unit.Path
			if relative != "." {
				child = relative + "/" + unit.Path
			}
			if strings.Count(child, "/") >= 16 {
				store.Close()
				return nil, errors.New("repository scope discovery exceeds depth bound")
			}
			if _, exists := selected[child]; !exists {
				selected[child] = filepath.Join(project, filepath.FromSlash(unit.Path))
				pending = append(pending, child)
				count++
				if count > 128 {
					store.Close()
					return nil, errors.New("repository scope discovery exceeds repository bound")
				}
			}
		}
		store.Close()
		if err != nil {
			return nil, err
		}
	}
	request := strings.TrimSpace(options.RepositoryScope)
	if slices.Contains([]string{"parent", "root", "."}, request) {
		return map[string]string{".": root}, nil
	}
	if request == "ask" || request == "" {
		if len(selected) > 1 {
			return nil, errors.New("independent repositories require explicit --repository-scope parent|all|<paths> before initialization")
		}
		return selected, nil
	}
	if request == "all" {
		return selected, nil
	}
	result := map[string]string{}
	for _, relative := range strings.Split(request, ",") {
		relative = strings.TrimSpace(strings.ReplaceAll(relative, "\\", "/"))
		if !validReference(relative) || relative == "." {
			return nil, errors.New("invalid selected repository scope")
		}
		project, known := selected[relative]
		if !known {
			return nil, errors.New("selected repository is not a discovered independent scope")
		}
		result[relative] = project
	}
	return result, nil
}

var toolName = lazypattern.New(`^[a-z][a-z0-9_-]{0,63}$`)

func detectedTools(store *safeio.Store, raw, home string) ([]string, error) {
	result := []string{"generic"}
	if raw != "auto" {
		for _, name := range strings.Split(raw, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if !toolName.MatchString(name) {
				return nil, errors.New("invalid tool identity")
			}
			result = append(result, name)
		}
		return uniqueSorted(result), nil
	}
	for _, item := range []struct {
		tool    string
		signals []string
	}{{"codex", []string{"AGENTS.md"}}, {"claude", []string{"CLAUDE.md", ".claude"}}, {"cursor", []string{".cursor"}}, {"opencode", []string{"opencode.json", ".opencode", "opencode.toml"}}, {"pi", []string{".pi"}}, {"zcode", []string{".zcode"}}} {
		found := false
		for _, relative := range item.signals {
			if _, err := store.EntryKind(relative); err == nil {
				found = true
			}
		}
		if _, err := exec.LookPath(item.tool); err == nil {
			found = true
		}
		if item.tool == "zcode" && os.Getenv("ZCODE_HOME") != "" {
			found = true
		}
		if home != "" && (item.tool == "pi" || item.tool == "zcode") {
			if selected, err := openClassificationRoot(home); err == nil {
				if _, err := selected.EntryKind("." + item.tool); err == nil {
					found = true
				}
				if item.tool == "zcode" {
					if _, err := selected.EntryKind("Library/Application Support/ZCode"); err == nil {
						found = true
					}
				}
				selected.Close()
			}
		}
		if found {
			result = append(result, item.tool)
		}
	}
	return uniqueSorted(result), nil
}
func previewProfile(store *safeio.Store, classification Classification, options InitOptions) (string, error) {
	directory := Canonical
	if classification.Status == "legacy-owned" || options.AllowMixed && (classification.Status == "legacy-mixed" || classification.Status == "legacy-ambiguous") {
		directory = Legacy
	}
	fields := objectAt(store, directory+"/profile.json")
	if fields == nil {
		if _, err := store.EntryKind(directory + "/profile.json"); err == nil || !errors.Is(err, fs.ErrNotExist) {
			return "", errors.New("existing governance profile is invalid or unsafe")
		}
		if options.Profile != "" {
			return options.Profile, nil
		}
		return "full", nil
	}
	saved := stringField(fields, "profile")
	if !slices.Contains([]string{"full", "minimal"}, saved) {
		return "", errors.New("existing governance profile is invalid")
	}
	if options.Profile != "" {
		return options.Profile, nil
	}
	return saved, nil
}

// PreviewInitialization is the actual read-only producer/consumer chain. It
// records unresolved choices; generation is never reported as semantic review.
func PreviewInitialization(ctx context.Context, root string, options InitOptions) (InitPreview, error) {
	if options.ToolsSpecified && options.Tools == "" {
		options.Tools = "generic"
	}
	return previewInitialization(ctx, root, options, nil)
}
func previewInitialization(ctx context.Context, root string, options InitOptions, pins map[string]*os.File) (InitPreview, error) {
	value := InitPreview{Format: "tenetora-go-init-preview-v1", Status: "planned", Action: "preview", Projects: []InitProjectPreview{}}
	value.BaselineWriteImplemented = true
	value.ApplyImplemented = true
	options = defaultInitOptions(options)
	if err := validateInitOptions(options); err != nil {
		return value, err
	}
	targets, err := selectedInitTargets(ctx, root, options)
	if err != nil {
		return value, err
	}
	names := []string{}
	for name := range targets {
		names = append(names, name)
	}
	slices.Sort(names)
	encodedBytes, retainedSourceBytes := 0, 0
	for _, name := range names {
		project := targets[name]
		store, err := openClassificationRoot(project)
		if err != nil {
			return value, err
		}
		if pins != nil {
			file, err := os.Open(store.Path())
			if err != nil {
				store.Close()
				return value, err
			}
			actual, actualErr := file.Stat()
			selected, selectedErr := store.RootInfo()
			if actualErr != nil || selectedErr != nil || !os.SameFile(actual, selected) {
				file.Close()
				store.Close()
				return value, errors.New("initialization preview root changed while pinning")
			}
			pins[name] = file
		}
		classification, err := Classify(ctx, project, "")
		if err != nil {
			store.Close()
			return value, err
		}
		tools, err := detectedTools(store, options.Tools, options.UserHome)
		if err != nil {
			store.Close()
			return value, err
		}
		profile, err := previewProfile(store, classification, options)
		if err != nil {
			store.Close()
			return value, err
		}
		fingerprint := store.Fingerprint()
		rootInfo, err := os.Stat(project)
		if err != nil {
			store.Close()
			return value, err
		}
		metadataInputs := map[string]string{}
		for _, relative := range []string{Canonical + "/manifest.json", Canonical + "/profile.json"} {
			raw, readErr := store.ReadFile(relative, 1024*1024)
			if readErr == nil {
				metadataInputs[relative] = digest(raw)
			} else if errors.Is(readErr, fs.ErrNotExist) {
				metadataInputs[relative] = ""
			} else {
				store.Close()
				return value, readErr
			}
		}
		moduleHints, err := readModuleUnitHints(store, metadataInputs)
		store.Close()
		if err != nil {
			return value, err
		}
		facts, err := CollectFacts(ctx, project, options.Mode)
		if err != nil {
			return value, err
		}
		facts.RepositoryScope = name
		sources, err := CollectMigrationSources(ctx, project, SourceInventoryOptions{options.IncludeGlobal && !options.SkipGlobal, options.UserHome})
		if err != nil {
			return value, err
		}
		decisions := []string{}
		if options.Gitignore == "ask" {
			decisions = append(decisions, "gitignore yes|no")
		}
		if options.Migrate == "ask" && len(sources) > 0 {
			decisions = append(decisions, "migrate plan|ignore|transfer|merge")
		}
		if classification.Status == "legacy-mixed" || classification.Status == "legacy-ambiguous" {
			if !options.AllowMixed {
				decisions = append(decisions, "review mixed legacy ownership before explicit override")
			}
		}
		projectPreview := InitProjectPreview{Scope: name, RootSHA256: fingerprint, Governance: classification, Tools: tools, Profile: profile, Facts: facts, Sources: sources, Decisions: decisions, SemanticReview: "required; not established by file generation", root: project, metadataInputs: metadataInputs, rootInfo: rootInfo}
		projectPreview.moduleHints = moduleHints
		previewID := "ginit-" + fingerprint[:32]
		projectPreview.generationID = previewID
		var existing *Manifest
		if raw, readErr := storePreviewManifest(project); readErr == nil {
			manifest, parseErr := ParseManifest(raw)
			if parseErr == nil {
				existing = &manifest
			}
		}
		selectedStore, err := openClassificationRoot(project)
		if err != nil {
			return value, err
		}
		baseline, _, actions, planErr := buildInitWritePlan(ctx, selectedStore, &projectPreview, options, time.Now(), previewID, existing)
		if planErr != nil {
			selectedStore.Close()
			return value, planErr
		}
		projectPreview.Files = append([]InitFileResult{{Path: Canonical + "/.gitignore", Action: "ensure-native-private-protection"}}, actions...)
		maintenance := maintainChangeArtifacts(ctx, selectedStore, previewID, baseline, options, false, nil)
		selectedStore.Close()
		projectPreview.ArtifactMaintenance = &maintenance
		for _, source := range sources {
			retainedSourceBytes += len(source.body)
		}
		encoded, err := json.Marshal(projectPreview)
		if err != nil {
			return value, err
		}
		encodedBytes += len(encoded)
		if retainedSourceBytes > 8*1024*1024 || encodedBytes > 16*1024*1024 {
			return value, errors.New("combined repository preview exceeds its source or output budget")
		}
		value.Projects = append(value.Projects, projectPreview)
	}
	return value, ctx.Err()
}

func storePreviewManifest(root string) ([]byte, error) {
	store, err := openClassificationRoot(root)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	return store.ReadFile(Canonical+"/manifest.json", 1024*1024)
}
