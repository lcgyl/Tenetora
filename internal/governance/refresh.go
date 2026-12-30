package governance

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type RefreshDefaultItem struct {
	Path           string `json:"path"`
	Status         string `json:"status"`
	Owner          string `json:"owner"`
	Origin         string `json:"origin"`
	ConflictStatus string `json:"conflict_status"`
	Diff           string `json:"diff"`
}

// RefreshDefaultsPreview is shipped data versus real project files, never an
// update candidate, semantic review decision or execution permission.
type RefreshDefaultsPreview struct {
	Format                 string               `json:"format"`
	Status                 string               `json:"status"`
	Code                   string               `json:"code,omitempty"`
	ReadOnly               bool                 `json:"read_only"`
	Applied                bool                 `json:"applied"`
	ProjectDefaultsVersion json.RawMessage      `json:"project_defaults_version"`
	RuntimeDefaultsVersion int                  `json:"runtime_defaults_version"`
	ReviewStatus           string               `json:"review_status"`
	Profile                string               `json:"profile"`
	Items                  []RefreshDefaultItem `json:"items"`
	PreservedProjectRules  []string             `json:"preserved_project_rules"`
	Assurance              string               `json:"assurance"`
}

func refreshPendingReview(fields map[string]json.RawMessage, revision int) bool {
	var review map[string]json.RawMessage
	if strictjson.Decode(fields["defaults_review"], &review) != nil || review == nil || stringField(review, "status") != "audit-pending" {
		return false
	}
	var version int
	return json.Unmarshal(review["version"], &version) == nil && version >= revision
}

// PendingProjectDefaults reads only the canonical manifest for an upgrade
// reminder. An unreadable manifest in an ordinary project is unrecorded.
func PendingProjectDefaults(ctx context.Context, root string, revision int) (recorded *int, auditPending, pending bool) {
	if revision < 1 || ctx.Err() != nil {
		return nil, false, false
	}
	store, err := safeio.Open(root)
	if err != nil {
		return nil, false, false
	}
	defer store.Close()
	mode, err := store.EntryKind(Canonical)
	if err != nil || !mode.IsDir() {
		return nil, false, false
	}
	var fields map[string]json.RawMessage
	raw, err := store.ReadFile(Canonical+"/manifest.json", strictjson.MaxBytes)
	if err != nil || strictjson.Decode(raw, &fields) != nil {
		return nil, false, true
	}
	var version *int
	if json.Unmarshal(fields["defaults_version"], &version) != nil {
		version = nil
	}
	if version != nil && *version >= revision {
		return version, false, false
	}
	return version, refreshPendingReview(fields, revision), true
}

func refreshText(raw []byte) (string, error) {
	if !utf8.Valid(raw) {
		return "", errors.New("default preview target is not valid UTF-8")
	}
	// Python read_text uses universal-newline decoding. Preserve that text
	// comparison contract while leaving every original project byte untouched.
	return strings.ReplaceAll(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\r", "\n"), nil
}

func refreshPreservedRules(ctx context.Context, store *safeio.Store, proposed map[string]bool) ([]string, error) {
	paths := []string{}
	entries := 0
	var walk func(string, int) error
	walk = func(directory string, depth int) error {
		if depth > 64 {
			return errors.New("preserved rule inventory exceeds depth bound")
		}
		children, err := store.ReadDirBounded(ctx, directory, 10000-entries)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		entries += len(children)
		for _, entry := range children {
			if err := ctx.Err(); err != nil {
				return err
			}
			relative := directory + "/" + entry.Name()
			if entry.IsDir() {
				if _, err := store.EntryKind(relative); err != nil {
					return err
				}
				if err := walk(relative, depth+1); err != nil {
					return err
				}
			} else if strings.HasSuffix(entry.Name(), ".md") {
				if !validReference(relative) {
					return errors.New("preserved rule filename cannot be represented")
				}
				mode, err := store.EntryKind(relative)
				if err != nil || !mode.IsRegular() {
					return errors.New("preserved project rule is unsafe or unavailable")
				}
				if !proposed[relative] {
					paths = append(paths, relative)
				}
			}
		}
		return ctx.Err()
	}
	if err := walk(Canonical+"/rules", 0); err != nil {
		return nil, err
	}
	slices.Sort(paths)
	return paths, nil
}

// PreviewRefreshDefaults implements refresh --preview without invoking any
// writing initialization/candidate path. Existing partial governance metadata
// can be inspected; malformed/redirected metadata and selected files refuse.
func PreviewRefreshDefaults(ctx context.Context, root, requestedProfile string) (RefreshDefaultsPreview, error) {
	value := RefreshDefaultsPreview{Format: "tenetora-go-refresh-defaults-preview-v1", Status: "fail", Code: "defaults-preview-invalid", ProjectDefaultsVersion: json.RawMessage("null"), Items: []RefreshDefaultItem{}, PreservedProjectRules: []string{}}
	if err := ctx.Err(); err != nil {
		return value, err
	}
	if !slices.Contains([]string{"", "full", "minimal"}, requestedProfile) {
		return value, errors.New("default preview profile must be full or minimal")
	}
	store, err := safeio.Open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	mode, err := store.EntryKind(Canonical)
	if err != nil || !mode.IsDir() {
		return value, errors.New("default preview requires existing ordinary project governance")
	}
	fields := map[string]json.RawMessage{}
	if raw, err := store.ReadFile(Canonical+"/manifest.json", strictjson.MaxBytes); err == nil {
		if strictjson.Decode(raw, &fields) != nil || fields == nil {
			return value, errors.New("existing governance manifest is not a readable JSON object")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return value, err
	}
	profile, err := previewProfile(store, classification("canonical", "preview-only"), InitOptions{Profile: requestedProfile})
	if err != nil {
		return value, err
	}
	revision, defaults, err := tenetora.ProjectDefaultPack()
	if err != nil {
		return value, err
	}
	// Frozen default_rule_payloads classifies rule ownership only. Other pack
	// surfaces still get candidates, but must not acquire a default-rule origin
	// merely because their path appears in the broader shipped manifest.
	ownershipDefaults := map[string][]byte{}
	for relative, content := range defaults {
		if strings.HasPrefix(relative, Canonical+"/rules/") {
			ownershipDefaults[relative] = content
		}
	}
	value.RuntimeDefaultsVersion, value.Profile, value.ReviewStatus = revision, profile, "not-pending"
	if raw, present := fields["defaults_version"]; present {
		value.ProjectDefaultsVersion = append(json.RawMessage{}, raw...)
	}
	if refreshPendingReview(fields, revision) {
		value.ReviewStatus = "audit-pending"
	}
	paths := []string{}
	for relative := range defaults {
		if profile != "minimal" || minimalDefaults[relative] {
			paths = append(paths, relative)
		}
	}
	slices.Sort(paths)
	proposed := map[string]bool{}
	readBytes := 0
	for _, relative := range paths {
		if err := ctx.Err(); err != nil {
			return value, err
		}
		if !validReference(relative) {
			return value, errors.New("shipped default target is invalid")
		}
		before, _, exists, err := readInitVersion(store, relative)
		if err != nil {
			return value, err
		}
		readBytes += len(before)
		if readBytes > 8*1024*1024 {
			return value, errors.New("default preview exceeds its source budget")
		}
		current, err := refreshText(before)
		if err != nil {
			return value, err
		}
		candidate, err := refreshText(defaults[relative])
		if err != nil {
			return value, err
		}
		ownership := ruleOwnership(relative, current, ownershipDefaults)
		item := RefreshDefaultItem{Path: relative, Status: "unchanged", Owner: ownership["owner"].(string), Origin: ownership["origin"].(string), ConflictStatus: "none"}
		if !exists {
			item.Status = "missing"
		} else if current != candidate {
			item.Status, item.ConflictStatus = "changed", "needs-semantic-review"
		}
		if item.Status != "unchanged" {
			item.Diff = string(wholeFilePatch(relative, []byte(current), []byte(candidate)))
			item.Diff = strings.Replace(item.Diff, "+++ generated/"+relative+"\n", "+++ "+relative+" (shipped candidate)\n", 1)
		}
		value.Items = append(value.Items, item)
		proposed[relative] = true
	}
	value.PreservedProjectRules, err = refreshPreservedRules(ctx, store, proposed)
	if err != nil {
		return value, err
	}
	value.Assurance = "Text differences and ownership hints; conflicts require semantic review. No approval or update is recorded."
	value.Status, value.Code, value.ReadOnly = "pass", "", true
	encoded, err := json.Marshal(value)
	if err != nil || len(encoded) > 16*1024*1024 {
		value.Status, value.Code, value.ReadOnly = "fail", "defaults-preview-invalid", false
		return value, errors.New("default preview exceeds its output budget")
	}
	if err := ctx.Err(); err != nil {
		value.Status, value.Code, value.ReadOnly = "fail", "defaults-preview-invalid", false
		return value, err
	}
	return value, nil
}

func refreshInitOptions(ctx context.Context, root string, options InitOptions) (InitOptions, error) {
	return refreshInitOptionsMode(ctx, root, options, false)
}

func refreshInitOptionsMode(ctx context.Context, root string, options InitOptions, deferAuto bool) (InitOptions, error) {
	if err := ctx.Err(); err != nil {
		return options, err
	}
	if options.UpdateStrategy == "" {
		options.UpdateStrategy = "diff"
	}
	if !slices.Contains([]string{"diff", "backup", "merge", "replace"}, options.UpdateStrategy) {
		return options, errors.New("refresh strategy must be diff, backup, merge or replace")
	}
	if options.Migrate == "" {
		options.Migrate = "plan"
	}
	if options.Entrypoints == "" {
		options.Entrypoints = "plan"
	}
	if options.SkipGlobal || !options.IncludeGlobal {
		options.IncludeGlobal, options.SkipGlobal = false, true
	}
	if options.Gitignore == "" || options.Gitignore == "auto" {
		if deferAuto {
			options.Gitignore, options.deferRefreshGitignore = "auto", true
			return options, nil
		}
		options.Gitignore = "no"
		store, err := safeio.Open(root)
		if err != nil {
			return options, err
		}
		defer store.Close()
		raw, err := store.ReadFile(".gitignore", maxInitFileBytes)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return options, err
		}
		for _, line := range strings.Split(strings.ToValidUTF8(string(raw), ""), "\n") {
			if strings.TrimRight(strings.TrimSpace(line), "/") == Canonical {
				options.Gitignore = "yes"
				break
			}
		}
	} else if options.Gitignore != "yes" && options.Gitignore != "no" {
		return options, errors.New("refresh gitignore must be auto, yes or no")
	}
	return options, nil
}

// PreviewRefresh reuses the normal initialization plan with refresh defaults.
// It differs from shipped-default preview: it describes an eventual normal
// strategy application, including candidates/reports, but writes none itself.
func PreviewRefresh(ctx context.Context, root string, options InitOptions) (InitPreview, error) {
	resolved, err := refreshInitOptions(ctx, root, options)
	if err != nil {
		return InitPreview{}, err
	}
	return PreviewInitialization(ctx, root, resolved)
}

// Refresh applies the original normal strategy through the accepted native
// initialization transaction and its root/source/privacy/recovery fences.
// It never resolves a user home or broadens source scope on its own.
func Refresh(ctx context.Context, root string, options InitOptions, now time.Time) (InitResult, error) {
	resolved, err := refreshInitOptionsMode(ctx, root, options, true)
	if err != nil {
		return InitResult{}, err
	}
	return Initialize(ctx, root, resolved, now)
}
