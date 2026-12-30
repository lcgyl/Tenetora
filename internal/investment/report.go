// Package investment describes actual pinned Git commit composition. Commit
// counts are review hints, never effort, user benefit or execution authority.
package investment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const MaxHistory = 20000

var monthPattern = lazypattern.New(`^[0-9]{4}-(0[1-9]|1[0-2])$`)
var commitPattern = lazypattern.New(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
var conventional = lazypattern.New(`^([a-z]+)(\([^)]*\))?!?:`)
var categories = []string{"capability", "distribution", "debt", "repair", "unknown"}

type Options struct {
	Month, Revision, ReviewFile string
}
type Item struct {
	Commit              string    `json:"commit"`
	CommittedAt         time.Time `json:"committed_at"`
	TypeHint            string    `json:"type_hint"`
	ChangedFiles        int       `json:"changed_files"`
	SuggestedCategories []string  `json:"suggested_categories"`
	ReviewStatus        string    `json:"review_status"`
	ReviewedCategories  []string  `json:"reviewed_categories,omitempty"`
	ReviewerKind        string    `json:"reviewer_kind,omitempty"`
	ReviewReason        string    `json:"review_reason,omitempty"`
}
type SampledReview struct {
	Annotated          int            `json:"annotated"`
	ByReviewerKind     map[string]int `json:"by_reviewer_kind"`
	ReviewerProvenance string         `json:"reviewer_provenance"`
	SourceSHA256       *string        `json:"source_sha256"`
	SampleStrategy     string         `json:"sample_strategy"`
	Samples            []Item         `json:"samples"`
}
type Report struct {
	Format              string         `json:"format"`
	Version             int            `json:"version"`
	Status              string         `json:"status"`
	ReadOnly            bool           `json:"read_only"`
	Month               string         `json:"month"`
	Timezone            string         `json:"timezone"`
	SubjectHead         string         `json:"subject_head"`
	Unit                string         `json:"unit"`
	CommitsObserved     int            `json:"commits_observed"`
	HistoryTruncated    bool           `json:"history_truncated"`
	ExclusiveCounts     map[string]int `json:"exclusive_counts"`
	CategoryMemberships map[string]int `json:"category_memberships"`
	SampledReview       SampledReview  `json:"sampled_review"`
	Items               []Item         `json:"items"`
	EffortHours         *float64       `json:"effort_hours"`
	BusinessValue       *float64       `json:"business_value"`
	Limitations         []string       `json:"limitations"`
}

type boundedBuffer struct {
	bytes.Buffer
	exceeded bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 16*1024*1024 {
		b.exceeded = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

func git(ctx context.Context, root string, check func() error, args ...string) ([]byte, error) {
	if err := check(); err != nil {
		return nil, err
	}
	operation, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	base := []string{"--no-pager", "--no-replace-objects", "--no-optional-locks", "--literal-pathspecs", "-C", root, "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", "-c", "log.showSignature=false"}
	command := exec.CommandContext(operation, "git", append(base, args...)...)
	command.Env = append(source.OfflineGitEnv(source.RepositoryEnv()), "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
	var output boundedBuffer
	command.Stdout, command.Stderr = &output, nil
	if err := command.Run(); err != nil || output.exceeded {
		return nil, errors.New("monthly report requires readable local Git history within the output limit")
	}
	if err := check(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func classify(kind string, paths []string) []string {
	labels := map[string]bool{}
	for _, path := range paths {
		if slices.Contains([]string{"install.sh", "install.ps1", ".gitlab-ci.yml"}, path) || hasPrefix(path, []string{".github/", ".claude-plugin/", ".codex-plugin/", ".zcode-plugin/", "scripts/package-", "scripts/publish-", "scripts/install-", "scripts/package_", "scripts/publish_", "scripts/install_"}) {
			labels["distribution"] = true
		}
		if kind == "feat" && hasPrefix(path, []string{"skills/", "cli/", "hooks/"}) {
			labels["capability"] = true
		}
	}
	if kind == "refactor" {
		labels["debt"] = true
	}
	if kind == "fix" || kind == "revert" {
		labels["repair"] = true
	}
	if len(labels) == 0 {
		return []string{"unknown"}
	}
	result := []string{}
	for label := range labels {
		result = append(result, label)
	}
	slices.Sort(result)
	return result
}
func hasPrefix(value string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

// Monthly resolves the revision once, then reads only that immutable object
// graph. No checkout, index change, external diff, lazy fetch or raw subject
// projection occurs. Annotation identity is exact month + observed commit.
func Monthly(ctx context.Context, root string, options Options) (Report, error) {
	result := Report{Format: "tenetora-go-investment-v1", Version: 1, ReadOnly: true, Month: options.Month, Timezone: "UTC", Unit: "non-merge commits reachable from observed HEAD; uncommitted work excluded", Items: []Item{}, ExclusiveCounts: map[string]int{}, CategoryMemberships: map[string]int{}, SampledReview: SampledReview{ByReviewerKind: map[string]int{}, ReviewerProvenance: "caller-declared", SampleStrategy: "first five and last five chronological commits; descriptive, not statistically representative", Samples: []Item{}}, Limitations: []string{"path and conventional type labels are heuristic review hints", "multi counts preserve multiple categories; memberships may exceed commit totals", "commit counts do not measure time, effort, user benefit or causal effects", "no roadmap threshold, automatic task, network report or state update is created"}}
	if !monthPattern.MatchString(options.Month) {
		return result, errors.New("month must use a valid YYYY-MM")
	}
	start, err := time.Parse("2006-01", options.Month)
	if err != nil || start.Year() < 1 {
		return result, errors.New("month must use a valid YYYY-MM")
	}
	end := start.AddDate(0, 1, 0)
	store, err := governance.OpenProjectRoot(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	selected, err := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return result, err
	}
	defer selected.Close()
	var reviewInput *selectedReview
	if options.ReviewFile != "" {
		reviewInput, err = selectReview(ctx, options.ReviewFile)
		if err != nil {
			return result, err
		}
		defer reviewInput.close()
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := selected.CheckDirectory(ctx, store, "."); err != nil {
			return err
		}
		if reviewInput != nil {
			return reviewInput.check(ctx)
		}
		return nil
	}
	run := func(args ...string) ([]byte, error) {
		raw, err := git(ctx, store.Path(), check, args...)
		if err != nil {
			// Keep the existing Git runner/budget unchanged, but check the
			// original inputs even when the process itself could not finish.
			err = errors.Join(err, check())
		}
		return raw, err
	}
	revision := options.Revision
	if revision == "" {
		revision = "HEAD"
	}
	if len(revision) > 256 || strings.ContainsAny(revision, "\x00\r\n") {
		return result, errors.New("invalid pinned Git revision")
	}
	raw, err := run("rev-parse", "--verify", "--end-of-options", revision+"^{commit}")
	if err != nil {
		return result, err
	}
	result.SubjectHead = strings.TrimSpace(string(raw))
	if !commitPattern.MatchString(result.SubjectHead) {
		return result, errors.New("Git returned an invalid commit identity")
	}
	// Subjects may contain literal NUL bytes in Git objects. Keep them out of
	// the record framing so commit text cannot manufacture another history row.
	raw, err = run("log", "--no-merges", "--no-show-signature", "--no-notes", "--no-decorate", "-"+strconv.Itoa(MaxHistory+1), "-z", "--format=%H%x00%ct", result.SubjectHead, "--")
	if err != nil {
		return result, err
	}
	fields := bytes.Split(raw, []byte{0})
	if len(fields) > 0 && len(fields[len(fields)-1]) == 0 {
		fields = fields[:len(fields)-1]
	}
	if len(fields)%2 != 0 {
		return result, errors.New("unexpected Git history format")
	}
	result.HistoryTruncated = len(fields)/2 > MaxHistory
	count := min(len(fields)/2, MaxHistory)
	for index := 0; index < count; index++ {
		sha := string(fields[index*2])
		seconds, parseErr := strconv.ParseInt(string(fields[index*2+1]), 10, 64)
		if !commitPattern.MatchString(sha) || parseErr != nil {
			return result, errors.New("unexpected Git history metadata")
		}
		when := time.Unix(seconds, 0).UTC()
		if when.Before(start) || !when.Before(end) {
			continue
		}
		pathsRaw, err := run("diff-tree", "--root", "--no-commit-id", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-only", "-r", "-z", sha, "--")
		if err != nil {
			return result, err
		}
		paths := []string{}
		for _, path := range bytes.Split(pathsRaw, []byte{0}) {
			if len(path) > 0 {
				paths = append(paths, string(path))
			}
		}
		kind := "unknown"
		subject, err := run("show", "--no-show-signature", "--no-notes", "--no-patch", "--format=%s", sha, "--")
		if err != nil {
			return result, err
		}
		match := conventional.FindSubmatch(subject)
		if len(match) > 1 && slices.Contains([]string{"feat", "fix", "docs", "chore", "test", "refactor", "ci", "build", "perf", "revert"}, string(match[1])) {
			kind = string(match[1])
		}
		result.Items = append(result.Items, Item{Commit: sha, CommittedAt: when, TypeHint: kind, ChangedFiles: len(paths), SuggestedCategories: classify(kind, paths), ReviewStatus: "unreviewed"})
	}
	slices.SortFunc(result.Items, func(a, b Item) int {
		if compared := a.CommittedAt.Compare(b.CommittedAt); compared != 0 {
			return compared
		}
		return strings.Compare(a.Commit, b.Commit)
	})
	if reviewInput != nil {
		if err := annotate(ctx, &result, reviewInput); err != nil {
			return result, err
		}
	}
	for _, item := range result.Items {
		labels := item.SuggestedCategories
		if item.ReviewStatus == "annotated" {
			labels = item.ReviewedCategories
			result.SampledReview.Annotated++
			result.SampledReview.ByReviewerKind[item.ReviewerKind]++
		}
		for _, category := range labels {
			result.CategoryMemberships[category]++
		}
		if len(labels) == 1 {
			result.ExclusiveCounts[labels[0]]++
		} else {
			result.ExclusiveCounts["multi"]++
		}
	}
	result.CommitsObserved, result.Status = len(result.Items), "ready"
	if len(result.Items) == 0 {
		result.Status = "empty"
	}
	if result.HistoryTruncated {
		result.Status = "partial"
	}
	result.SampledReview.Samples = slices.Clone(result.Items)
	if len(result.Items) > 10 {
		result.SampledReview.Samples = append(slices.Clone(result.Items[:5]), result.Items[len(result.Items)-5:]...)
	}
	return result, check()
}

type annotation struct {
	Commit       string   `json:"commit"`
	Categories   []string `json:"categories"`
	ReviewerKind string   `json:"reviewer_kind"`
	Reason       string   `json:"reason"`
}
type review struct {
	Month       string            `json:"month"`
	SubjectHead string            `json:"subject_head"`
	Reviews     []json.RawMessage `json:"reviews"`
}

func annotate(ctx context.Context, result *Report, selected *selectedReview) error {
	if err := selected.check(ctx); err != nil {
		return err
	}
	raw := selected.raw
	var data review
	if strictjson.DecodeFields(raw, &data, "month", "subject_head", "reviews") != nil || data.Month != result.Month || data.SubjectHead != result.SubjectHead || data.Reviews == nil || len(data.Reviews) > len(result.Items) {
		return errors.New("sampled review must match this month and exact observed HEAD")
	}
	seen := map[string]bool{}
	for _, rawAnnotation := range data.Reviews {
		var item annotation
		if strictjson.DecodeFields(rawAnnotation, &item, "commit", "categories", "reviewer_kind", "reason") != nil {
			return errors.New("review annotation needs exact non-null fields")
		}
		index := slices.IndexFunc(result.Items, func(value Item) bool { return value.Commit == item.Commit })
		if index < 0 || seen[item.Commit] || len(item.Categories) == 0 || !slices.Contains([]string{"human", "agent"}, item.ReviewerKind) || strings.TrimSpace(item.Reason) == "" || len(item.Reason) > 4096 {
			return errors.New("review identity, categories, reviewer kind or reason is invalid")
		}
		for _, category := range item.Categories {
			if !slices.Contains(categories, category) {
				return errors.New("review category is invalid")
			}
		}
		if slices.Contains(item.Categories, "unknown") && len(item.Categories) != 1 {
			return errors.New("unknown review category must remain separate")
		}
		seen[item.Commit] = true
		labels := slices.Clone(item.Categories)
		slices.Sort(labels)
		labels = slices.Compact(labels)
		selected := &result.Items[index]
		selected.ReviewStatus, selected.ReviewedCategories, selected.ReviewerKind = "annotated", labels, item.ReviewerKind
		reason := []rune(inputguard.RedactData(strings.TrimSpace(item.Reason)))
		selected.ReviewReason = string(reason[:min(len(reason), 400)])
	}
	if err := selected.check(ctx); err != nil {
		return errors.Join(err, errors.New("sampled review changed during observation"))
	}
	sum := sha256.Sum256(raw)
	value := hex.EncodeToString(sum[:])
	result.SampledReview.SourceSHA256 = &value
	return nil
}
