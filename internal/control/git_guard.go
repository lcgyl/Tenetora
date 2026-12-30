package control

import (
	"context"
	"errors"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"slices"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

type GitReview struct {
	Status         string   `json:"status"`
	Code           string   `json:"code"`
	DispatchID     string   `json:"dispatch_id,omitempty"`
	ContractStatus string   `json:"contract_status,omitempty"`
	Assurance      string   `json:"review_assurance"`
	RebindEligible bool     `json:"rebind_eligible"`
	DeltaPaths     []string `json:"review_delta_paths"`
	ReviewScope    []string `json:"review_scope,omitempty"`
	RebindArgs     []string `json:"rebind_args,omitempty"`
	RebindCommand  string   `json:"rebind_command,omitempty"`
}

func quoteRebindArgForOS(value string, windows bool) string {
	if windows {
		return strconv.Quote(value)
	}
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func quoteRebindArg(value string) string {
	return quoteRebindArgForOS(value, runtime.GOOS == "windows")
}

func rebindCommand(trigger, gitPath string) ([]string, string) {
	if trigger == "" {
		trigger = "commit"
	}
	if gitPath == "" {
		gitPath = "."
	}
	args := []string{"tenetora", "delegation", "--review-rebind", "--trigger", trigger, "--git-path", gitPath}
	parts := make([]string, 0, len(args))
	for _, arg := range args {
		parts = append(parts, quoteRebindArg(arg))
	}
	return args, strings.Join(parts, " ")
}

// CheckGitReview consumes semantic control state. Host lifecycle observations
// and an unavailable/scoped/prompt-only review never become full independent
// approval. The result is advisory, matching the existing Git guard policy.
func CheckGitReview(ctx context.Context, root string, subject source.GuardSubject) (GitReview, error) {
	value := GitReview{Status: "warn", Code: "independent-review-not-recorded", Assurance: "declaration-not-attested-worker", DeltaPaths: []string{}}
	store, err := safeio.Open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	if subject.ProjectSHA256 != store.Fingerprint() || subject.TargetSHA256 != store.Fingerprint() {
		value.Code = "independent-review-scope-unavailable"
		return value, nil
	}

	var stateDigest string
	record, err := loadControlQuery(ctx, store, &stateDigest, nil)
	if err != nil {
		return value, err
	}
	review := record.Review
	if review.Status == "idle" {
		return value, nil
	}
	value.DispatchID = review.ActiveDispatchID
	if review.Subject.Kind == "unbound" {
		value.Code = "independent-review-unbound"
		return value, nil
	}
	if review.Subject.ProjectSHA256 != subject.TargetSHA256 || review.Subject.GitPath != "." {
		value.Code = "independent-review-stale"
		return value, nil
	}
	if review.Subject.Fingerprint != subject.Review.Fingerprint {
		value.Code = "independent-review-stale"
		if review.Status == "passed" && review.Subject.ScopeBound {
			current, err := source.CaptureReview(root, ".", subject.Review.Kind, review.Subject.Scope)
			if err != nil {
				return value, err
			}
			if current.Fingerprint != subject.Review.Fingerprint {
				value.Code = "independent-review-subject-changed"
				return value, nil
			}
			if current.ScopeSHA256 == review.Subject.ScopeSHA256 {
				paths := map[string]bool{}
				for path := range review.Subject.Entries {
					paths[path] = true
				}
				for path := range current.Entries {
					paths[path] = true
				}
				for path := range paths {
					if review.Subject.Entries[path] != current.Entries[path] {
						value.DeltaPaths = append(value.DeltaPaths, path)
					}
				}
				sort.Strings(value.DeltaPaths)
				if len(value.DeltaPaths) > 0 && len(value.DeltaPaths) <= 2000 {
					value.Code = "independent-review-rebind-eligible"
					value.RebindEligible = true
					value.ReviewScope = slices.Clone(review.Subject.Scope)
					trigger := "commit"
					if index := dispatchIndex(record, review.ActiveDispatchID); index >= 0 && record.Dispatches[index].Trigger != "" {
						trigger = record.Dispatches[index].Trigger
					}
					value.RebindArgs, value.RebindCommand = rebindCommand(trigger, review.Subject.GitPath)
				} else {
					value.DeltaPaths = []string{}
				}
			}
		}
	} else {
		index := dispatchIndex(record, review.ActiveDispatchID)
		if index < 0 {
			return value, errors.New("review semantic dispatch is missing")
		}
		dispatch := record.Dispatches[index]
		value.ContractStatus = dispatch.Resolution.ContractStatus
		switch review.Status {
		case "passed":
			if dispatch.Role != "code-reviewer" || dispatch.Association != "review-cycle" || dispatch.Status != "passed" {
				return value, errors.New("review semantic evidence is inconsistent")
			}
			switch {
			case review.Subject.ScopeBound:
				value.Code = "independent-review-passed-scoped"
			case dispatch.Resolution.ContractStatus == "soft-boundary":
				value.Code = "independent-review-passed-soft-boundary"
			case dispatch.Resolution.ContractStatus == "unknown":
				value.Code = "independent-review-passed-unknown-boundary"
			default:
				value.Status, value.Code = "pass", "independent-review-passed"
			}
		case "unavailable":
			value.Code = "independent-review-unavailable"
		default:
			value.Code = "independent-review-" + review.Status
		}
	}
	var finalDigest string
	if _, err := loadControlQuery(ctx, store, &finalDigest, nil); err != nil {
		return value, err
	}
	if finalDigest != stateDigest {
		value.Status, value.Code = "warn", "independent-review-state-changed"
		value.RebindEligible = false
		value.DeltaPaths = []string{}
	}
	return value, ctx.Err()
}
