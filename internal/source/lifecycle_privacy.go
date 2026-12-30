package source

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

type LifecyclePrivacyIndex struct {
	Paths                []string `json:"paths"`
	SHA                  string   `json:"sha256"`
	PolicySHA            string   `json:"policy_sha256,omitempty"`
	PolicyFenced         []string `json:"policy_fenced,omitempty"`
	RepositoryExcludeSHA string   `json:"repository_exclude_sha256,omitempty"`
}
type LifecyclePrivacyObservation struct {
	Private map[string]bool
	Index   LifecyclePrivacyIndex
}

func lifecyclePrivacyIndex(ctx context.Context, root string, paths []string) ([]byte, string, bool, error) {
	store, err := safeio.Open(root)
	if err != nil {
		return nil, "", false, err
	}
	defer store.Close()
	if _, err := gitContext(ctx, root, "rev-parse", "--show-toplevel"); err != nil {
		if _, markErr := store.EntryKind(".git"); errors.Is(markErr, fs.ErrNotExist) {
			return nil, reviewHash([]byte(store.Fingerprint() + "\x00no-git")), false, ctx.Err()
		}
		return nil, "", false, errors.New("Git privacy state cannot be inspected")
	}
	args := append([]string{"ls-files", "--stage", "-z", "--"}, paths...)
	raw, err := gitContext(ctx, root, args...)
	if err != nil {
		return nil, "", true, err
	}
	material := append([]byte(store.Fingerprint()+"\x00git\x00"), raw...)
	return raw, reviewHash(material), true, nil
}
func ValidateLifecyclePrivacyIndex(ctx context.Context, root string, expected LifecyclePrivacyIndex) error {
	if len(expected.Paths) == 0 {
		return nil
	}
	if len(expected.Paths) > 512 || len(expected.SHA) != 64 {
		return errors.New("invalid migration privacy index observation")
	}
	if expected.PolicySHA != "" && !reviewDigest.MatchString(expected.PolicySHA) {
		return errors.New("invalid migration privacy policy observation")
	}
	if expected.RepositoryExcludeSHA != "" && (expected.PolicySHA == "" || !reviewDigest.MatchString(expected.RepositoryExcludeSHA)) {
		return errors.New("invalid selected repository exclude observation")
	}
	if err := validateLifecyclePolicyFenced(expected.PolicyFenced); err != nil || expected.PolicySHA == "" && len(expected.PolicyFenced) != 0 {
		return errors.New("invalid migration caller-fenced policy observation")
	}
	for _, relative := range expected.Paths {
		if !CanonicalGitPath(relative) {
			return errors.New("invalid migration privacy index path")
		}
	}
	_, actual, _, err := lifecyclePrivacyIndex(ctx, root, expected.Paths)
	if err != nil {
		return err
	}
	if actual != expected.SHA {
		return errors.New("selected source Git index changed during migration")
	}
	if expected.PolicySHA != "" {
		actualPolicy, err := lifecycleIgnorePolicy(ctx, root, expected.PolicyFenced, expected.RepositoryExcludeSHA)
		if err != nil {
			return err
		}
		if actualPolicy != expected.PolicySHA {
			return errors.New("external Git ignore policy changed during migration")
		}
	}
	return nil
}

// LifecyclePrivacy observes actual ignored, untracked source files. It never
// treats a Git failure as a non-match, reads selected source bodies, or changes
// the index. External ignore inputs are bounded read-only policy observations.
func LifecyclePrivacy(ctx context.Context, root string, paths []string) (map[string]bool, error) {
	observation, err := ObserveLifecyclePrivacy(ctx, root, paths)
	return observation.Private, err
}
func ObserveLifecyclePrivacy(ctx context.Context, root string, paths []string) (LifecyclePrivacyObservation, error) {
	return ObserveLifecyclePrivacyWithFencedPolicies(ctx, root, paths, nil)
}

// ObserveLifecyclePrivacyWithFencedPolicies accepts only paths whose exact file
// versions the caller independently captured and will validate. This lets a
// lifecycle transaction rewrite its own ignore inputs without treating those
// expected writes as external drift. Unlisted files are never inferred safe.
func ObserveLifecyclePrivacyWithFencedPolicies(ctx context.Context, root string, paths, fencedPolicies []string) (LifecyclePrivacyObservation, error) {
	return ObserveLifecyclePrivacyWithRepositoryExclude(ctx, root, paths, fencedPolicies, "")
}

// ObserveLifecyclePrivacyWithRepositoryExclude leaves the exact selected
// repository-local policy file to its owning machine transaction. Git's
// actual source privacy and all other ignore inputs are still observed.
func ObserveLifecyclePrivacyWithRepositoryExclude(ctx context.Context, root string, paths, fencedPolicies []string, repositoryExclude string) (LifecyclePrivacyObservation, error) {
	result := map[string]bool{}
	observation := LifecyclePrivacyObservation{Private: result, Index: LifecyclePrivacyIndex{Paths: slices.Clone(paths)}}
	fenced := slices.Clone(fencedPolicies)
	slices.Sort(fenced)
	fenced = slices.Compact(fenced)
	if err := validateLifecyclePolicyFenced(fenced); err != nil {
		return observation, err
	}
	if len(paths) == 0 {
		return observation, nil
	}
	if len(paths) > 512 {
		return observation, errors.New("privacy selection exceeds bound")
	}
	for _, relative := range paths {
		if !CanonicalGitPath(relative) {
			return observation, errors.New("invalid privacy source path")
		}
	}
	rows, indexSHA, git, err := lifecyclePrivacyIndex(ctx, root, paths)
	if err != nil {
		return observation, err
	}
	observation.Index.SHA = indexSHA
	if !git {
		return observation, ctx.Err()
	}
	observation.Index.PolicyFenced = fenced
	if repositoryExclude != "" {
		selected, err := lifecyclePolicyCanonical(repositoryExclude)
		if err != nil || selected != repositoryExclude {
			return observation, errors.New("selected repository exclude is redirected")
		}
		observation.Index.RepositoryExcludeSHA = reviewHash([]byte(selected))
	}
	observation.Index.PolicySHA, err = lifecycleIgnorePolicy(ctx, root, fenced, observation.Index.RepositoryExcludeSHA)
	if err != nil {
		return observation, err
	}
	tracked := map[string]bool{}
	for _, record := range bytes.Split(rows, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		_, name, found := bytes.Cut(record, []byte{'\t'})
		if !found || !slices.Contains(paths, string(name)) {
			return observation, errors.New("unexpected scoped source index record")
		}
		tracked[string(name)] = true
	}
	raw, err := gitInputContextMode(ctx, root, []byte(strings.Join(paths, "\x00")+"\x00"), true, "check-ignore", "--no-index", "--stdin", "-z", "--verbose", "--non-matching")
	if err != nil {
		return observation, err
	}
	fields := bytes.Split(bytes.TrimSuffix(raw, []byte{0}), []byte{0})
	if len(fields) != 4*len(paths) {
		return observation, errors.New("incomplete Git privacy observation")
	}
	for n, relative := range paths {
		if string(fields[n*4+3]) != relative {
			return observation, errors.New("Git privacy source changed")
		}
		pattern := string(fields[n*4+2])
		if pattern == "" || strings.HasPrefix(pattern, "!") {
			continue
		}
		result[relative] = !tracked[relative]
	}
	if err := ValidateLifecyclePrivacyIndex(ctx, root, observation.Index); err != nil {
		return observation, err
	}
	return observation, ctx.Err()
}
