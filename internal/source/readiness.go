package source

import (
	"context"
	"errors"
	"strings"
)

// ReadinessSubject observes the selected real worktree. HEAD is the actual
// commit, not its parent list; review binding remains the production guard's.
type ReadinessSubject struct {
	Head    string
	Clean   bool
	Guard   GuardSubject
	Content ContentSnapshot
}

func CaptureReadinessSubject(ctx context.Context, root string) (ReadinessSubject, error) {
	value, project, _, err := captureReadinessLocation(ctx, root)
	if err != nil {
		return value, err
	}
	value.Guard, err = CaptureGuardSubject(ctx, project, "", "push")
	if err != nil {
		return value, err
	}
	value.Content, err = CaptureWorktreeContext(ctx, project, nil, nil)
	return value, err
}

func captureReadinessLocation(ctx context.Context, root string) (ReadinessSubject, string, string, error) {
	var value ReadinessSubject
	project, common, head, err := readinessGitLocation(ctx, root)
	if err != nil {
		return value, "", "", err
	}
	value.Head = head
	status, err := gitContext(ctx, project, "status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none")
	if err != nil {
		return value, "", "", err
	}
	value.Clean = len(status) == 0
	return value, project, common, nil
}

func readinessGitLocation(ctx context.Context, root string) (string, string, string, error) {
	project, err := canonicalDirectory(root)
	if err != nil {
		return "", "", "", errors.New("readiness requires the governed Git worktree root")
	}
	raw, err := gitContext(ctx, project, "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-common-dir", "--verify", "HEAD")
	if err == nil {
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		if len(lines) == 3 && objectID.MatchString(strings.TrimSpace(lines[2])) {
			top, topErr := canonicalDirectory(strings.TrimSpace(lines[0]))
			common, commonErr := canonicalDirectory(strings.TrimSpace(lines[1]))
			if topErr == nil && commonErr == nil && top == project {
				return project, common, strings.TrimSpace(lines[2]), nil
			}
		}
	}
	// Preserve the individual path responses when Git cannot produce an
	// unambiguous three-line response, such as for a path containing a newline.
	project, target, common, err := guardRoots(ctx, root, "")
	if err != nil || project != target {
		return "", "", "", errors.New("readiness requires the governed Git worktree root")
	}
	head, err := gitContext(ctx, project, "rev-parse", "--verify", "HEAD")
	if err != nil {
		return "", "", "", err
	}
	commit := strings.TrimSpace(string(head))
	if !objectID.MatchString(commit) {
		return "", "", "", errors.New("readiness HEAD is invalid")
	}
	return project, common, commit, nil
}

// WorktreeFingerprint is a read-only content observation. An actual push
// guard still scans changed blobs and newly added lines for sensitive data.
func WorktreeFingerprint(ctx context.Context, root string) (head, fingerprint string, clean bool, err error) {
	before, project, common, err := captureReadinessLocation(ctx, root)
	if err != nil {
		return "", "", false, err
	}
	// This observation emits only a digest. Source evidence still limits
	// the number and encoded size of entries it can persist and consume.
	digest, err := captureWorktreeDigest(ctx, project, before.Head)
	if err != nil {
		return "", "", false, err
	}
	after, finalRoot, finalCommon, err := captureReadinessLocation(ctx, root)
	if err != nil || project != finalRoot || common != finalCommon || before.Head != after.Head || before.Clean != after.Clean {
		return "", "", false, errors.New("worktree changed during fingerprint observation")
	}
	return after.Head, digest, after.Clean, ctx.Err()
}
