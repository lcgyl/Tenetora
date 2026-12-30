package checkpoint

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
)

const (
	restoreRisk  = "clean-git-ref restores tracked Git content in a separate worktree; dirty or untracked content stays in the current worktree"
	intentFormat = "tenetora-go-project-rollback-intent-v1"
	resultFormat = "tenetora-go-project-rollback-result-v1"
)

type ChangeCounts struct {
	Committed int  `json:"committed_paths"`
	Staged    int  `json:"staged_paths"`
	Unstaged  int  `json:"unstaged_paths"`
	Untracked bool `json:"untracked_present"`
}

type Plan struct {
	ID           string `json:"plan_id"`
	CheckpointID string `json:"checkpoint_id"`
	Root         string `json:"project_root_fingerprint"`
	Identity
	CheckpointHead string       `json:"checkpoint_git_head"`
	CheckpointSHA  string       `json:"checkpoint_sha256"`
	CurrentHead    string       `json:"planned_current_git_head"`
	CurrentState   string       `json:"planned_current_git_state_fingerprint"`
	Counts         ChangeCounts `json:"change_counts"`
	Risk           string       `json:"risk"`
	Status         string       `json:"status"`
	Created        time.Time    `json:"created_at"`
}

type Preview struct {
	Plan
	Checkpoint View `json:"checkpoint"`
}

type intent struct {
	PlanSHA    string `json:"plan_sha256"`
	TargetSHA  string `json:"target_sha256"`
	RecoveryID string `json:"recovery_checkpoint_id"`
}

type applyRecord struct {
	IntentSHA        string    `json:"intent_sha256"`
	WorktreeIdentity string    `json:"worktree_identity"`
	Applied          time.Time `json:"applied_at"`
}

type Applied struct {
	ID                          string `json:"plan_id"`
	Status                      string `json:"status"`
	CheckpointID                string `json:"checkpoint_id"`
	RecoveryID                  string `json:"recovery_checkpoint_id"`
	RecoveryWorktree            string `json:"recovery_worktree"`
	RecoveryWorktreeFingerprint string `json:"recovery_worktree_fingerprint"`
}

func (r *repository) changes(ctx context.Context, base, head string) (ChangeCounts, error) {
	diff := []string{"diff", "--no-ext-diff", "--no-textconv", "--name-only", "-z"}
	committed, err := r.query(ctx, append(diff, base+".."+head, "--")...)
	if err != nil {
		return ChangeCounts{}, err
	}
	staged, err := r.query(ctx, append(diff, "--cached", head, "--")...)
	if err != nil {
		return ChangeCounts{}, err
	}
	unstaged, err := r.query(ctx, append(diff, "--")...)
	if err != nil {
		return ChangeCounts{}, err
	}
	untracked, err := r.query(ctx, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return ChangeCounts{}, err
	}
	count := func(output []byte) int { return bytes.Count(output, []byte{0}) }
	return ChangeCounts{Committed: count(committed), Staged: count(staged), Unstaged: count(unstaged), Untracked: len(untracked) != 0}, nil
}

func (r *repository) usableCheckpoint(ctx context.Context, id, owner string) (Record, string, error) {
	value, sum, err := r.readRecord(id)
	if err != nil {
		return Record{}, "", err
	}
	if value.Owner != "" && value.Owner != owner {
		return Record{}, "", errors.New("checkpoint belongs to another owner")
	}
	if !time.Now().Before(value.Expires) {
		return Record{}, "", errors.New("rollback target checkpoint has expired")
	}
	if !r.refMatches(ctx, id, value.Head) {
		return Record{}, "", errors.New("rollback target checkpoint Git ref is missing or changed")
	}
	return value, sum, nil
}

func PlanRollback(ctx context.Context, root, id string, identity Identity) (out Preview, returned error) {
	if identity.Owner == "" {
		return Preview{}, errors.New("rollback plan requires explicit owner id")
	}
	if err := identity.validate(); err != nil {
		return Preview{}, err
	}
	r, err := openRepository(ctx, root)
	if err != nil {
		return Preview{}, err
	}
	defer func() { returned = errors.Join(returned, r.store.Close()) }()
	if err := r.checkFormat(); err != nil {
		return Preview{}, err
	}
	target, targetSHA, err := r.usableCheckpoint(ctx, id, identity.Owner)
	if err != nil {
		return Preview{}, err
	}
	lock, err := r.lock(ctx)
	if err != nil {
		return Preview{}, err
	}
	defer func() { returned = errors.Join(returned, lock.Close()) }()
	current, err := r.snapshot(ctx)
	if err != nil {
		return Preview{}, err
	}
	counts, err := r.changes(ctx, target.Head, current.Head)
	if err != nil {
		return Preview{}, err
	}
	row, err := r.inspect(ctx, target, identity)
	if err != nil {
		return Preview{}, err
	}
	_, latestTarget, err := r.usableCheckpoint(ctx, target.ID, identity.Owner)
	if err != nil || latestTarget != targetSHA {
		return Preview{}, errors.New("rollback target checkpoint changed during planning")
	}
	if row.CurrentHead != current.Head || row.CurrentState != current.Digest {
		return Preview{}, errors.New("Git worktree changed while creating rollback plan")
	}
	if err := lock.Check(ctx); err != nil {
		return Preview{}, err
	}
	id, err = newID("rb-")
	if err != nil {
		return Preview{}, err
	}
	value := Plan{
		ID: id, CheckpointID: target.ID, Root: r.store.Fingerprint(), Identity: identity,
		CheckpointHead: target.Head, CheckpointSHA: targetSHA, CurrentHead: current.Head, CurrentState: current.Digest,
		Counts: counts, Risk: restoreRisk, Status: "planned", Created: time.Now().UTC().Truncate(time.Second),
	}
	if err := r.publish(ctx, rollbackPath(id), planFormat, value); err != nil {
		return Preview{}, err
	}
	if err := r.appendEvent(ctx, identity, "rollback-plan", id, map[string]any{
		"plan_id": id, "checkpoint_id": target.ID, "change_counts": counts,
	}); err != nil {
		return Preview{}, fmt.Errorf("rollback plan %s was recorded but its audit event could not be recorded: %w", id, err)
	}
	return Preview{Plan: value, Checkpoint: row}, nil
}

func (r *repository) publish(ctx context.Context, path, format string, value any) error {
	raw, err := encode(format, value)
	if err != nil {
		return err
	}
	return r.store.PublishNewContext(ctx, path, raw)
}

func (r *repository) readState(path, format string, value any) (string, error) {
	raw, err := r.store.ReadFile(path, recordLimit)
	if err != nil {
		return "", err
	}
	return decode(raw, format, value)
}

func (r *repository) readPlan(id, owner string) (Plan, string, error) {
	var value Plan
	sum, err := r.readState(rollbackPath(id), planFormat, &value)
	if err != nil {
		return Plan{}, "", fmt.Errorf("rollback plan is missing, unsafe, or corrupt: %w", err)
	}
	if value.ID != id || value.Status != "planned" || !checkpointID.MatchString(value.CheckpointID) ||
		!digestPattern.MatchString(value.CheckpointSHA) || !oidPattern.MatchString(value.CheckpointHead) ||
		!oidPattern.MatchString(value.CurrentHead) || !digestPattern.MatchString(value.CurrentState) ||
		!digestPattern.MatchString(value.Root) || value.Identity.validate() != nil || value.Created.IsZero() {
		return Plan{}, "", errors.New("rollback plan fields are invalid")
	}
	if value.Owner != owner {
		return Plan{}, "", errors.New("rollback plan belongs to another owner")
	}
	if value.Root != r.store.Fingerprint() {
		return Plan{}, "", errors.New("rollback plan belongs to another project")
	}
	return value, sum, nil
}

func (r *repository) target(worktree, id string) (string, error) {
	if worktree == "" {
		worktree = filepath.Join(filepath.Dir(r.top), filepath.Base(r.top)+".tenetora-recovery-"+id)
	}
	path, err := unredirectedPath(worktree)
	if err != nil {
		return "", err
	}
	if inside(r.top, path) || inside(path, r.top) || inside(r.common, path) || inside(path, r.common) {
		return "", errors.New("recovery worktree must not be inside the current project or Git storage")
	}
	return path, nil
}

type applyLocation struct {
	target     string
	intentPath string
	resultPath string
	reason     string
}

func (r *repository) applyIntent(ctx context.Context, at applyLocation, plan Plan, planSHA string) (intent, string, error) {
	expected := intent{PlanSHA: planSHA, TargetSHA: digest([]byte(at.target)), RecoveryID: "cp-" + strings.TrimPrefix(plan.ID, "rb-")}
	var found intent
	sum, err := r.readState(at.intentPath, intentFormat, &found)
	if errors.Is(err, fs.ErrNotExist) {
		if _, err := os.Lstat(at.target); !errors.Is(err, fs.ErrNotExist) {
			return intent{}, "", errors.New("recovery worktree path already exists or is unavailable")
		}
		if err := r.publish(ctx, at.intentPath, intentFormat, expected); err != nil {
			return intent{}, "", err
		}
		sum, err = r.readState(at.intentPath, intentFormat, &found)
	}
	if err != nil {
		return intent{}, "", err
	}
	if found != expected {
		return intent{}, "", errors.New("rollback recovery request changed; retry with the same plan and worktree path")
	}
	return found, sum, nil
}

type worktreeStatus struct {
	head     string
	reason   string
	detached bool
}

func (r *repository) worktree(ctx context.Context, expected string) (worktreeStatus, error) {
	output, err := r.query(ctx, "worktree", "list", "--porcelain", "-z")
	if err != nil {
		return worktreeStatus{}, err
	}
	var atPath bool
	var value worktreeStatus
	for field := range strings.SplitSeq(string(output), "\x00") {
		key, text, _ := strings.Cut(field, " ")
		switch key {
		case "worktree":
			if atPath {
				return value, nil
			}
			atPath = samePath(filepath.Clean(filepath.FromSlash(text)), expected)
		case "HEAD":
			if atPath {
				value.head = text
			}
		case "detached":
			value.detached = value.detached || atPath
		case "locked":
			if atPath {
				value.reason = text
			}
		}
	}
	return value, nil
}

func (r *repository) inspectWorktree(ctx context.Context, at applyLocation, target Record, state worktreeStatus) (string, error) {
	if state.head != target.Head || !state.detached || state.reason != at.reason {
		return "", errors.New("recovery worktree path exists without the matching rollback operation")
	}
	path, err := unredirectedPath(at.target)
	if err != nil || path != at.target {
		return "", errors.New("recovery worktree path changed")
	}
	store, err := safeio.Open(path)
	if err != nil {
		return "", errors.New("recovery worktree checkout is incomplete")
	}
	defer store.Close()
	root, err := store.RetainDirectory(ctx, ".")
	if err != nil {
		return "", err
	}
	defer root.Close()
	identity, err := safeio.DirectoryIdentity(root)
	if err != nil {
		return "", err
	}
	// Git's worktree registration alone can exist before checkout completes.
	head, err := r.command(ctx, at.target, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil || gitLine(head) != target.Head {
		return "", errors.New("recovery worktree Git HEAD changed")
	}
	common, err := r.command(ctx, at.target, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", errors.New("recovery worktree Git storage is unavailable")
	}
	path, err = filepath.EvalSymlinks(filepath.Clean(filepath.FromSlash(gitLine(common))))
	if err != nil || !samePath(path, r.common) {
		return "", errors.New("recovery worktree belongs to another Git repository")
	}
	raw, err := r.status(ctx, at.target)
	if err != nil || len(raw) != 0 {
		return "", errors.New("recovery worktree checkout is incomplete or has changed; inspect the preserved worktree")
	}
	selected, err := root.Stat(".")
	live, liveErr := os.Lstat(at.target)
	if err != nil || liveErr != nil || !os.SameFile(selected, live) {
		return "", errors.New("recovery worktree changed during checkout verification")
	}
	return digest([]byte(identity)), nil
}

func (r *repository) matchPlan(ctx context.Context, value Plan) (gitState, Record, error) {
	current, err := r.snapshot(ctx)
	if err != nil {
		return gitState{}, Record{}, err
	}
	if current.Head != value.CurrentHead || current.Digest != value.CurrentState {
		return gitState{}, Record{}, errors.New("rollback plan is stale because Git HEAD or worktree status changed")
	}
	if !current.Clean {
		return gitState{}, Record{}, errors.New("rollback apply requires a clean current worktree so recovery can be created")
	}
	target, sum, err := r.usableCheckpoint(ctx, value.CheckpointID, value.Owner)
	if err != nil {
		return gitState{}, Record{}, err
	}
	if sum != value.CheckpointSHA || target.Head != value.CheckpointHead {
		return gitState{}, Record{}, errors.New("rollback target checkpoint changed after planning")
	}
	return current, target, nil
}

func ApplyRollback(ctx context.Context, root, id, owner, worktree string, confirm, inPlace bool) (out Applied, returned error) {
	if !confirm {
		return Applied{}, errors.New("rollback apply requires --confirm")
	}
	if inPlace {
		return Applied{}, errors.New("in-place rollback is disabled; select a separate recovery worktree")
	}
	if !identityPattern.MatchString(owner) || !planID.MatchString(id) {
		return Applied{}, errors.New("rollback apply requires a valid explicit owner and plan id")
	}
	r, err := openRepository(ctx, root)
	if err != nil {
		return Applied{}, err
	}
	defer func() { returned = errors.Join(returned, r.store.Close()) }()
	if err := r.checkFormat(); err != nil {
		return Applied{}, err
	}
	value, planSHA, err := r.readPlan(id, owner)
	if err != nil {
		return Applied{}, err
	}
	path, err := r.target(worktree, value.CheckpointID)
	if err != nil {
		return Applied{}, err
	}
	lock, err := r.lock(ctx)
	if err != nil {
		return Applied{}, err
	}
	defer func() { returned = errors.Join(returned, lock.Close()) }()
	currentPlan, currentSHA, err := r.readPlan(id, owner)
	if err != nil || currentSHA != planSHA || currentPlan.ID != value.ID {
		return Applied{}, errors.New("rollback plan changed while acquiring the operation lock")
	}
	current, target, err := r.matchPlan(ctx, value)
	if err != nil {
		return Applied{}, err
	}
	at := applyLocation{
		target: path, intentPath: rollbackPath(id) + ".intent", resultPath: rollbackPath(id) + ".applied", reason: "tenetora-rollback-" + id,
	}
	return r.apply(ctx, lock, at, value, planSHA, current, target)
}

func (r *repository) apply(ctx context.Context, lock *safeio.NativeLock, at applyLocation, value Plan, planSHA string, current gitState, target Record) (Applied, error) {
	if err := lock.Check(ctx); err != nil {
		return Applied{}, err
	}
	attempt, attemptSHA, err := r.applyIntent(ctx, at, value, planSHA)
	if err != nil {
		return Applied{}, err
	}
	var result applyRecord
	_, resultErr := r.readState(at.resultPath, resultFormat, &result)
	if resultErr != nil && !errors.Is(resultErr, fs.ErrNotExist) {
		return Applied{}, resultErr
	}
	if resultErr == nil && (result.IntentSHA != attemptSHA || result.Applied.IsZero() || !digestPattern.MatchString(result.WorktreeIdentity)) {
		return Applied{}, errors.New("rollback result record conflicts with the request")
	}
	status, err := r.worktree(ctx, at.target)
	if err != nil {
		return Applied{}, err
	}
	if resultErr == nil && status.reason != at.reason {
		return Applied{}, errors.New("rollback plan is no longer pending")
	}
	if resultErr != nil {
		if status.head == "" {
			if _, err := os.Lstat(at.target); !errors.Is(err, fs.ErrNotExist) {
				return Applied{}, errors.New("recovery worktree path already exists or is unavailable")
			}
		} else if status.reason != at.reason {
			return Applied{}, errors.New("recovery worktree path exists without the matching rollback operation")
		}
		identity := Identity{Owner: value.Owner, Session: value.Session, Continuity: value.Continuity}
		if _, err := r.createRecord(ctx, attempt.RecoveryID, identity, DefaultTTLDays, current, lock); err != nil {
			return Applied{}, err
		}
		if status.head == "" {
			if _, _, err := r.matchPlan(ctx, value); err != nil {
				return Applied{}, err
			}
			if err := lock.Check(ctx); err != nil {
				return Applied{}, err
			}
			if latest, err := r.target(at.target, value.CheckpointID); err != nil || latest != at.target {
				return Applied{}, errors.New("recovery worktree path changed before materialization")
			}
			if _, err := os.Lstat(at.target); !errors.Is(err, fs.ErrNotExist) {
				return Applied{}, errors.New("recovery worktree path changed before materialization")
			}
			if _, err := r.query(ctx, "worktree", "add", "--detach", "--lock", "--reason", at.reason, "--", at.target, target.Head); err != nil {
				return Applied{}, fmt.Errorf("recovery worktree creation did not finish; preserve the target and retry the same plan: %w", err)
			}
			status, err = r.worktree(ctx, at.target)
			if err != nil {
				return Applied{}, err
			}
		}
	}
	worktreeID, err := r.inspectWorktree(ctx, at, target, status)
	if err != nil {
		return Applied{}, err
	}
	if resultErr == nil && result.WorktreeIdentity != worktreeID {
		return Applied{}, errors.New("recovery worktree was replaced after the rollback")
	}
	if _, _, err := r.matchPlan(ctx, value); err != nil {
		return Applied{}, err
	}
	if err := lock.Check(ctx); err != nil {
		return Applied{}, err
	}
	if resultErr != nil {
		result = applyRecord{IntentSHA: attemptSHA, WorktreeIdentity: worktreeID, Applied: time.Now().UTC().Truncate(time.Second)}
		if err := r.publish(ctx, at.resultPath, resultFormat, result); err != nil {
			return Applied{}, fmt.Errorf("recovery worktree exists; retry the same plan to record the result: %w", err)
		}
	}
	if err := r.appendEvent(ctx, value.Identity, "rollback-apply", value.ID, map[string]any{
		"plan_id": value.ID, "checkpoint_id": value.CheckpointID, "recovery_checkpoint_id": attempt.RecoveryID,
		"recovery_worktree_fingerprint": attempt.TargetSHA,
	}); err != nil {
		return Applied{}, fmt.Errorf("rollback was recorded; retry the same plan to finish its audit event: %w", err)
	}
	// A post-commit process interruption can leave the Git lock present.
	// The same request verifies the recorded native identity before unlocking.
	status, err = r.worktree(ctx, at.target)
	if err != nil {
		return Applied{}, err
	}
	if latest, err := r.inspectWorktree(ctx, at, target, status); err != nil || latest != worktreeID {
		return Applied{}, errors.New("rollback was recorded but the recovery worktree changed before unlock")
	}
	if err := lock.Check(ctx); err != nil {
		return Applied{}, err
	}
	if _, err := r.query(ctx, "worktree", "unlock", "--", at.target); err != nil {
		return Applied{}, fmt.Errorf("rollback was recorded; retry the same plan to unlock its recovery worktree: %w", err)
	}
	return Applied{ID: value.ID, Status: "applied", CheckpointID: value.CheckpointID, RecoveryID: attempt.RecoveryID,
		RecoveryWorktree: at.target, RecoveryWorktreeFingerprint: attempt.TargetSHA}, nil
}
