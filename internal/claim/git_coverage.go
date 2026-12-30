package claim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"sort"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verificationplan"
)

type GitEvidence struct {
	Proof     string   `json:"claim_proof"`
	Kind      string   `json:"claim_kind"`
	Assurance string   `json:"execution_assurance"`
	Paths     []string `json:"covered_paths"`
}
type GitCoverage struct {
	Status     string        `json:"status"`
	Code       string        `json:"code"`
	Evidence   []GitEvidence `json:"evidence"`
	Uncovered  []string      `json:"uncovered_paths"`
	Mismatched []string      `json:"mismatched_paths"`
	Fence      string        `json:"-"`
}

func retainedIdentity(journal history.Snapshot) string {
	return GitHistoryFingerprint(journal)
}

var advisoryObservationID = lazypattern.New(`^gobs-[0-9a-f]{32}$`)

// GitHistoryFingerprint omits only the canonical, component-owned advisory
// index observations, which cannot grant or supersede verification authority.
// Every other event, including malformed lookalikes, remains in the fence.
func GitHistoryFingerprint(journal history.Snapshot) string {
	fingerprint := sha256.New()
	for _, event := range journal.Events {
		skip := false
		if event.Body.Kind == "git-guard-observation-v1" && event.Body.OwnerID == "git-guard-observer" && event.Body.SessionID == "" {
			var meta struct {
				ID  string `json:"observation_id"`
				SHA string `json:"observation_sha256"`
			}
			if err := strictjson.DecodeFields(json.RawMessage(event.Body.Data), &meta, "observation_id", "observation_sha256"); err == nil && advisoryObservationID.MatchString(meta.ID) && digest.MatchString(meta.SHA) {
				skip = true
			}
		}
		if !skip {
			fingerprint.Write([]byte(event.SHA256))
		}
	}
	return hex.EncodeToString(fingerprint.Sum(nil))
}

// CoverGitSubject combines the latest covering claims by staged path, across
// their actual recorded actors. It revalidates every selected claim with its
// own immutable authority and source. A module claim never becomes a full
// completion claim; this is Git verification evidence only, not permission.
func CoverGitSubject(ctx context.Context, root string, subject source.GuardSubject, paths []string, observed bool, now time.Time) (GitCoverage, error) {
	return coverGitSubject(ctx, root, subject, paths, observed, now, nil)
}

func coverGitSubject(ctx context.Context, root string, subject source.GuardSubject, paths []string, observed bool, now time.Time, beforeFinal func() error) (GitCoverage, error) {
	value := GitCoverage{Status: "warn", Code: "evidence-claim-missing", Evidence: []GitEvidence{}, Uncovered: []string{}, Mismatched: []string{}}
	if err := ctx.Err(); err != nil {
		return value, err
	}
	store, canonical, err := open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	if subject.ProjectSHA256 != store.Fingerprint() || subject.TargetSHA256 != store.Fingerprint() {
		value.Code = "evidence-scope-unavailable"
		return value, nil
	}
	known := map[string]bool{}
	for _, path := range subject.Paths {
		known[path] = true
	}
	seen := map[string]bool{}
	if len(paths) > 10000 || len(paths) == 0 {
		return value, errors.New("Git evidence requires a bounded nonempty path set")
	}
	for _, path := range paths {
		if !known[path] || seen[path] {
			return value, errors.New("Git evidence path is absent or duplicated")
		}
		seen[path] = true
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return value, err
	}
	defer release()
	journal, err := history.ReadRetained(ctx, store)
	if err != nil {
		return value, err
	}
	selected := map[string][]string{}
	bodies := map[string]Body{}
	for index := len(journal.Events) - 1; index >= 0; index-- {
		if len(seen) == 0 {
			break
		}
		if err := ctx.Err(); err != nil {
			return value, err
		}
		event := journal.Events[index]
		if event.Body.Kind != eventKind {
			continue
		}
		meta, err := decodeMetadata(event.Body.Data)
		if err != nil {
			return value, err
		}
		body, digest, err := readRecord(store, meta.ID)
		if err != nil || digest != meta.SHA256 || body.Actor.OwnerID != event.Body.OwnerID || body.Actor.HostSessionID != event.Body.SessionID {
			return value, errors.New("Git evidence journal points to invalid or foreign claim artifact")
		}
		for _, path := range paths {
			if !seen[path] || !scopeCovers(body.Scope, []string{path}) {
				continue
			}
			selected[body.ID] = append(selected[body.ID], path)
			bodies[body.ID] = body
			delete(seen, path)
		}
	}
	for path := range seen {
		value.Uncovered = append(value.Uncovered, path)
	}
	sort.Strings(value.Uncovered)
	if len(value.Uncovered) > 0 {
		value.Code = "evidence-scope-uncovered"
		return value, nil
	}
	ids := []string{}
	for id := range selected {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		body := bodies[id]
		if body.Status != "passed" {
			value.Code = "evidence-latest-claim-not-passed"
			return value, nil
		}
		var captured source.ContentSnapshot
		lookupScope := selected[id]
		if body.Kind == "completion" {
			lookupScope = nil
		}
		checked, err := checkLockedWithSource(ctx, store, canonical, CheckRequest{Actor: body.Actor, ID: body.ID, AlignmentID: body.Task.ID, Kind: body.Kind, Scope: lookupScope}, now, nil, &captured)
		if err != nil {
			value.Code = "evidence-stale-or-unavailable"
			return value, err
		}
		if observed && checked.Assurance != "observed" {
			value.Code = "evidence-observed-required"
			return value, nil
		}
		mismatched, err := source.MatchGuardContentWithChildren(ctx, canonical, subject, captured, selected[id])
		if err != nil {
			return value, err
		}
		if len(mismatched) > 0 {
			value.Mismatched = append(value.Mismatched, mismatched...)
			value.Code = "evidence-staged-subject-mismatch"
			return value, nil
		}
		if observed {
			mismatched, err = source.MatchGuardScope(ctx, canonical, subject, captured, func(path string, entry source.ContentEntry, object source.GuardObject) bool {
				prior := subject.PreviousObjects[path]
				return verificationplan.GitImpact(path, prior.Kind, prior.Mode, object.Kind, object.Mode) || entry.Kind == "symlink" || entry.Kind == "submodule" || entry.Mode&0o100 != 0
			})
			if err != nil {
				return value, err
			}
			if len(mismatched) > 0 {
				value.Mismatched = mismatched
				value.Code = "evidence-full-index-scope-mismatch"
				return value, nil
			}
		}
		value.Evidence = append(value.Evidence, GitEvidence{Proof: checked.ClaimProof, Kind: checked.Kind, Assurance: checked.Assurance, Paths: selected[id]})
	}
	if beforeFinal != nil {
		if err := beforeFinal(); err != nil {
			return value, err
		}
	}
	final, err := history.ReadRetained(ctx, store)
	if err != nil {
		return value, err
	}
	if retainedIdentity(final) != retainedIdentity(journal) {
		value.Code = "evidence-history-changed-during-guard"
		return value, nil
	}
	if err := ctx.Err(); err != nil {
		return value, err
	}
	value.Status, value.Code = "pass", "evidence-fresh-covering-git-subject"
	value.Fence = retainedIdentity(final)
	return value, nil
}

// ValidateGitFence is the terminal check after the guard's final Git rescan.
// The fence is not serialized proof and cannot authorize a later operation.
func ValidateGitFence(ctx context.Context, root, fence string) error {
	if !digest.MatchString(fence) {
		return errors.New("Git evidence fence is missing")
	}
	store, _, err := open(root)
	if err != nil {
		return err
	}
	defer store.Close()
	marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err != nil {
		return err
	}
	if err := stateformat.Validate(marker, store); err != nil {
		return err
	}
	journal, err := history.ReadRetained(ctx, store)
	if err != nil {
		return err
	}
	if retainedIdentity(journal) != fence {
		return errors.New("Git evidence changed during final subject inspection")
	}
	return ctx.Err()
}

// ValidateGitArtifactsOnly fences immutable selected records after the final
// Git scan without another source/Git traversal. Fresh source was already
// checked by coverage/ValidateGitArtifacts; this cannot replace those checks.
func ValidateGitArtifactsOnly(ctx context.Context, root, fence string, ids []string) error {
	if !digest.MatchString(fence) || len(ids) > 10000 {
		return errors.New("terminal Git artifact reference is invalid")
	}
	store, _, err := open(root)
	if err != nil {
		return err
	}
	journal, err := history.ReadRetained(ctx, store)
	if err != nil || GitHistoryFingerprint(journal) != fence {
		store.Close()
		return errors.New("Git history changed before terminal artifacts")
	}
	expected := map[string]string{}
	for _, id := range ids {
		if _, exists := expected[id]; exists {
			store.Close()
			return errors.New("duplicate terminal Git evidence")
		}
		body, sha, err := readRecord(store, id)
		if err != nil {
			store.Close()
			return err
		}
		event, err := committedEvent(journal, body, sha)
		if err != nil {
			store.Close()
			return err
		}
		expected[id] = hash(marshal([]string{sha, body.SourceSnapshotSHA256, event.SHA256}))
	}
	store.Close()
	for _, id := range ids {
		if err := ValidateRepositoryArtifacts(ctx, root, id, expected[id]); err != nil {
			return err
		}
	}
	return ValidateGitFence(ctx, root, fence)
}
