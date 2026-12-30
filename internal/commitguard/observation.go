package commitguard

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"sort"
	"time"

	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/repositoryunits"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const observationDirectory = stateformat.Directory + "/git-guard-observations"
const observationKind = "git-guard-observation-v1"
const observationOwner = "git-guard-observer" // Component provenance, never a host/user identity.
const observationFormat = "tenetora-go-git-guard-observation-v1"

var observationID = lazypattern.New(`^gobs-[0-9a-f]{32}$`)
var observationDigest = lazypattern.New(`^[0-9a-f]{64}$`)
var observationHead = lazypattern.New(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

type observationCandidate struct {
	Protection     localenv.Snapshot
	Units          *repositoryunits.StagedResult
	Subject        source.GuardSubject
	Fence, GitPath string
	Strict         bool
	GitIndex       *source.GuardIndexSelection
}
type observationBody struct {
	Format    string    `json:"format"`
	ID        string    `json:"observation_id"`
	Project   string    `json:"project_sha256"`
	Target    string    `json:"target_sha256"`
	Common    string    `json:"git_common_sha256"`
	Head      string    `json:"head"`
	Subject   string    `json:"subject_sha256"`
	Paths     []string  `json:"staged_paths"`
	CreatedAt time.Time `json:"created_at"`
}
type observationMeta struct {
	ID  string `json:"observation_id"`
	SHA string `json:"observation_sha256"`
}

func observationHash(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func observationPath(id string) string  { return observationDirectory + "/" + id + "/subject.json" }

func readObservation(store *safeio.Store, event history.Event) (observationBody, error) {
	var body observationBody
	if event.Body.Kind != observationKind || event.Body.OwnerID != observationOwner || event.Body.SessionID != "" {
		return body, errors.New("guard observation component provenance mismatch")
	}
	var meta observationMeta
	if err := strictjson.DecodeFields(event.Body.Data, &meta, "observation_id", "observation_sha256"); err != nil {
		return body, err
	}
	if !observationID.MatchString(meta.ID) || !observationDigest.MatchString(meta.SHA) {
		return body, errors.New("invalid guard observation locator")
	}
	raw, err := store.ReadFile(observationPath(meta.ID), strictjson.MaxBytes)
	if err != nil || observationHash(raw) != meta.SHA {
		return body, errors.New("guard observation sidecar is absent or changed")
	}
	if err := strictjson.DecodeFields(raw, &body, "format", "observation_id", "project_sha256", "target_sha256", "git_common_sha256", "head", "subject_sha256", "staged_paths", "created_at"); err != nil {
		return body, err
	}
	validPaths := body.Paths != nil && len(body.Paths) > 0 && len(body.Paths) <= 10000
	for index, path := range body.Paths {
		if !source.CanonicalGitPath(path) || index > 0 && body.Paths[index-1] >= path {
			validPaths = false
			break
		}
	}
	if !validPaths || body.Format != observationFormat || body.ID != meta.ID || body.Project != store.Fingerprint() || !observationDigest.MatchString(body.Target) || !observationDigest.MatchString(body.Common) || !observationDigest.MatchString(body.Subject) || !observationHead.MatchString(body.Head) || body.CreatedAt.IsZero() {
		return body, errors.New("guard observation shape/root/path integrity mismatch")
	}
	return body, nil
}

func driftCheck(previous *observationBody, current observationBody) Check {
	value := Check{Name: "staged-set-drift", Status: "pass", Code: "staged-set-baseline", Attribution: "not-provable-from-git-index"}
	if previous == nil {
		return value
	}
	before, after := map[string]bool{}, map[string]bool{}
	for _, path := range previous.Paths {
		before[path] = true
	}
	for _, path := range current.Paths {
		after[path] = true
	}
	added, removed := []string{}, []string{}
	for path := range after {
		if !before[path] {
			added = append(added, path)
		}
	}
	for path := range before {
		if !after[path] {
			removed = append(removed, path)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	if len(added)+len(removed) == 0 {
		value.Code = "staged-set-unchanged"
		return value
	}
	value.Status, value.Code = "warn", "staged-set-changed"
	value.AddedPaths, value.RemovedPaths = publicPaths(added), publicPaths(removed)
	return value
}

func setDrift(result *Result, check Check) {
	for index := range result.Checks {
		if result.Checks[index].Name == "staged-set-drift" {
			result.Checks[index] = check
			return
		}
	}
	result.Checks = append(result.Checks, check)
}

// Observe is called only after the CLI's message-file recheck and successful
// core guard. It records an advisory index-set baseline, not a verification,
// execution identity, independent review, claim, or Git-operation permission.
func Observe(ctx context.Context, root string, result Result) Result {
	return observe(ctx, root, result, nil)
}

func observe(ctx context.Context, root string, result Result, afterInitialRead func()) Result {
	return observeWithHooks(ctx, root, result, afterInitialRead, nil)
}

func observeWithHooks(ctx context.Context, root string, result Result, afterInitialRead, afterBaselineRead func()) Result {
	candidate := result.observation
	result.observation = nil
	if result.Status != "pass" || candidate == nil {
		return result
	}
	if result.Operation != "commit" {
		setDrift(&result, Check{Name: "staged-set-drift", Status: "pass", Code: "staged-set-not-applicable-to-push"})
		return result
	}
	if candidate.GitIndex != nil {
		var err error
		ctx, err = source.WithGuardIndex(ctx, candidate.GitIndex)
		if err != nil {
			result.Status = "fail"
			result.ClaimProofs = []string{}
			setDrift(&result, Check{Name: "staged-set-drift", Status: "fail", Code: "selected-git-index-changed-after-guard"})
			return result
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	check := Check{Name: "staged-set-drift", Status: "warn", Code: "staged-set-observation-unavailable", Attribution: "not-provable-from-git-index"}
	finish := func() Result {
		setDrift(&result, check)
		if result.Status == "pass" && candidate.Units != nil {
			if err := repositoryunits.ValidateStaged(ctx, root, *candidate.Units); err != nil {
				result.Status = "fail"
				result.ClaimProofs = []string{}
				result.Checks = append(result.Checks, Check{Name: "repository-unit-fence", Status: "fail", Code: "repository-unit-changed-after-observation"})
			}
		}
		// Message/baseline/Git/publication I/O happened after the core guard.
		// Keep its selected proof artifacts valid through this CLI boundary.
		if result.Status == "pass" && candidate.Fence != "" && len(result.ClaimProofs) > 0 {
			if err := claim.ValidateGitArtifacts(ctx, root, candidate.Fence, result.ClaimProofs); err != nil {
				status := "warn"
				if candidate.Strict {
					status = "fail"
					result.Status = "fail"
				}
				result.ClaimProofs = []string{}
				result.Checks = append(result.Checks, Check{Name: "evidence-artifacts", Status: status, Code: "selected-evidence-changed-after-observation"})
			}
		}
		if result.Status == "pass" {
			if err := source.ConfirmGuardContent(ctx, root, candidate.GitPath, candidate.Subject); err != nil {
				result.Status = "fail"
				result.ClaimProofs = []string{}
				result.Checks = append(result.Checks, Check{Name: "final-observation-subject", Status: "fail", Code: "git-subject-changed-after-observation-checks"})
			}
		}
		if result.Status == "pass" && candidate.Units != nil {
			if err := repositoryunits.ValidateStagedArtifacts(ctx, *candidate.Units); err != nil {
				result.Status = "fail"
				result.ClaimProofs = []string{}
				result.Checks = append(result.Checks, Check{Name: "repository-unit-artifacts", Status: "fail", Code: "repository-unit-artifacts-changed-after-observation"})
			}
		}
		if result.Status == "pass" && candidate.Fence != "" && len(result.ClaimProofs) > 0 {
			if err := claim.ValidateGitArtifactsOnly(ctx, root, candidate.Fence, result.ClaimProofs); err != nil {
				status := "warn"
				if candidate.Strict {
					status = "fail"
					result.Status = "fail"
				}
				result.ClaimProofs = []string{}
				result.Checks = append(result.Checks, Check{Name: "evidence-artifacts", Status: status, Code: "evidence-artifacts-changed-after-final-observation-scan"})
			}
		}
		if err := validateProtection(root, candidate.Protection); err != nil {
			result.Status = "fail"
			result.ClaimProofs = []string{}
			result.Checks = append(result.Checks, Check{Name: "local-env-safety-fence", Status: "fail", Code: "local-env-registry-changed-after-observation"})
		}
		if ctx.Err() != nil {
			result.Status = "fail"
			result.ClaimProofs = []string{}
		}
		return result
	}
	if len(candidate.Subject.Review.Parents) == 0 {
		check = Check{Name: "staged-set-drift", Status: "warn", Code: "staged-set-baseline-unavailable"}
		return finish()
	}
	if err := ctx.Err(); err != nil {
		return finish()
	}
	current := candidate.Subject
	if err := source.ConfirmGuardContent(ctx, root, candidate.GitPath, current); err != nil {
		result.Status = "fail"
		result.ClaimProofs = []string{}
		check.Code = "staged-set-subject-changed-after-guard"
		check.Status = "fail"
		return finish()
	}
	if afterInitialRead != nil {
		afterInitialRead()
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return finish()
	}
	body := observationBody{Format: observationFormat, ID: "gobs-" + hex.EncodeToString(nonce[:]), Project: current.ProjectSHA256, Target: current.TargetSHA256, Common: current.CommonSHA256, Head: current.Review.Parents[0], Subject: current.Review.Fingerprint, Paths: current.Paths, CreatedAt: time.Now().UTC()}
	raw, err := json.Marshal(body)
	if err != nil || len(raw) > strictjson.MaxBytes {
		check.Code = "staged-set-observation-too-large"
		return finish()
	}
	store, err := safeio.Open(root)
	if err != nil {
		return finish()
	}
	defer store.Close()
	if err := stateformat.Ensure(store); err != nil {
		return finish()
	}
	release, err := store.Lock(ctx, observationDirectory+"/.observations.lock")
	if err != nil {
		return finish()
	}
	defer release()
	if err := store.PublishNew(observationPath(body.ID), raw); err != nil {
		return finish()
	}
	meta, _ := json.Marshal(observationMeta{ID: body.ID, SHA: observationHash(raw)})
	fenceChanged := false
	subjectChanged := false
	_, err = history.AppendChecked(ctx, store, observationOwner, "", observationKind, meta, func(retained history.Snapshot) error {
		marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
		if err != nil {
			return err
		}
		if err := stateformat.Validate(marker, store); err != nil {
			return err
		}
		if candidate.Fence != "" && claim.GitHistoryFingerprint(retained) != candidate.Fence {
			fenceChanged = true
			return errors.New("guard evidence changed before observation commit")
		}
		var previous *observationBody
		for index := len(retained.Events) - 1; index >= 0; index-- {
			if err := ctx.Err(); err != nil {
				return err
			}
			event := retained.Events[index]
			if event.Body.Kind != observationKind {
				continue
			}
			found, err := readObservation(store, event)
			if err != nil {
				check.Code = "staged-set-baseline-invalid"
				return err
			}
			if found.Target == body.Target && found.Common == body.Common && found.Head == body.Head {
				previous = &found
				break
			}
		}
		check = driftCheck(previous, body)
		if afterBaselineRead != nil {
			afterBaselineRead()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// Baseline reads may be slow. All mutable Git checks must occur after
		// that work, immediately before the journal publication boundary.
		if err := source.ConfirmGuardContent(ctx, root, candidate.GitPath, current); err != nil {
			subjectChanged = true
			return errors.New("Git subject changed during observation finalization")
		}
		if err := localenv.ValidateSnapshot(store, candidate.Protection); err != nil {
			subjectChanged = true
			return err
		}
		return nil
	})
	if subjectChanged {
		result.Status = "fail"
		result.ClaimProofs = []string{}
		check.Status = "fail"
		check.Code = "staged-set-subject-changed-during-publication"
	} else if fenceChanged {
		result.ClaimProofs = []string{}
		check.Code = "evidence-changed-before-observation-commit"
		if candidate.Strict {
			result.Status = "fail"
			check.Status = "fail"
		} else {
			check.Status = "warn"
		}
	} else if err != nil {
		if check.Code != "staged-set-baseline-invalid" {
			check.Code = "staged-set-observation-write-unavailable"
		}
		check.Status = "warn"
	}
	return finish()
}
