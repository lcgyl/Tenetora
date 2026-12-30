package alignment

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const RouteFormat = "tenetora-go-alignment-route-v1"
const RouteLease = 15 * time.Minute

var ErrRouteExpired = errors.New("routing request expired or has an invalid clock")

var routeID = lazypattern.New(`^arg-[0-9a-f]{24}$`)
var routeTokens = lazypattern.New(`[a-z0-9][a-z0-9_-]{2,}|[\x{3400}-\x{9fff}]{2,}`)

type Candidate struct {
	ID              string `json:"session_id"`
	Status          string `json:"status"`
	Lifecycle       string `json:"lifecycle_status"`
	Risk            string `json:"risk_level"`
	Revision        uint64 `json:"revision"`
	GoalFingerprint string `json:"goal_fingerprint"`
	SummarySHA256   string `json:"summary_sha256"`
	Goal            string `json:"goal"`
}

type RouteRequest struct {
	ID               string      `json:"request_id"`
	RootFingerprint  string      `json:"root_fingerprint"`
	Identity         Identity    `json:"host_identity"`
	CreatedAt        time.Time   `json:"created_at"`
	ExpiresAt        time.Time   `json:"expires_at"`
	PromptSHA256     string      `json:"prompt_sha256"`
	CandidatesSHA256 string      `json:"candidates_sha256"`
	Candidates       []Candidate `json:"candidates"`
	SelectedID       string      `json:"selected_session_id"`
	SelectedAt       time.Time   `json:"selected_at"`
	SuggestedID      string      `json:"suggested_session_id"`
}

type RouteSelection struct {
	Request                   RouteRequest `json:"request"`
	Selected                  Candidate    `json:"selected_candidate"`
	AuthorizationEligible     bool         `json:"authorization_eligible"`
	ContextSelectionValidated bool         `json:"context_selection_validated"`
	DeterministicMatch        bool         `json:"deterministic_match"`
}

func jsonDigest(value any) string {
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func rawDigest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

func promptDigest(prompt string) (string, error) {
	if !utf8.ValidString(prompt) || len(prompt) > 64*1024 {
		return "", errors.New("routing prompt is invalid UTF-8 or exceeds its bound")
	}
	for _, char := range prompt {
		if unicode.IsControl(char) && !unicode.IsSpace(char) {
			return "", errors.New("invalid routing prompt control character")
		}
	}
	value := strings.Join(strings.Fields(prompt), " ")
	if value == "" {
		return "", errors.New("routing requires the current user prompt")
	}
	// Deliberately conservative new Go protocol: no cross-language/casefold
	// equivalence and no raw user prompt persisted in the route file.
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:]), nil
}

func routeIdentity(value Identity) (Identity, error) {
	value.HostSessionID = ""
	if !validIdentity(value) || (value.ConversationID == "" && value.ContinuityID == "") {
		return Identity{}, errors.New("routing requires stable owner and conversation/continuity identity")
	}
	return value, nil
}

func routePath(identity Identity) string {
	return Directory + "/routes/" + jsonDigest(identity) + ".json"
}

func candidateFor(value Session, identity Identity, now time.Time) (Candidate, bool, error) {
	if value.Identity.OwnerID != identity.OwnerID || value.Identity.Tool != identity.Tool || (identity.ConversationID != "" && value.Identity.ConversationID != identity.ConversationID) || (identity.ContinuityID != "" && value.Identity.ContinuityID != identity.ContinuityID) {
		return Candidate{}, false, nil
	}
	status, _ := value.EffectiveStatus(now)
	life := EffectiveLifecycle(value, now)
	if !active(status) && !(confirmed(status) && life == "open") {
		return Candidate{}, false, nil
	}
	if inputguard.UnsafeRoutingSummary(value.Goal) {
		return Candidate{}, false, errors.New("alignment candidate contains unsafe semantic instructions; no automatic route created")
	}
	goal := []rune(value.Goal)
	if len(goal) > 240 {
		goal = goal[:240]
	}
	summary := strings.TrimSpace(string(goal))
	if inputguard.UnsafeRoutingSummary(summary) {
		return Candidate{}, false, errors.New("final alignment summary is unsafe after truncation; no route created")
	}
	return Candidate{ID: value.ID, Status: status, Lifecycle: life, Risk: value.RiskLevel, Revision: value.Revision, GoalFingerprint: value.GoalFingerprint, SummarySHA256: summaryDigest(value), Goal: summary}, true, nil
}

func liveCandidates(ctx context.Context, store *safeio.Store, identity Identity, now time.Time) ([]Candidate, error) {
	summaries, err := List(ctx, store, now)
	if err != nil {
		return nil, err
	}
	result := []Candidate{}
	for _, summary := range summaries {
		value, err := readContext(ctx, store, summary.ID)
		if err != nil {
			return nil, err
		}
		candidate, eligible, err := candidateFor(value, identity, now)
		if err != nil {
			return nil, err
		}
		if eligible {
			result = append(result, candidate)
		}
	}
	if len(result) > 16 {
		return nil, errors.New("too many eligible targets for bounded model-assisted routing")
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

func suggested(prompt string, candidates []Candidate) string {
	tokens := func(text string) map[string]bool {
		result := map[string]bool{}
		stop := map[string]bool{"the": true, "and": true, "for": true, "with": true, "from": true, "this": true, "that": true, "continue": true, "resume": true, "please": true, "当前": true, "继续": true, "处理": true, "执行": true, "一下": true, "刚才": true, "现在": true, "任务": true}
		for _, token := range routeTokens.FindAllString(strings.ToLower(text), -1) {
			if !stop[token] {
				result[token] = true
			}
		}
		return result
	}
	words := tokens(prompt)
	best := 0
	id := ""
	tie := false
	for _, candidate := range candidates {
		score := 0
		for token := range tokens(candidate.Goal) {
			if words[token] {
				score++
			}
		}
		if score > best {
			best = score
			id = candidate.ID
			tie = false
		} else if score == best {
			tie = true
		}
	}
	if best == 0 || tie {
		return ""
	}
	return id
}

func encodeRoute(request RouteRequest) ([]byte, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA256 string          `json:"sha256"`
	}{RouteFormat, body, rawDigest(body)})
	if err != nil || len(raw) > strictjson.MaxBytes {
		return nil, errors.New("routing request exceeds bound")
	}
	return raw, nil
}

func readRoute(store *safeio.Store, identity Identity, now time.Time) (RouteRequest, error) {
	request, _, err := readRouteVersion(store, identity, now)
	return request, err
}

func readRouteVersion(store *safeio.Store, identity Identity, now time.Time) (RouteRequest, []byte, error) {
	raw, err := store.ReadFile(routePath(identity), strictjson.MaxBytes)
	if err != nil {
		return RouteRequest{}, nil, err
	}
	request, err := decodeRoute(raw, store.Fingerprint(), identity, now)
	return request, raw, err
}

func decodeRoute(raw []byte, root string, identity Identity, now time.Time) (RouteRequest, error) {
	var envelope struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA256 string          `json:"sha256"`
	}
	if err := strictjson.DecodeFields(raw, &envelope, "format", "body", "sha256"); err != nil {
		return RouteRequest{}, err
	}
	if envelope.Format != RouteFormat || envelope.SHA256 != rawDigest(envelope.Body) {
		return RouteRequest{}, errors.New("routing request raw bytes or format changed")
	}
	var value RouteRequest
	if err := strictjson.DecodeFields(envelope.Body, &value, "request_id", "root_fingerprint", "host_identity", "created_at", "expires_at", "prompt_sha256", "candidates_sha256", "candidates", "selected_session_id", "selected_at", "suggested_session_id"); err != nil {
		return value, err
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(envelope.Body, &fields)
	if err := strictjson.DecodeFields(fields["host_identity"], &value.Identity, "owner_id", "conversation_id", "conversation_continuity_id", "host_session_id", "tool"); err != nil {
		return value, err
	}
	if !routeID.MatchString(value.ID) || value.RootFingerprint != root || value.Identity != identity || value.CreatedAt.IsZero() || !value.ExpiresAt.Equal(value.CreatedAt.Add(RouteLease)) || !digestPattern.MatchString(value.PromptSHA256) || value.Candidates == nil || len(value.Candidates) == 0 || len(value.Candidates) > 16 {
		return value, errors.New("routing request identity or shape is invalid")
	}
	var entries []json.RawMessage
	json.Unmarshal(fields["candidates"], &entries)
	previous := ""
	selectedFound := value.SelectedID == ""
	suggestedFound := value.SuggestedID == ""
	for i, raw := range entries {
		if err := strictjson.DecodeFields(raw, &value.Candidates[i], "session_id", "status", "lifecycle_status", "risk_level", "revision", "goal_fingerprint", "summary_sha256", "goal"); err != nil {
			return value, err
		}
		item := value.Candidates[i]
		if !safeOpaque(item.ID, idPattern.Compiled()) || item.ID <= previous || !digestPattern.MatchString(item.GoalFingerprint) || !digestPattern.MatchString(item.SummarySHA256) || item.Revision == 0 || inputguard.UnsafeRoutingSummary(item.Goal) {
			return value, errors.New("unsafe or malformed routing candidate")
		}
		if clean, err := safeText(item.Goal); err != nil || clean != item.Goal || len([]rune(item.Goal)) > 240 {
			return value, errors.New("routing candidate goal is invalid")
		}
		previous = item.ID
		selectedFound = selectedFound || item.ID == value.SelectedID
		suggestedFound = suggestedFound || item.ID == value.SuggestedID
	}
	if value.CandidatesSHA256 != jsonDigest(value.Candidates) || !selectedFound || !suggestedFound || (value.SelectedID == "" && !value.SelectedAt.IsZero()) || (value.SelectedID != "" && (value.SelectedAt.Before(value.CreatedAt) || !value.SelectedAt.Before(value.ExpiresAt))) {
		return value, errors.New("routing candidates or selection changed")
	}
	if now.Before(value.CreatedAt) {
		return value, errors.New("routing clock is earlier than request creation")
	}
	if !now.Before(value.ExpiresAt) {
		return value, ErrRouteExpired
	}
	return value, nil
}

func CreateRoute(ctx context.Context, store *safeio.Store, prompt string, identity Identity, now time.Time) (RouteRequest, error) {
	return createRoute(ctx, store, prompt, identity, now, nil)
}

func createRoute(ctx context.Context, store *safeio.Store, prompt string, identity Identity, now time.Time, beforePublish func() error) (RouteRequest, error) {
	identity, err := routeIdentity(identity)
	if err != nil {
		return RouteRequest{}, err
	}
	promptHash, err := promptDigest(prompt)
	if err != nil {
		return RouteRequest{}, err
	}
	if err := requireProject(store); err != nil {
		return RouteRequest{}, err
	}
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return RouteRequest{}, err
	}
	defer release()
	if err := recoverPublications(ctx, store); err != nil {
		return RouteRequest{}, err
	}
	candidates, err := liveCandidates(ctx, store, identity, now)
	if err != nil {
		return RouteRequest{}, err
	}
	if len(candidates) == 0 {
		return RouteRequest{}, errors.New("no eligible open alignment target")
	}
	hash := jsonDigest(candidates)
	existing, loaded, readErr := readRouteVersion(store, identity, now)
	if readErr == nil && existing.PromptSHA256 == promptHash && existing.CandidatesSHA256 == hash {
		return existing, nil
	} else if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) && !errors.Is(readErr, ErrRouteExpired) {
		return RouteRequest{}, readErr
	}
	entries, err := store.ReadDir(Directory + "/routes")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return RouteRequest{}, err
	}
	if errors.Is(readErr, fs.ErrNotExist) && len(entries) >= 2048 {
		return RouteRequest{}, errors.New("route storage exceeds supported retention bound")
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return RouteRequest{}, err
	}
	request := RouteRequest{ID: "arg-" + hex.EncodeToString(nonce[:]), RootFingerprint: store.Fingerprint(), Identity: identity, CreatedAt: now, ExpiresAt: now.Add(RouteLease), PromptSHA256: promptHash, CandidatesSHA256: hash, Candidates: candidates, SuggestedID: suggested(prompt, candidates)}
	raw, err := encodeRoute(request)
	if err != nil {
		return RouteRequest{}, err
	}
	if err := ctx.Err(); err != nil {
		return RouteRequest{}, err
	}
	if beforePublish != nil {
		if err := beforePublish(); err != nil {
			return RouteRequest{}, err
		}
	}
	if err := writeLoaded(ctx, store, routePath(identity), loaded, raw); err != nil {
		if publicationCommitted(err) {
			return request, err
		}
		return RouteRequest{}, err
	}
	if err := pruneRoutesLocked(ctx, store, now, routePath(identity)); err != nil {
		return request, err
	}
	return request, nil
}

func currentRoute(ctx context.Context, store *safeio.Store, requestID string, identity Identity, now time.Time) (RouteRequest, error) {
	request, _, err := currentRouteVersion(ctx, store, requestID, identity, now)
	return request, err
}

func currentRouteVersion(ctx context.Context, store *safeio.Store, requestID string, identity Identity, now time.Time) (RouteRequest, []byte, error) {
	if !routeID.MatchString(requestID) {
		return RouteRequest{}, nil, errors.New("explicit routing request ID is required")
	}
	request, raw, err := readRouteVersion(store, identity, now)
	if err != nil {
		return request, raw, err
	}
	if request.ID != requestID {
		return request, raw, errors.New("routing request is no longer current")
	}
	candidates, err := liveCandidates(ctx, store, identity, now)
	if err != nil {
		return request, raw, err
	}
	if jsonDigest(candidates) != request.CandidatesSHA256 {
		return request, raw, errors.New("alignment candidates changed; request a fresh routing decision")
	}
	return request, raw, nil
}

func RouteStatus(ctx context.Context, store *safeio.Store, requestID string, identity Identity, now time.Time) (RouteRequest, error) {
	identity, err := routeIdentity(identity)
	if err != nil {
		return RouteRequest{}, err
	}
	if _, err := store.EntryKind(Directory); err != nil {
		return RouteRequest{}, err
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return RouteRequest{}, err
	}
	defer release()
	return currentRoute(ctx, store, requestID, identity, now)
}

func SelectRoute(ctx context.Context, store *safeio.Store, requestID, taskID string, identity Identity, now time.Time) (RouteSelection, error) {
	return selectRoute(ctx, store, requestID, taskID, identity, now, nil)
}

func selectRoute(ctx context.Context, store *safeio.Store, requestID, taskID string, identity Identity, now time.Time, beforePublish func() error) (RouteSelection, error) {
	identity, err := routeIdentity(identity)
	if err != nil {
		return RouteSelection{}, err
	}
	if _, err := path(taskID); err != nil {
		return RouteSelection{}, err
	}
	if _, err := store.EntryKind(Directory); err != nil {
		return RouteSelection{}, err
	}
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return RouteSelection{}, err
	}
	defer release()
	if err := recoverPublications(ctx, store); err != nil {
		return RouteSelection{}, err
	}
	request, loaded, err := currentRouteVersion(ctx, store, requestID, identity, now)
	if err != nil {
		return RouteSelection{}, err
	}
	if request.SelectedID != "" && request.SelectedID != taskID {
		return RouteSelection{}, errors.New("this user turn already selected another target")
	}
	for _, candidate := range request.Candidates {
		if candidate.ID != taskID {
			continue
		}
		if request.SelectedID == "" {
			request.SelectedID = taskID
			request.SelectedAt = now
			raw, err := encodeRoute(request)
			if err != nil {
				return RouteSelection{}, err
			}
			if beforePublish != nil {
				if err := beforePublish(); err != nil {
					return RouteSelection{}, err
				}
			}
			if err := writeLoaded(ctx, store, routePath(identity), loaded, raw); err != nil {
				if publicationCommitted(err) {
					return RouteSelection{Request: request, Selected: candidate, AuthorizationEligible: false, ContextSelectionValidated: true, DeterministicMatch: taskID == request.SuggestedID}, err
				}
				return RouteSelection{}, err
			}
		}
		return RouteSelection{Request: request, Selected: candidate, AuthorizationEligible: false, ContextSelectionValidated: true, DeterministicMatch: taskID == request.SuggestedID}, nil
	}
	return RouteSelection{}, errors.New("selected task is not a current eligible candidate")
}

func ResolveRoute(ctx context.Context, store *safeio.Store, requestID, prompt string, identity Identity, now time.Time) (RouteSelection, error) {
	request, err := RouteStatus(ctx, store, requestID, identity, now)
	if err != nil {
		return RouteSelection{}, err
	}
	hash, err := promptDigest(prompt)
	if err != nil {
		return RouteSelection{}, err
	}
	if request.PromptSHA256 != hash || request.SelectedID == "" {
		return RouteSelection{}, errors.New("routing selection belongs to another prompt or has not been made")
	}
	for _, candidate := range request.Candidates {
		if candidate.ID == request.SelectedID {
			return RouteSelection{Request: request, Selected: candidate, AuthorizationEligible: false, ContextSelectionValidated: true, DeterministicMatch: candidate.ID == request.SuggestedID}, nil
		}
	}
	return RouteSelection{}, errors.New("routing selection is invalid")
}
