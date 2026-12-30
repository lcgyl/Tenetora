package findingack

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const preparedKind = "finding-acknowledgement-prepared"

type AuditRef struct {
	EventID         string `json:"event_id"`
	EventSHA256     string `json:"event_sha256"`
	CandidateSHA256 string `json:"candidate_sha256"`
	Kind            string `json:"kind"`
}
type Document struct {
	Format          string   `json:"format"`
	SchemaVersion   int      `json:"schema_version"`
	RootFingerprint string   `json:"root_fingerprint"`
	Revision        uint64   `json:"revision"`
	Records         []Record `json:"acknowledgements"`
	Audit           AuditRef `json:"audit"`
}
type Summary struct {
	Status   string `json:"status"`
	Stored   int    `json:"stored"`
	Active   int    `json:"active"`
	Applied  int    `json:"applied"`
	Expired  int    `json:"expired"`
	Stale    int    `json:"stale"`
	Revision uint64 `json:"revision"`
}
type Request struct {
	Finding         Finding
	OwnerID, Reason string
	ExpiresDays     int
	Now             time.Time
	BeforeCommit    func(context.Context) (Finding, error)
}
type Mutation struct {
	Status                 string   `json:"status"`
	Action                 string   `json:"action"`
	FindingID              string   `json:"finding_id"`
	ExpiresAt              string   `json:"expires_at,omitempty"`
	OperationCommitted     bool     `json:"operation_committed"`
	PreparedIntentRetained bool     `json:"prepared_intent_retained"`
	Audit                  AuditRef `json:"audit"`
	Revision               uint64   `json:"revision"`
	AuthorizationEligible  bool     `json:"authorization_eligible"`
}

var ownerPattern = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)
var hexPattern = lazypattern.New(`^[0-9a-f]{64}$`)
var eventPattern = lazypattern.New(`^evtg-[0-9a-f]{32}$`)
var localHome = lazypattern.New(`(^|[^A-Za-z0-9_.-])/(Users|home)/[^/\\\s]+|(?i)(^|[^A-Za-z0-9_.-])[A-Z]:\\Users\\[^\\\s]+`)

func NormalizeReason(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" || !utf8.ValidString(value) || len([]rune(value)) > 240 || strings.ContainsAny(value, "\r\n\x00") || localHome.MatchString(value) || inputguard.RedactData(value) != value {
		return "", errors.New("acknowledgement reason must be one safe line of1-240 characters without credentials or user-home paths")
	}
	return value, nil
}
func NormalizeOwner(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		value = "local-user"
	}
	if !ownerPattern.MatchString(value) {
		return "", errors.New("acknowledgement owner is not a portable identifier")
	}
	return value, nil
}
func sum(raw []byte) string    { return digest(raw) }
func digest(raw []byte) string { value := sha256Sum(raw); return value }
func candidateHash(value Document) string {
	value.Audit = AuditRef{}
	raw, _ := json.Marshal(value)
	return digest(raw)
}
func empty(store *safeio.Store) Document {
	return Document{Format: Format, SchemaVersion: 1, RootFingerprint: store.Fingerprint(), Records: []Record{}}
}
func validateRecord(value Record) error {
	if !hexPattern.MatchString(value.Fingerprint) || value.FindingID != "tnfg-"+component(value.Code)+"-"+component(value.Tool)+"-"+component(value.Scope)+"-"+value.Fingerprint[:12] {
		return errors.New("acknowledgement identity is invalid")
	}
	if _, err := NormalizeReason(value.Reason); err != nil {
		return err
	}
	if actor, err := NormalizeOwner(value.OwnerID); err != nil || actor != value.OwnerID {
		return errors.New("acknowledgement owner is invalid")
	}
	created, err := time.Parse(time.RFC3339Nano, value.CreatedAt)
	if err != nil {
		return err
	}
	expires, err := time.Parse(time.RFC3339Nano, value.ExpiresAt)
	if err != nil || !created.Before(expires) || expires.Sub(created) > 90*24*time.Hour {
		return errors.New("acknowledgement lifetime is invalid")
	}
	return nil
}
func decode(raw []byte, store *safeio.Store) (Document, error) {
	value := empty(store)
	var wire struct {
		Format          string            `json:"format"`
		SchemaVersion   int               `json:"schema_version"`
		RootFingerprint string            `json:"root_fingerprint"`
		Revision        uint64            `json:"revision"`
		Records         []json.RawMessage `json:"acknowledgements"`
		Audit           json.RawMessage   `json:"audit"`
	}
	if err := strictjson.DecodeFields(raw, &wire, "format", "schema_version", "root_fingerprint", "revision", "acknowledgements", "audit"); err != nil {
		return value, err
	}
	if wire.Format != Format || wire.SchemaVersion != 1 || wire.RootFingerprint != store.Fingerprint() || wire.Revision == 0 || wire.Records == nil || len(wire.Records) > MaxRecords {
		return value, errors.New("acknowledgement document version, root or shape is invalid")
	}
	value.Revision = wire.Revision
	seen := map[string]bool{}
	for _, raw := range wire.Records {
		var record Record
		if err := strictjson.DecodeFields(raw, &record, "finding_id", "fingerprint", "code", "tool", "scope", "reason", "owner_id", "created_at", "expires_at"); err != nil {
			return value, err
		}
		if err := validateRecord(record); err != nil {
			return value, err
		}
		if seen[record.FindingID] {
			return value, errors.New("duplicate acknowledgement id")
		}
		seen[record.FindingID] = true
		value.Records = append(value.Records, record)
	}
	if err := strictjson.DecodeFields(wire.Audit, &value.Audit, "event_id", "event_sha256", "candidate_sha256", "kind"); err != nil {
		return value, err
	}
	if !eventPattern.MatchString(value.Audit.EventID) || !hexPattern.MatchString(value.Audit.EventSHA256) || value.Audit.Kind != preparedKind || value.Audit.CandidateSHA256 != candidateHash(value) {
		return value, errors.New("acknowledgement audit provenance is invalid")
	}
	return value, nil
}

type input struct {
	document Document
	raw      []byte
	version  *safeio.InputVersion
	space    *namespace
	present  bool
}

func (i *input) close() {
	if i != nil {
		i.version.Close()
		i.space.close()
	}
}
func readInput(ctx context.Context, store *safeio.Store) (*input, error) {
	value := &input{document: empty(store)}
	var err error
	value.space, err = selectNamespace(ctx, store, false)
	if err != nil {
		return value, err
	}
	raw, version, err := store.SelectInput(ctx, Path, strictjson.MaxBytes, safeio.InputPrivateState)
	value.version = version
	if absent(err) {
		return value, checkInput(ctx, store, value)
	}
	if err != nil {
		return value, err
	}
	document, err := decode(raw, store)
	if err != nil {
		return value, err
	}
	value.raw, value.document, value.present = raw, document, true
	return value, checkInput(ctx, store, value)
}
func Read(ctx context.Context, root string) (Document, error) {
	if ctx.Err() != nil {
		return Document{}, ctx.Err()
	}
	store, err := governance.OpenProjectRoot(root)
	if err != nil {
		return Document{}, err
	}
	defer store.Close()
	value, err := readInput(ctx, store)
	if value != nil {
		defer value.close()
	}
	if err != nil {
		return empty(store), err
	}
	if err := checkInput(ctx, store, value); err != nil {
		return empty(store), err
	}
	return value.document, ctx.Err()
}

// Apply authenticates current ordinary data and recomputes every finding's
// identity. A retained prepared intent alone never suppresses a finding, and
// expiry of unrelated historical trail retention does not revoke a valid row.
func Apply(ctx context.Context, root string, findings []Finding, now time.Time) ([]Finding, Summary, error) {
	result := make([]Finding, len(findings))
	for i, value := range findings {
		result[i] = Identify(value)
	}
	summary := Summary{Status: "not-configured"}
	doc, err := Read(ctx, root)
	if err != nil {
		summary.Status = "invalid"
		return result, summary, err
	}
	summary.Revision = doc.Revision
	summary.Stored = len(doc.Records)
	if doc.Revision > 0 {
		summary.Status = "ready"
	}
	active := map[string]Record{}
	for _, record := range doc.Records {
		created, _ := time.Parse(time.RFC3339Nano, record.CreatedAt)
		expires, _ := time.Parse(time.RFC3339Nano, record.ExpiresAt)
		if !expires.After(now) {
			summary.Expired++
			continue
		}
		if created.After(now) {
			continue
		}
		summary.Active++
		active[record.FindingID] = record
	}
	for i, value := range result {
		record, ok := active[value.FindingID]
		if !ok || !value.Acknowledgeable || record.Fingerprint != value.Fingerprint {
			continue
		}
		copy := record
		result[i].Acknowledged = true
		result[i].Acknowledgement = &copy
		summary.Applied++
	}
	summary.Stale = summary.Active - summary.Applied
	return result, summary, nil
}
func Acknowledge(ctx context.Context, root string, request Request) (Mutation, error) {
	return mutate(ctx, root, request, "acknowledge", nil)
}
func Unacknowledge(ctx context.Context, root string, request Request) (Mutation, error) {
	return mutate(ctx, root, request, "unacknowledge", nil)
}
func mutate(ctx context.Context, root string, request Request, action string, afterPublication func() error) (result Mutation, returned error) {
	result = Mutation{Status: "error", Action: action}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if request.Now.IsZero() {
		return result, errors.New("acknowledgement requires one explicit clock")
	}
	actor, err := NormalizeOwner(request.OwnerID)
	if err != nil {
		return result, err
	}
	identified := Identify(request.Finding)
	result.FindingID = identified.FindingID
	reason := ""
	if action == "acknowledge" {
		if !identified.Acknowledgeable {
			return result, errors.New("only actionable attention findings can be acknowledged; blocking findings must be resolved")
		}
		if request.ExpiresDays < 1 || request.ExpiresDays > 90 {
			return result, errors.New("acknowledgement lifetime must be1-90 days")
		}
		reason, err = NormalizeReason(request.Reason)
		if err != nil {
			return result, err
		}
	}
	store, err := governance.OpenProjectRoot(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	selected, err := selectRoot(ctx, store)
	if err != nil {
		return result, err
	}
	defer selected.close()
	initial, err := readInput(ctx, store)
	if initial != nil {
		defer initial.close()
	}
	pending := pendingInput(err)
	if err != nil && !pending {
		return result, err
	}
	build := func(previous Document) (Document, error) {
		if previous.Revision == math.MaxUint64 {
			return previous, errors.New("acknowledgement revision exhausted")
		}
		next := previous
		next.Records = []Record{}
		matched := false
		for _, record := range previous.Records {
			expires, _ := time.Parse(time.RFC3339Nano, record.ExpiresAt)
			if !expires.After(request.Now) {
				continue
			}
			if record.FindingID == identified.FindingID {
				matched = true
				if record.OwnerID != actor {
					return previous, errors.New("acknowledgement is owned by another actor")
				}
				continue
			}
			next.Records = append(next.Records, record)
		}
		if action == "unacknowledge" && !matched {
			return previous, errors.New("no active acknowledgement matches this current finding")
		}
		if action == "acknowledge" {
			next.Records = append(next.Records, Record{FindingID: identified.FindingID, Fingerprint: identified.Fingerprint, Code: identified.Code, Tool: identified.Tool, Scope: identified.Scope, Reason: reason, OwnerID: actor, CreatedAt: request.Now.UTC().Format(time.RFC3339Nano), ExpiresAt: request.Now.UTC().Add(time.Duration(request.ExpiresDays) * 24 * time.Hour).Format(time.RFC3339Nano)})
		}
		if len(next.Records) > MaxRecords {
			return previous, errors.New("acknowledgement record limit exceeded")
		}
		slices.SortFunc(next.Records, func(a, b Record) int { return strings.Compare(a.FindingID, b.FindingID) })
		next.Revision++
		next.Audit = AuditRef{}
		return next, nil
	}
	if !pending {
		if _, err := build(initial.document); err != nil {
			return result, err
		}
	}
	if _, err := history.Read(ctx, store); err != nil {
		return result, err
	}
	if err := selected.prepare(ctx); err != nil {
		return result, err
	}
	release, err := selected.lock(ctx)
	if err != nil {
		return result, err
	}
	var publishedVersion *safeio.InputVersion
	checkPublished := func() error {
		if err := selected.check(context.Background()); err != nil {
			return err
		}
		if !result.OperationCommitted {
			return nil
		}
		if publishedVersion == nil {
			return errors.New("committed acknowledgement output cannot be pinned")
		}
		return publishedVersion.Check(context.Background(), store, Path)
	}
	defer func() {
		if releaseErr := release(); releaseErr != nil {
			returned = errors.Join(returned, releaseErr)
		}
		if fenceErr := checkPublished(); fenceErr != nil {
			returned = errors.Join(returned, fenceErr)
		}
		publishedVersion.Close()
		if returned != nil && result.OperationCommitted {
			result.Status = "committed-output-changed"
		}
	}()
	if recovery, recoverErr := store.RecoverFixed(ctx, Path); recoverErr != nil {
		if recovery.RecoveryRequired {
			result.Status = "recovery-required"
		}
		return result, recoverErr
	}
	current, err := readInput(ctx, store)
	if current != nil {
		defer current.close()
	}
	if err != nil {
		return result, err
	}
	candidate, err := build(current.document)
	if err != nil {
		return result, err
	}
	if request.BeforeCommit != nil {
		fresh, err := request.BeforeCommit(ctx)
		if err != nil {
			return result, err
		}
		fresh = Identify(fresh)
		if fresh.FindingID != identified.FindingID || fresh.Fingerprint != identified.Fingerprint || action == "acknowledge" && !fresh.Acknowledgeable {
			return result, errors.New("current finding changed before acknowledgement")
		}
	}
	if err := selected.check(ctx); err != nil {
		return result, err
	}
	if err := checkInput(ctx, store, current); err != nil {
		return result, err
	}
	hash := candidateHash(candidate)
	metadata, _ := json.Marshal(map[string]any{"format": Format, "action": action, "status": "prepared", "candidate_sha256": hash, "finding_id": identified.FindingID, "owner_id": actor, "authorization_eligible": false})
	event, err := history.AppendChecked(ctx, store, "finding-ack-manager", "", preparedKind, metadata, func(history.Snapshot) error {
		if err := selected.check(ctx); err != nil {
			return err
		}
		return checkInput(ctx, store, current)
	})
	if err != nil {
		return result, err
	}
	result.PreparedIntentRetained = true
	candidate.Audit = AuditRef{EventID: event.Body.EventID, EventSHA256: event.SHA256, CandidateSHA256: hash, Kind: preparedKind}
	result.Audit = candidate.Audit
	raw, err := json.MarshalIndent(candidate, "", "  ")
	if err != nil {
		return result, err
	}
	raw = append(raw, '\n')
	if len(raw) > strictjson.MaxBytes {
		return result, errors.New("acknowledgement document exceeds limit")
	}
	var proof safeio.PublicationProof
	authorize := func(value safeio.PublicationProof) error { proof = value; return selected.check(ctx) }
	if current.present {
		facts, factsErr := current.version.Facts()
		if factsErr != nil {
			return result, factsErr
		}
		err = store.ReplaceInput(ctx, Path, digest(current.raw), facts.Mode.Perm(), current.version, raw, 0600, strictjson.MaxBytes, authorize)
	} else {
		err = store.PublishModeContext(ctx, Path, raw, 0600, authorize)
	}
	fixed, fixedError := safeio.FixedOutcomeFromError(err)
	result.OperationCommitted = err == nil || fixedError && fixed.Committed || !fixedError && proof.Format != "" && store.CheckPublication(context.Background(), proof) == nil
	if result.OperationCommitted {
		result.Revision = candidate.Revision
		if action == "acknowledge" {
			result.ExpiresAt = request.Now.UTC().Add(time.Duration(request.ExpiresDays) * 24 * time.Hour).Format(time.RFC3339Nano)
		}
	}
	if result.OperationCommitted {
		if proof.Format == "" {
			err = errors.Join(err, errors.New("committed acknowledgement publication proof unavailable"))
		} else {
			var openErr error
			publishedVersion, openErr = publicationInput(context.Background(), store, proof)
			err = errors.Join(err, openErr)
		}
		if afterPublication != nil {
			err = errors.Join(err, afterPublication())
		}
		err = errors.Join(err, ctx.Err(), checkPublished())
	}
	if proof.Format != "" {
		err = errors.Join(err, store.CleanupPublication(context.Background(), proof))
	}
	if result.OperationCommitted {
		err = errors.Join(err, checkPublished())
	}
	if !result.OperationCommitted && err != nil {
		result.Status = "publication-unconfirmed"
	}

	if err != nil {
		if result.OperationCommitted {
			result.Status = "committed-output-changed"
		}
		return result, err
	}
	result.Status = "pass"
	return result, nil
}
func checkInput(ctx context.Context, store *safeio.Store, value *input) error {
	if err := value.space.check(ctx); err != nil {
		return err
	}
	if !value.present {
		if _, err := store.EntryKind(Path); !absent(err) {
			return errors.Join(safeio.ErrChanged, err)
		}
		return value.space.check(ctx)
	}
	if err := value.version.Check(ctx, store, Path); err != nil {
		return err
	}
	return value.space.check(ctx)
}

// Bind the committed public name to the original publication identity before
// selecting its bytes. Cleanup of the separate proof anchor does not revoke the
// retained public output or turn a later foreign replacement into our output.
func publicationInput(ctx context.Context, store *safeio.Store, proof safeio.PublicationProof) (*safeio.InputVersion, error) {
	if err := store.CheckPublication(ctx, proof); err != nil {
		return nil, err
	}
	meta, err := store.SelectMetadata(ctx, Path, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	defer meta.Close()
	facts, err := meta.Facts()
	if err != nil || facts.NativeID != proof.FileID {
		return nil, errors.Join(safeio.ErrChanged, err)
	}
	_, version, err := store.SelectInputFromMetadata(ctx, Path, strictjson.MaxBytes, meta)
	if err != nil {
		return nil, err
	}
	if err := store.CheckPublication(ctx, proof); err != nil {
		version.Close()
		return nil, err
	}
	return version, nil
}
