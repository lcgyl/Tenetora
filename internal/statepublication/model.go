// Package statepublication binds the three native authority state wires to
// exact candidate intents and durable terminal history facts. It grants no
// business approval or execution permission and never reads Python state.
package statepublication

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"path"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
)

const Format = "tenetora-go-state-publication-v1"
const TerminalKind = "state-publication-terminal-v1"
const IntentField = "publication_intent_sha256"
const maxIntentBytes = 2 * 1024 * 1024

var ErrPending = errors.New("native state publication is pending; explicit mutation must recover it")
var ErrConflict = errors.New("native state publication is conflicting; current and retained data preserved")
var digestPattern = lazypattern.New(`^[0-9a-f]{64}$`)
var intentIDPattern = lazypattern.New(`^spg-[0-9a-f]{32}$`)

type Config struct {
	Domain, Target, LockPath, IntentPath, Format, CandidateKind string
}

func ConfigForDomain(domain string) (Config, error) {
	const base = ".tenetora/state/go-v1"
	var expected Config
	switch domain {
	case "control":
		expected = Config{"control", base + "/control.json", base + "/.control.lock", base + "/control-publication/intent.json", "tenetora-go-control-v9", "control-state-candidate-v8"}
	case "feature":
		expected = Config{"feature", base + "/features/state.json", base + "/features/.features.lock", base + "/features/publication/intent.json", "tenetora-go-feature-delivery-v2", "feature-state-candidate-v1"}
	case "impact":
		expected = Config{"impact", base + "/impact/current.json", base + "/impact/.impact.lock", base + "/impact/publication/intent.json", "tenetora-go-change-impact-v2", "change-impact-candidate-v1"}
	default:
		return Config{}, ErrConflict
	}
	return expected, nil
}

func (c Config) validate() error {
	expected, err := ConfigForDomain(c.Domain)
	if err != nil || c != expected {
		return ErrConflict
	}
	return nil
}

type Loaded struct {
	Present      bool
	Raw          []byte
	Body         json.RawMessage
	Revision     uint64
	Candidate    history.Event
	Journal      history.Snapshot
	Recovery     bool
	AuthoritySHA string
	BackupPath   string
}

type Draft struct {
	Body, Metadata json.RawMessage
}

// Result keeps physical publication separate from the domain terminal fact.
// Publication.Committed does not imply Durable or FactDurable. Body/Raw are
// exposed only for a real irreversible publication, including error returns.
type Result struct {
	Raw, Body                  json.RawMessage     `json:"-"`
	Candidate                  history.Event       `json:"-"`
	Publication                safeio.FixedOutcome `json:"publication"`
	FactCommitted, FactDurable bool                `json:"-"`
	IntentSHA                  string              `json:"intent_sha256"`
}

type Error struct {
	Result Result
	Cause  error
}

// RecoveryError reports an earlier transaction encountered before the current
// request entered its mutation. Its publication cause is deliberately not in
// the generic errors.As chain: a nested FixedError must not make request B
// appear committed merely because recovery of transaction A failed.
type RecoveryError struct {
	Result Result
	Cause  error
}

func (e *RecoveryError) Error() string {
	return "previous native publication recovery failed: " + e.Cause.Error()
}
func (e *RecoveryError) Is(target error) bool { return errors.Is(e.Cause, target) }
func RecoveryResultFromError(err error) (Result, bool) {
	var failure *RecoveryError
	if errors.As(err, &failure) {
		return failure.Result, true
	}
	return Result{}, false
}

func (e *Error) Error() string { return e.Cause.Error() }
func (e *Error) Unwrap() error { return e.Cause }
func ResultFromError(err error) (Result, bool) {
	if _, ok := RecoveryResultFromError(err); ok {
		return Result{}, false
	}
	var failure *Error
	if errors.As(err, &failure) {
		return failure.Result, true
	}
	return Result{}, false
}

type wire struct {
	Format  string          `json:"format"`
	Body    json.RawMessage `json:"body"`
	SHA256  string          `json:"sha256"`
	EventID string          `json:"event_id"`
}

type binding struct {
	Format         string    `json:"format"`
	ID             string    `json:"intent_id"`
	Root           string    `json:"root"`
	Domain         string    `json:"domain"`
	Target         string    `json:"target"`
	WireFormat     string    `json:"wire_format"`
	PriorPresent   bool      `json:"prior_present"`
	PriorSHA       string    `json:"prior_sha256"`
	PriorRevision  uint64    `json:"prior_revision"`
	Recovery       bool      `json:"explicit_recovery"`
	AuthoritySHA   string    `json:"prior_authority_sha256"`
	BackupPath     string    `json:"prior_backup_path"`
	ProposalSHA    string    `json:"proposal_sha256"`
	WireSHA        string    `json:"proposed_wire_sha256"`
	Revision       uint64    `json:"revision"`
	MetadataSHA    string    `json:"metadata_sha256"`
	CandidateKind  string    `json:"candidate_kind"`
	Owner          string    `json:"owner"`
	Session        string    `json:"session"`
	CursorSequence uint64    `json:"cursor_sequence"`
	CursorEventID  string    `json:"cursor_event_id"`
	CursorEventSHA string    `json:"cursor_event_sha256"`
	EventID        string    `json:"event_id"`
	Sequence       uint64    `json:"sequence"`
	Timestamp      time.Time `json:"timestamp"`
}

type intent struct {
	Binding  binding         `json:"binding"`
	Body     json.RawMessage `json:"body"`
	Metadata json.RawMessage `json:"metadata"`
}

type candidateBinding struct {
	IntentSHA string `json:"intent_sha256"`
	EventID   string `json:"event_id"`
	EventSHA  string `json:"event_sha256"`
	Sequence  uint64 `json:"sequence"`
}

type terminal struct {
	Binding      binding `json:"binding"`
	IntentSHA    string  `json:"intent_sha256"`
	CandidateID  string  `json:"candidate_event_id"`
	CandidateSHA string  `json:"candidate_event_sha256"`
	Decision     string  `json:"decision"`
	DecisionSHA  string  `json:"decision_sha256"`
	WireSHA      string  `json:"wire_sha256"`
	Durable      bool    `json:"publication_durable"`
}

func hash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func marshal(value any) []byte      { raw, _ := json.Marshal(value); return raw }
func (i intent) sha() string        { return hash(marshal(i.Binding)) }
func candidatePath(c Config) string { return c.IntentPath + ".candidate" }
func intentParent(c Config) string  { return path.Dir(c.IntentPath) }

// Read is the public readonly boundary. A present namespace must have its
// existing domain lock. A genuinely absent namespace is checked against raw
// retained commit history and rechecked against a concurrent first writer.
func Read(ctx context.Context, store *safeio.Store, c Config) (Loaded, error) {
	if err := c.validate(); err != nil {
		return Loaded{}, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		release, err := store.LockExisting(ctx, c.LockPath)
		if err == nil {
			value, loadErr := LoadLocked(ctx, store, c, nil)
			return value, errors.Join(loadErr, release())
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return Loaded{}, err
		}
		value, loadErr := LoadLocked(ctx, store, c, nil)
		if _, lockErr := store.EntryKind(c.LockPath); errors.Is(lockErr, fs.ErrNotExist) {
			if value.Present {
				return Loaded{}, ErrConflict
			}
			return value, loadErr
		} else if lockErr != nil {
			return Loaded{}, lockErr
		}
	}
	return Loaded{}, ErrPending
}
