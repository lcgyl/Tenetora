package installmachine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

var ErrRecovery = errors.New("unfinished or changed machine operation requires its original recovery records")

const journalFormat = "tenetora-go-machine-journal-v1"

// MaxUpgradeResultBytes bounds aggregate machine outcomes shared by the
// upgrade worker and the durable recovery journal.
const MaxUpgradeResultBytes = 16 * strictjson.MaxBytes

type privateSnapshot struct {
	Key     string
	Kind    string
	Payload []byte
}

type snapshotReference struct {
	Key    string                  `json:"key"`
	Kind   string                  `json:"kind"`
	Path   string                  `json:"path"`
	SHA256 string                  `json:"sha256"`
	Size   int                     `json:"size"`
	Proof  safeio.PublicationProof `json:"proof"`
}

type beforeIndex struct {
	Format    string              `json:"format"`
	Operation string              `json:"operation"`
	IntentSHA string              `json:"intent_sha256"`
	Entries   []snapshotReference `json:"entries"`
}

type machineEvent struct {
	Format    string          `json:"format"`
	Operation string          `json:"operation"`
	Sequence  uint64          `json:"sequence"`
	Previous  string          `json:"previous_sha256"`
	Phase     string          `json:"phase"`
	Facts     json.RawMessage `json:"facts"`
}

// machineJournal uses immutable records. A same-byte replacement never becomes
// the selected control input, and a valid prefix cannot authorize application
// until the complete Before index has actually been published.
type machineJournal struct {
	domain                   journalIntentDomain
	store                    *safeio.Store // Borrowed from the retained lease; never closed here.
	id                       string
	prefix                   string
	sequence                 uint64
	previous                 string
	before                   *safeio.InputVersion
	beforeSHA                string
	beforePath               string
	proof                    safeio.PublicationProof
	snapshots                []snapshotReference
	active                   safeio.PublicationProof
	terminal                 safeio.PublicationProof
	activation               safeio.PublicationProof
	settlement               safeio.PublicationProof
	qualify                  func(context.Context, string) error
	slot                     *safeio.InputVersion
	slotRaw                  []byte
	slotName                 string
	stream                   *safeio.ControlJournal
	streamRef                *safeio.ControlJournalRef
	descriptor               safeio.PublicationProof
	slotBefore               *safeio.PublicationProof
	publications             map[string]safeio.PublicationProof
	transitions              []machineSlotTransition
	checkpoint               func(context.Context, string) error
	terminalReferenceEscaped bool
}

type activeOperation struct {
	Format        string                    `json:"format"`
	Operation     string                    `json:"operation"`
	BeforeSHA     string                    `json:"before_sha256"`
	BeforeProof   safeio.PublicationProof   `json:"before_proof"`
	Settled       bool                      `json:"settled"`
	TerminalProof safeio.PublicationProof   `json:"terminal_proof"`
	ActiveProof   safeio.PublicationProof   `json:"active_proof"`
	Stream        *safeio.ControlJournalRef `json:"stream,omitempty"`
}

type terminalDecision struct {
	Format    string `json:"format"`
	Operation string `json:"operation"`
	BeforeSHA string `json:"before_sha256"`
	LastEvent string `json:"last_event_sha256"`
	Decision  string `json:"decision"`
}

func digest(data []byte) string {
	value := sha256.Sum256(data)
	return hex.EncodeToString(value[:])
}

func publishJournalRecord(ctx context.Context, store *safeio.Store, name string, raw []byte) (proof safeio.PublicationProof, returned error) {
	return publishJournalRecordAuthorized(ctx, store, name, raw, nil)
}

func publishJournalRecordAuthorized(ctx context.Context, store *safeio.Store, name string, raw []byte, authorize func(safeio.PublicationProof) error) (proof safeio.PublicationProof, returned error) {
	returned = store.PublishModeContext(ctx, name, raw, 0600, func(proposed safeio.PublicationProof) error {
		proof = proposed
		if authorize != nil {
			return authorize(proposed)
		}
		return nil
	})
	if returned != nil {
		return proof, returned
	}
	if err := store.CheckPublication(ctx, proof); err != nil {
		return proof, &safeio.FixedError{Outcome: safeio.FixedOutcome{Status: "machine-record-final-check-unconfirmed", Target: name, Published: true, Committed: true, Durable: true, RecoveryRequired: true}, Cause: err}
	}
	return proof, nil
}

func (j *machineJournal) recordPath(name string) string { return j.prefix + j.id + "." + name }

func checkMachineControlParent(ctx context.Context, store *safeio.Store) error {
	purpose := safeio.MetadataPrivateOwned
	if runtime.GOOS == "windows" {
		purpose = safeio.MetadataOwnedDirectory
	}
	parent, err := store.SelectMetadata(ctx, ".", purpose)
	if err != nil {
		return fmt.Errorf("machine control requires an owned runtime parent without untrusted write access: %w", err)
	}
	return parent.Close()
}

func createJournal(ctx context.Context, store *safeio.Store, prefix string, intent any, snapshots []privateSnapshot, qualifier ...func(context.Context, string) error) (*machineJournal, error) {
	return createJournalForDomain(ctx, store, prefix, intent, snapshots, journalIntentDomain{}, qualifier...)
}
func createJournalForDomain(ctx context.Context, store *safeio.Store, prefix string, intent any, snapshots []privateSnapshot, domain journalIntentDomain, qualifier ...func(context.Context, string) error) (out *machineJournal, returned error) {
	domain, err := domain.resolved()
	if err != nil {
		return nil, err
	}

	if len(snapshots) == 0 {
		return nil, errors.New("machine transaction requires the complete participant Before set")
	}
	if prefix == "" || len(prefix) > 120 || strings.ContainsAny(prefix, "/\\\x00\r\n") || prefix == "." || prefix == ".." {
		return nil, errors.New("machine journal requires a bounded native relative file prefix")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(nonce[:])
	j := &machineJournal{store: store, id: id, prefix: prefix, slotName: prefix + "active.json", domain: domain}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, j.close())
		}
	}()
	if len(qualifier) > 1 {
		return nil, errors.New("invalid machine journal qualifier")
	}
	if len(qualifier) == 1 {
		j.qualify = qualifier[0]
	}
	if err := checkMachineControlParent(ctx, store); err != nil {
		return nil, err
	}
	settled, err := j.maintainHistory(ctx, machineHistoryLimit)
	if err != nil {
		return nil, err
	}
	if err := j.selectSettled(ctx, settled); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(intent)
	if err != nil || len(raw) > strictjson.MaxBytes {
		return nil, errors.Join(errors.New("machine intent exceeds the bounded protocol"), err)
	}
	if _, err := j.publish(ctx, j.recordPath("intent.json"), raw); err != nil {
		return nil, err
	}
	index := beforeIndex{Format: journalFormat, Operation: id, IntentSHA: digest(raw)}
	keys := map[string]bool{}
	for n, snapshot := range snapshots {
		if snapshot.Key == "" || keys[snapshot.Key] || !json.Valid(snapshot.Payload) || len(snapshot.Payload) > 16*strictjson.MaxBytes {
			return nil, errors.New("machine Before contains duplicate, invalid or oversized private input")
		}
		keys[snapshot.Key] = true
		name := j.recordPath(fmt.Sprintf("before-%08d.json", n))
		proof, err := j.publish(ctx, name, snapshot.Payload)
		if err != nil {
			return nil, err
		}
		index.Entries = append(index.Entries, snapshotReference{snapshot.Key, snapshot.Kind, name, digest(snapshot.Payload), len(snapshot.Payload), proof})
	}
	raw, err = json.Marshal(index)
	if err != nil || len(raw) > 16*strictjson.MaxBytes {
		return nil, errors.Join(errors.New("machine Before index exceeds the bounded protocol"), err)
	}
	j.beforePath, j.beforeSHA = j.recordPath("before.json"), digest(raw)
	j.proof, err = j.publish(ctx, j.beforePath, raw)
	if err != nil {
		return nil, err
	}
	actual, selected, err := store.SelectInput(ctx, j.beforePath, 16*strictjson.MaxBytes, safeio.InputPrivateState)
	if err != nil {
		return nil, err
	}
	facts, factErr := selected.Facts()
	if digest(actual) != j.beforeSHA || factErr != nil || facts.NativeID != j.proof.FileID {
		return nil, errors.Join(safeio.ErrChanged, selected.Close())
	}
	j.before, j.previous, j.snapshots = selected, j.beforeSHA, index.Entries
	if j.slot != nil {
		if err := j.qualifyPath(ctx, j.slotName); err != nil {
			return nil, err
		}
		p, err := store.AnchorInput(ctx, j.slotName, digest(j.slotRaw), 0600, j.slot)
		if err != nil {
			return nil, err
		}
		j.slotBefore = &p
	}
	if err := j.createControlStream(ctx); err != nil {
		return nil, err
	}
	if err := j.createDescriptor(ctx); err != nil {
		return nil, err
	}
	return j, nil
}

func (j *machineJournal) activate(ctx context.Context) error {
	if err := j.check(ctx); err != nil {
		return err
	}
	if err := j.controlCheckpoint(ctx, "machine-control-descriptor"); err != nil {
		return err
	}
	raw, err := json.Marshal(activeOperation{Format: journalFormat, Operation: j.id, BeforeSHA: j.beforeSHA, BeforeProof: j.proof, Stream: j.streamRef})
	if err != nil {
		return err
	}
	if len(j.transitions) == 0 {
		if err := j.publishSlot(ctx, raw, j.slotBefore); err != nil {
			return err
		}
	} else if err := j.resumeSlot(ctx, j.transitions[0]); err != nil {
		return err
	}
	if err := j.controlCheckpoint(ctx, "machine-control-active"); err != nil {
		return err
	}
	activationRaw, err := json.Marshal(activeOperation{Format: journalFormat, Operation: j.id, BeforeSHA: j.beforeSHA, BeforeProof: j.proof, ActiveProof: j.active, Stream: j.streamRef})
	if err != nil {
		return err
	}
	j.activation, err = j.ensureRecord(ctx, j.recordPath("activation.json"), activationRaw)
	if err != nil {
		return err
	}
	return j.controlCheckpoint(ctx, "machine-control-activation")
}

func (j *machineJournal) decide(ctx context.Context, decision string, checks ...func() error) (committed, durable bool, returned error) {
	if decision != "applied" && decision != "compensated" {
		return false, false, errors.New("invalid machine terminal decision")
	}
	if err := j.check(ctx); err != nil {
		return false, false, err
	}
	raw, err := json.Marshal(terminalDecision{journalFormat, j.id, j.beforeSHA, j.previous, decision})
	if err != nil {
		return false, false, err
	}
	name := j.recordPath("terminal.json")
	j.terminal, err = j.publish(ctx, name, raw, checks...)
	if err != nil {
		if outcome, ok := safeio.FixedOutcomeFromError(err); ok && outcome.Target == name && outcome.Committed {
			return true, outcome.Durable, err
		}
		return false, false, err
	}
	return true, true, nil
}

func (j *machineJournal) check(ctx context.Context) error {
	if j == nil || j.before == nil {
		return errors.New("machine Before is not sealed")
	}
	raw, err := j.store.ReadInput(ctx, j.beforePath, 16*strictjson.MaxBytes, j.before)
	if err != nil {
		return err
	}
	if digest(raw) != j.beforeSHA {
		return safeio.ErrChanged
	}
	if err := j.store.CheckPublication(ctx, j.proof); err != nil {
		return err
	}
	if j.stream != nil {
		if err := j.stream.Check(ctx); err != nil {
			return err
		}
	}
	if j.activation.Format != "" {
		if err := j.store.CheckPublication(ctx, j.activation); err != nil {
			return err
		}
	}
	if j.active.Format != "" {
		if j.slot == nil {
			return ErrRecovery
		}
		raw, err := j.store.ReadInput(ctx, j.slotName, strictjson.MaxBytes, j.slot)
		if err != nil {
			return err
		}
		if digest(raw) != digest(j.slotRaw) {
			return safeio.ErrChanged
		}
		if err := j.store.CheckPublication(ctx, j.active); err != nil {
			return err
		}
	}
	for _, snapshot := range j.snapshots {
		if err := j.store.CheckPublication(ctx, snapshot.Proof); err != nil {
			return err
		}
	}
	return nil
}

func (j *machineJournal) append(ctx context.Context, phase string, facts any) error {
	if err := j.check(ctx); err != nil {
		return err
	}
	payload, err := json.Marshal(facts)
	if err != nil {
		return err
	}
	event := machineEvent{journalFormat, j.id, j.sequence + 1, j.previous, phase, payload}
	raw, err := json.Marshal(event)
	if err != nil || len(raw) > MaxUpgradeResultBytes {
		return errors.Join(errors.New("machine progress record exceeds the bounded protocol"), err)
	}
	name := j.recordPath(fmt.Sprintf("event-%08d.json", event.Sequence))
	if _, err := j.publish(ctx, name, raw); err != nil {
		return err
	}
	j.sequence, j.previous = event.Sequence, digest(raw)
	return nil
}

func (j *machineJournal) close() (err error) {
	if j == nil {
		return nil
	}
	if j.before != nil {
		err = errors.Join(err, j.before.Close())
		j.before = nil
	}
	if j.slot != nil {
		err = errors.Join(err, j.slot.Close())
		j.slot = nil
	}
	if j.stream != nil {
		err = errors.Join(err, j.stream.Close())
		j.stream = nil
	}
	return err
}

func (j *machineJournal) qualifyPath(ctx context.Context, name string) error {
	if j.qualify != nil {
		return j.qualify(ctx, name)
	}
	return ctx.Err()
}
func (j *machineJournal) publish(ctx context.Context, name string, raw []byte, checks ...func() error) (safeio.PublicationProof, error) {
	if err := j.qualifyPath(ctx, name); err != nil {
		return safeio.PublicationProof{}, err
	}
	proof, err := publishJournalRecordAuthorized(ctx, j.store, name, raw, func(proof safeio.PublicationProof) error {
		for _, check := range checks {
			if err := check(); err != nil {
				return err
			}
		}
		return j.recordPublication(ctx, "issued", proof)
	})
	if err != nil {
		return proof, err
	}
	if err := j.recordPublication(ctx, "observed", proof); err != nil {
		return proof, &safeio.FixedError{Outcome: safeio.FixedOutcome{Status: "machine-publication-feedback-unconfirmed", Target: name, Published: true, Committed: true, Durable: true, RecoveryRequired: true}, Cause: err}
	}
	return proof, nil
}

// selectSettled observes a completed predecessor, never replays a machine.
// Pending/modified control scenes require the original operation's recovery
// factory, which this first same-source coordinator does not implement.
func (j *machineJournal) selectSettled(ctx context.Context, expected safeio.PublicationProof) error {
	if expected == (safeio.PublicationProof{}) {
		if _, err := j.store.EntryKind(j.slotName); !missingControl(err) {
			return errors.Join(ErrRecovery, err)
		}
		return nil
	}
	raw, selected, err := j.store.SelectPublicationInput(ctx, expected, j.slotName, strictjson.MaxBytes)
	if err != nil {
		return errors.Join(ErrRecovery, err)
	}
	j.slot, j.slotRaw = selected, raw
	var active activeOperation
	if strictjson.Decode(raw, &active) != nil || !active.Settled {
		return ErrRecovery
	}
	if err := j.store.CheckPublication(ctx, active.BeforeProof); err != nil {
		return errors.Join(ErrRecovery, err)
	}
	if err := j.store.CheckPublication(ctx, active.TerminalProof); err != nil {
		return errors.Join(ErrRecovery, err)
	}
	return nil
}

// settle updates only this operation's original selected active slot. The
// immutable terminal remains independently checkable; no directory is created
// for control cleanup and known machine commitment survives a settlement error.
func (j *machineJournal) settle(ctx context.Context) error {
	if j.terminal.Format == "" || j.slot == nil {
		return ErrRecovery
	}
	if err := j.check(ctx); err != nil {
		return err
	}
	if err := j.store.ConfirmPublicationDurable(ctx, j.terminal, strictjson.MaxBytes); err != nil {
		return err
	}
	raw, err := json.Marshal(activeOperation{Format: journalFormat, Operation: j.id, BeforeSHA: j.beforeSHA, BeforeProof: j.proof, Settled: true, TerminalProof: j.terminal, Stream: j.streamRef})
	if err != nil {
		return err
	}
	j.settlement, err = j.ensureRecord(ctx, j.recordPath("settled.json"), raw)
	if err != nil {
		return err
	}
	if err := j.controlCheckpoint(ctx, "machine-control-settled"); err != nil {
		return err
	}
	if len(j.transitions) < 2 {
		before := j.active
		return j.publishSlot(ctx, raw, &before)
	}
	return j.resumeSlot(ctx, j.transitions[len(j.transitions)-1])
}
