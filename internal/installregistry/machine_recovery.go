package installregistry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const machineRegistryRecoveryFormat = "tenetora-go-registry-recovery-v1"

type MachineRegistryRecoveryOptions struct {
	Projects     []ProjectRegistration `json:"projects"`
	Globals      []string              `json:"globals"`
	Now          time.Time             `json:"now"`
	SourceSHA256 string                `json:"source_sha256"`
}
type MachineRegistryRecoveryRef struct {
	Journal safeio.ControlJournalRef `json:"journal"`
}
type machineRegistryDirectoryBefore struct {
	Path     string                `json:"path"`
	Present  bool                  `json:"present"`
	Metadata *safeio.MetadataFacts `json:"metadata,omitempty"`
}
type machineRegistryPrivateBefore struct {
	Format      string                           `json:"format"`
	Before      MachineRegistryBefore            `json:"before"`
	Raw         []byte                           `json:"raw"`
	Directories []machineRegistryDirectoryBefore `json:"directories"`
	Lock        *safeio.InputFacts               `json:"lock,omitempty"`
}
type machineRegistryRecoveryHeader struct {
	Format       string                           `json:"format"`
	BeforeProof  safeio.PublicationProof          `json:"before_proof"`
	Homes        Homes                            `json:"homes"`
	Expected     MachineRegistryRecoveryOptions   `json:"expected"`
	Desired      []byte                           `json:"desired"`
	BeforeAnchor safeio.PublicationProof          `json:"before_anchor"`
	Lock         safeio.InputFacts                `json:"lock"`
	LockProof    safeio.PublicationProof          `json:"lock_proof"`
	Directories  []machineRegistryDirectoryBefore `json:"directories"`
	InitialFacts MachineRegistryFacts             `json:"initial_facts"`
}
type machineRegistryRecoveryEvent struct {
	Kind string          `json:"kind"`
	Data json.RawMessage `json:"data"`
}
type machineRegistryRemovalRecord struct {
	Proof   safeio.RemovalProof     `json:"proof"`
	Receipt safeio.InputFacts       `json:"receipt"`
	Anchor  safeio.PublicationProof `json:"anchor"`
}
type machineRegistryRecovery struct {
	control            *safeio.Store
	beforeProof        safeio.PublicationProof
	beforeInput        *safeio.InputVersion
	journal            *safeio.ControlJournal
	header             machineRegistryRecoveryHeader
	ref                MachineRegistryRecoveryRef
	authenticated      bool
	noApply            bool
	finalized          bool
	finalizedHistory   bool
	removalAnchor      safeio.PublicationProof
	removalAnchorInput *safeio.InputVersion
	cleanupProofs      []safeio.PublicationProof
}

func normalizeMachineRegistryRecovery(o MachineRegistryRecoveryOptions, h Homes) (MachineRegistryRecoveryOptions, error) {
	if o.Now.IsZero() || !fingerprintPattern.MatchString(o.SourceSHA256) || len(o.Projects) > MaxProjects {
		return o, errors.New("registry recovery requires exact source, clock and bounded scopes")
	}
	var err error
	o.Globals, err = tools(o.Globals)
	if err != nil {
		return o, err
	}
	o.Now = o.Now.UTC()
	projects := make([]ProjectRegistration, 0, len(o.Projects))
	seen := map[string]bool{}
	for _, p := range o.Projects {
		value, err := normalizeProject(p, h)
		if err != nil {
			return o, err
		}
		if seen[value.Path] {
			return o, errors.New("duplicate registry recovery scope")
		}
		seen[value.Path] = true
		projects = append(projects, value)
	}
	slices.SortFunc(projects, func(a, b ProjectRegistration) int { return strings.Compare(a.Path, b.Path) })
	o.Projects = projects
	return o, nil
}

func readMachineRegistryBefore(ctx context.Context, control *safeio.Store, proof safeio.PublicationProof, h Homes) (machineRegistryPrivateBefore, *safeio.InputVersion, []byte, error) {
	var before machineRegistryPrivateBefore
	if control == nil {
		return before, nil, nil, safeio.ErrChanged
	}
	raw, input, err := control.SelectPublicationInput(ctx, proof, proof.Path, 16*strictjson.MaxBytes)
	if err != nil {
		return before, nil, nil, err
	}
	fail := func(err error) (machineRegistryPrivateBefore, *safeio.InputVersion, []byte, error) {
		return before, nil, nil, errors.Join(err, input.Close())
	}
	if err := strictjson.DecodeBounded(raw, &before, 16*strictjson.MaxBytes); err != nil {
		return fail(err)
	}
	if before.Format != "tenetora-go-machine-registry-before-v1" || before.Before.RegistryPath != filepath.Join(h.RegistryHome, filepath.FromSlash(RegistryPath)) || before.Before.Target.Path != h.RegistryHome || len(before.Directories) == 0 {
		return fail(errors.New("registry Before is not bound to selected homes"))
	}
	if before.Before.Present {
		doc, err := decode(before.Raw, h)
		if err != nil || doc.Revision != before.Before.Revision || hash(before.Raw) != before.Before.SHA256 || before.Before.NativeID == "" || before.Before.Mode == 0 {
			return fail(errors.Join(safeio.ErrChanged, err))
		}
	} else if len(before.Raw) != 0 || before.Before.Revision != 0 || before.Before.NativeID != "" || before.Before.SHA256 != "" {
		return fail(safeio.ErrChanged)
	}
	if before.Before.LockPresent != (before.Lock != nil) {
		return fail(safeio.ErrChanged)
	}
	return before, input, raw, nil
}

func (m *MachineRegistry) PrepareRecovery(ctx context.Context, lease *installcoord.Lease, control *safeio.Store, beforeProof safeio.PublicationProof, journalName string, expected MachineRegistryRecoveryOptions) (ref MachineRegistryRecoveryRef, returned error) {
	if m == nil {
		return ref, safeio.ErrChanged
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.started || m.recovery != nil || m.release == nil || m.before == nil || len(m.beforePayload) == 0 {
		return ref, errors.New("registry recovery must follow sealed Before and retained preparation")
	}
	if err := lease.Covers(ctx, m.target); err != nil {
		return ref, err
	}
	if err := m.checkBefore(ctx); err != nil {
		return ref, err
	}
	before, input, raw, err := readMachineRegistryBefore(ctx, control, beforeProof, m.options.Homes)
	if err != nil {
		return ref, err
	}
	if !bytes.Equal(raw, m.beforePayload) || !reflect.DeepEqual(before.Before, m.beforeFacts) {
		return ref, errors.Join(safeio.ErrChanged, input.Close())
	}
	expected, err = normalizeMachineRegistryRecovery(expected, m.options.Homes)
	if err != nil {
		return ref, errors.Join(err, input.Close())
	}
	doc, _, _, err := m.registration(expected.Projects, expected.Globals, expected.Now)
	if err != nil {
		return ref, errors.Join(err, input.Close())
	}
	desired, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return ref, errors.Join(err, input.Close())
	}
	desired = append(desired, '\n')
	header := machineRegistryRecoveryHeader{Format: machineRegistryRecoveryFormat, BeforeProof: beforeProof, Homes: m.options.Homes, Expected: expected, Desired: desired, LockProof: m.lockPublication, InitialFacts: m.facts, Directories: []machineRegistryDirectoryBefore{}}
	header.Lock, err = m.storage.lockVersion.Facts()
	if err != nil {
		return ref, errors.Join(err, input.Close())
	}
	for _, d := range m.storage.dirs {
		entry := machineRegistryDirectoryBefore{Path: d.path, Present: d.version != nil}
		if d.version != nil {
			facts, e := d.version.Facts()
			if e != nil {
				return ref, errors.Join(e, input.Close())
			}
			entry.Metadata = &facts
		}
		header.Directories = append(header.Directories, entry)
	}
	if before.Before.Present {
		header.BeforeAnchor, err = m.storage.store.AnchorInput(ctx, m.storage.target(), before.Before.SHA256, fs.FileMode(before.Before.Mode), m.before.version)
		if err != nil {
			return ref, errors.Join(err, input.Close())
		}
	}
	headerRaw, err := json.Marshal(header)
	if err != nil {
		return ref, errors.Join(err, input.Close())
	}
	journal, journalRef, err := control.CreateControlJournal(ctx, journalName, headerRaw, 16*1024*1024)
	if err != nil {
		return ref, errors.Join(err, input.Close())
	}
	ref.Journal = journalRef
	m.recovery = &machineRegistryRecovery{control: control, beforeProof: beforeProof, beforeInput: input, journal: journal, header: header, ref: ref, authenticated: true}
	return ref, nil
}

func (m *MachineRegistry) recoveryRecord(ctx context.Context, kind string, data any) error {
	if m.recovery == nil {
		return nil
	}
	if !m.recovery.authenticated || m.recovery.journal == nil {
		return errors.New("registry recovery journal is not qualified")
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(machineRegistryRecoveryEvent{kind, raw})
	if err != nil {
		return err
	}
	out, err := m.recovery.journal.Append(ctx, payload)
	if err == nil && (!out.Appended || !out.Durable || out.RecoveryRequired) {
		err = errors.New("registry recovery event durability unconfirmed")
	}
	if kind == "apply-issued" || kind == "restore-issued" {
		proof, ok := data.(safeio.PublicationProof)
		if !ok {
			return errors.Join(err, errors.New("registry issued event requires its producer publication proof"))
		}
		return safeio.PublicationReferenceError(proof, out, err)
	}
	return err
}

func (m *MachineRegistry) recoveryApplyIntent(ctx context.Context, projects []ProjectRegistration, globals []string, now time.Time, desired []byte) error {
	if m.recovery == nil {
		return nil
	}
	expected := MachineRegistryRecoveryOptions{Projects: projects, Globals: globals, Now: now, SourceSHA256: m.recovery.header.Expected.SourceSHA256}
	normalized, err := normalizeMachineRegistryRecovery(expected, m.options.Homes)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(normalized, m.recovery.header.Expected) || !bytes.Equal(desired, m.recovery.header.Desired) {
		return errors.New("registry Apply differs from sealed recovery intent")
	}
	return m.recoveryRecord(ctx, "apply-intent", struct {
		SHA string `json:"sha256"`
	}{hash(desired)})
}

func (m *MachineRegistry) bindRecoveredAfter(ctx context.Context) error {
	if m.after != nil {
		return nil
	}
	if m.recovery == nil || !m.recovery.authenticated || m.publication.Format == "" {
		return safeio.ErrChanged
	}
	var err error
	m.after, err = m.storage.publicationInput(ctx, m.publication)
	return err
}

func (m *MachineRegistry) checkRecoveryNoApply(ctx context.Context) error {
	if m.recovery == nil || !m.recovery.noApply {
		return nil
	}
	if err := m.checkStorage(ctx); err != nil {
		return err
	}
	if err := m.checkNoRecoveryMutationScene(ctx); err != nil {
		return err
	}
	if m.before.snapshot.Present {
		if m.before.version == nil {
			return safeio.ErrChanged
		}
		raw, err := m.storage.store.ReadInput(ctx, m.storage.target(), MaxBytes, m.before.version)
		if err != nil || !bytes.Equal(raw, m.before.raw) {
			return errors.Join(safeio.ErrChanged, err)
		}
	} else if _, err := m.storage.store.EntryKind(m.storage.target()); !absent(err) {
		return errors.Join(safeio.ErrChanged, err)
	}
	return ctx.Err()
}

func (m *MachineRegistry) checkNoRecoveryMutationScene(ctx context.Context) error {
	parent := filepath.ToSlash(filepath.Dir(filepath.FromSlash(m.storage.target())))
	entries, err := m.storage.store.ReadDirBounded(ctx, parent, 10000)
	if absent(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tenetora-write-") {
			path := entry.Name()
			if parent != "." {
				path = parent + "/" + path
			}
			if m.publication.Format != "" && path == m.publication.Temporary {
				if err := m.storage.store.CheckPublicationFile(ctx, m.publication, path); err != nil {
					return err
				}
				continue
			}
			return errors.New("registry has an unqualified proposal scene; preserved")
		}
		if strings.HasPrefix(entry.Name(), ".tenetora-fixed-") || strings.HasPrefix(entry.Name(), ".tenetora-remove-") {
			return errors.New("pre-ready registry has a pending mutation scene; preserved")
		}
	}
	return nil
}

func (m *MachineRegistry) checkRecoveryInputs(ctx context.Context) error {
	r := m.recovery
	if r == nil || r.control == nil || r.beforeInput == nil {
		return safeio.ErrChanged
	}
	raw, err := r.control.ReadInput(ctx, r.beforeProof.Path, 16*strictjson.MaxBytes, r.beforeInput)
	if err != nil || hash(raw) != r.beforeProof.SHA || !bytes.Equal(raw, m.beforePayload) {
		return errors.Join(safeio.ErrChanged, err)
	}
	if r.journal != nil {
		return r.journal.Check(ctx)
	}
	return nil
}

func checkRecoveryDirectories(s *storageSelection, expected []machineRegistryDirectoryBefore, allowObserved bool) ([]string, error) {
	if len(expected) != len(s.dirs) {
		return nil, safeio.ErrChanged
	}
	uncertain := []string{}
	for index, want := range expected {
		got := s.dirs[index]
		if want.Path != got.path || want.Present != (want.Metadata != nil) {
			return uncertain, safeio.ErrChanged
		}
		if want.Present {
			if got.version == nil {
				return uncertain, safeio.ErrChanged
			}
			facts, err := got.version.Facts()
			if err != nil || facts.NativeID != want.Metadata.NativeID || facts.Kind != want.Metadata.Kind || facts.Mode != want.Metadata.Mode || facts.OwnerVerified != want.Metadata.OwnerVerified {
				return uncertain, errors.Join(safeio.ErrChanged, err)
			}
		} else if got.version != nil {
			if !allowObserved {
				return uncertain, safeio.ErrChanged
			}
			uncertain = append(uncertain, got.path)
		}
	}
	return uncertain, nil
}

func checkRecoveryProof(proof safeio.PublicationProof, s *storageSelection, sha string, mode uint32) error {
	if proof.Format != "tenetora-go-publication-v1" || proof.Root != s.store.Fingerprint() || proof.Path != s.target() || proof.SHA != sha || proof.Mode != mode || proof.FileID == "" || proof.ParentID == "" {
		return safeio.ErrChanged
	}
	return nil
}

// RecoverMachineRegistry consumes actual machine-sealed Before/header native
// publications. Target is Root's original opaque capture included in the lease.
// A nonnil handle on error retains verified Before and any already-known facts.
func RecoverMachineRegistry(ctx context.Context, options Options, target *installcoord.Target, lease *installcoord.Lease, control *safeio.Store, beforeProof safeio.PublicationProof, ref MachineRegistryRecoveryRef, expected MachineRegistryRecoveryOptions) (*MachineRegistry, error) {
	return recoverMachineRegistry(ctx, options, target, lease, control, beforeProof, ref, expected, nil)
}

func recoverMachineRegistry(ctx context.Context, options Options, target *installcoord.Target, lease *installcoord.Lease, control *safeio.Store, beforeProof safeio.PublicationProof, ref MachineRegistryRecoveryRef, expected MachineRegistryRecoveryOptions, step func(string) error) (out *MachineRegistry, returned error) {
	h, err := normalizedHomes(options.Homes)
	if err != nil {
		return nil, err
	}
	options.Homes = h
	before, beforeInput, beforeRaw, err := readMachineRegistryBefore(ctx, control, beforeProof, h)
	if err != nil {
		return nil, err
	}
	out = &MachineRegistry{options: options, target: target, beforeFacts: before.Before, beforePayload: beforeRaw, started: true, prepareAttempted: true}
	out.recovery = &machineRegistryRecovery{control: control, beforeProof: beforeProof, beforeInput: beforeInput, ref: ref}
	out.before = &registryInput{snapshot: empty(h), raw: append([]byte(nil), before.Raw...)}
	out.before.snapshot.Present = before.Before.Present
	if before.Before.Present {
		out.before.snapshot.Document, err = decode(before.Raw, h)
		if err != nil {
			return out, err
		}
	}
	out.facts.Before = before.Before
	if options.ExpectedRevision != nil && *options.ExpectedRevision != before.Before.Revision {
		return out, errors.New("recovery revision differs from sealed original Before")
	}
	if target == nil {
		return out, safeio.ErrChanged
	}
	targetFacts, err := target.Facts()
	if err != nil || targetFacts.Path != h.RegistryHome {
		return out, errors.Join(safeio.ErrChanged, err)
	}
	if err := lease.Covers(ctx, target); err != nil {
		return out, err
	}
	if before.Directories[0].Path != before.Before.Target.Ancestor || !before.Directories[0].Present || before.Directories[0].Metadata == nil {
		return out, safeio.ErrChanged
	}
	out.storage, err = selectStorageAt(ctx, h, before.Directories[0].Path)
	if err != nil {
		return out, err
	}
	r := out.recovery
	if ref.Journal.HeaderProof.Format == "" {
		uncertain, err := checkRecoveryDirectories(out.storage, before.Directories, true)
		if err != nil {
			return out, err
		}
		out.facts.Uncertain = uncertain
		if before.Before.Target.Present && (!targetFacts.Present || targetFacts.TargetID != before.Before.Target.TargetID) {
			return out, safeio.ErrChanged
		}
		if err := out.selectRecoveryOriginal(ctx, before); err != nil {
			return out, err
		}
		if err := out.checkNoRecoveryMutationScene(ctx); err != nil {
			return out, err
		}
		if step != nil {
			if err := step("before-registry-lock"); err != nil {
				return out, err
			}
		}
		if err := out.acquireRecoveryLock(ctx, before.Lock); err != nil {
			return out, err
		}
		r.authenticated, r.noApply = true, true
		return out, out.checkRecoveryNoApply(ctx)
	}
	r.journal, err = control.OpenControlJournal(ctx, ref.Journal)
	if err != nil {
		return out, err
	}
	read, err := r.journal.Read(ctx)
	if err != nil {
		return out, err
	}
	if err := strictjson.DecodeBounded(read.Header, &r.header, 3*strictjson.MaxBytes); err != nil {
		return out, err
	}
	header := r.header
	expected, err = normalizeMachineRegistryRecovery(expected, h)
	if err != nil {
		return out, err
	}
	if header.Format != machineRegistryRecoveryFormat || header.BeforeProof != beforeProof || header.Homes != h || !reflect.DeepEqual(header.Expected, expected) || !reflect.DeepEqual(header.InitialFacts.Before, before.Before) || header.InitialFacts.OperationCommitted || header.InitialFacts.Compensated {
		return out, safeio.ErrChanged
	}
	doc, _, _, err := out.registration(expected.Projects, expected.Globals, expected.Now)
	if err != nil {
		return out, err
	}
	desired, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return out, err
	}
	desired = append(desired, '\n')
	if !bytes.Equal(desired, header.Desired) {
		return out, errors.New("registry desired document differs from sealed intent")
	}
	if _, err := checkRecoveryDirectories(out.storage, header.Directories, false); err != nil {
		return out, err
	}
	if before.Before.Target.Present && (!targetFacts.Present || targetFacts.TargetID != before.Before.Target.TargetID) {
		return out, safeio.ErrChanged
	}
	out.facts = header.InitialFacts
	out.lockPublication = header.LockProof
	out.afterRaw = append([]byte(nil), desired...)
	if before.Before.Present {
		if err := checkRecoveryProof(header.BeforeAnchor, out.storage, before.Before.SHA256, before.Before.Mode); err != nil || header.BeforeAnchor.FileID != before.Before.NativeID {
			return out, errors.Join(safeio.ErrChanged, err)
		}
	} else if header.BeforeAnchor.Format != "" {
		return out, safeio.ErrChanged
	}
	applyIntent := false
	var removalRecord *machineRegistryRemovalRecord
	for _, entry := range read.Entries {
		var event machineRegistryRecoveryEvent
		if err := strictjson.DecodeBounded(entry.Payload, &event, 3*strictjson.MaxBytes); err != nil {
			return out, err
		}
		switch event.Kind {
		case "apply-intent":
			var intent struct {
				SHA string `json:"sha256"`
			}
			if err := strictjson.Decode(event.Data, &intent); err != nil || intent.SHA != hash(desired) || applyIntent {
				return out, errors.Join(safeio.ErrChanged, err)
			}
			applyIntent = true
		case "apply-issued":
			if !applyIntent || out.publication.Format != "" {
				return out, safeio.ErrChanged
			}
			if err := strictjson.Decode(event.Data, &out.publication); err != nil {
				return out, err
			}
			mode := uint32(0600)
			if before.Before.Present {
				mode = before.Before.Mode
			}
			if err := checkRecoveryProof(out.publication, out.storage, hash(desired), mode); err != nil {
				return out, err
			}
			out.facts.PublicationIssued = true
		case "apply-observed":
			var facts MachineRegistryFacts
			if err := strictjson.DecodeBounded(event.Data, &facts, 3*strictjson.MaxBytes); err != nil || !reflect.DeepEqual(facts.Before, before.Before) || out.publication.Format == "" {
				return out, errors.Join(safeio.ErrChanged, err)
			}
			out.facts.OperationCommitted = out.facts.OperationCommitted || facts.OperationCommitted
			if facts.Fixed != nil {
				out.facts.Fixed = facts.Fixed
			}
		case "restore-issued":
			if !before.Before.Present || out.publication.Format == "" {
				return out, safeio.ErrChanged
			}
			if err := strictjson.Decode(event.Data, &out.restorePublication); err != nil {
				return out, err
			}
			if err := checkRecoveryProof(out.restorePublication, out.storage, before.Before.SHA256, before.Before.Mode); err != nil {
				return out, err
			}
			out.facts.Restoration.Attempted, out.facts.Restoration.ProofIssued = true, true
		case "restore-observed", "removal-observed", "compensated":
			var facts MachineRegistryRestorationFacts
			if err := strictjson.Decode(event.Data, &facts); err != nil {
				return out, err
			}
			out.mergeRecoveryRestoration(facts)
			if event.Kind == "compensated" {
				out.facts.Compensated = true
			}
		case "removal-selected", "removal-issued":
			if before.Before.Present || out.publication.Format == "" {
				return out, safeio.ErrChanged
			}
			var record machineRegistryRemovalRecord
			if err := strictjson.Decode(event.Data, &record); err != nil {
				return out, err
			}
			if err := safeio.ValidateRemovalProof(record.Proof); err != nil || record.Proof.Original != out.storage.target() || record.Proof.SHA256 != hash(desired) || record.Proof.MaxBytes != MaxBytes || record.Receipt.NativeID == "" {
				return out, errors.Join(safeio.ErrChanged, err)
			}
			if record.Anchor.Format != "" && (record.Anchor.Path != record.Proof.PrivatePath+".receipt.json" || record.Anchor.FileID != record.Receipt.NativeID || record.Anchor.SHA != record.Receipt.SHA256) {
				return out, safeio.ErrChanged
			}
			removalRecord = &record
			if record.Anchor.Format != "" {
				r.cleanupProofs = append(r.cleanupProofs, record.Anchor)
			}
			out.facts.Restoration.Attempted, out.facts.Restoration.ProofIssued = true, true
		case "finalized":
			var terminal safeio.PublicationProof
			if err := strictjson.Decode(event.Data, &terminal); err != nil {
				return out, err
			}
			if err := control.CheckPublication(ctx, terminal); err != nil {
				return out, err
			}
			r.finalizedHistory = true // History never grants this process cleanup authority.
		default:
			return out, errors.New("unknown registry producer recovery event")
		}
	}
	if step != nil {
		if err := step("before-registry-lock"); err != nil {
			return out, err
		}
	}
	if err := out.acquireRecoveryLock(ctx, &header.Lock); err != nil {
		return out, err
	}
	if err := lease.Covers(ctx, target); err != nil {
		return out, err
	}
	r.authenticated = true
	if err := out.checkRecoveryInputs(ctx); err != nil {
		return out, err
	}
	// A retained reference may have escaped an append whose first attempt
	// failed. Only fresh real barriers after qualification may authorize retry.
	if err := r.journal.ConfirmDurable(ctx); err != nil {
		return out, err
	}
	if err := out.checkRecoveryInputs(ctx); err != nil {
		return out, err
	}
	if out.publication.Format == "" {
		if out.facts.OperationCommitted || out.restorePublication.Format != "" || removalRecord != nil {
			return out, safeio.ErrChanged
		}
		if err := out.selectRecoveryOriginal(ctx, before); err != nil {
			return out, err
		}
		r.noApply = true
		return out, out.checkRecoveryNoApply(ctx)
	}
	if removalRecord != nil {
		return out, out.restoreRecoveryRemoval(ctx, *removalRecord)
	}
	if out.restorePublication.Format != "" {
		out.facts.OperationCommitted = true
		return out, out.restorePresent(ctx) // Only the already issued restoration intent may resume here.
	}
	var outcome safeio.FixedOutcome
	if before.Before.Present {
		outcome, err = out.storage.store.RecoverFixedPublication(ctx, header.BeforeAnchor, out.publication)
	} else {
		outcome, err = out.storage.store.RecoverFixedInitialPublication(ctx, out.publication)
	}
	if outcome.Committed {
		out.facts.OperationCommitted = true
	}
	if outcome.Published || outcome.Committed || outcome.RecoveryRequired {
		out.mergeRegistryFixed(outcome)
	}
	if err != nil {
		return out, err
	}
	if err := out.bindRecoveredAfter(ctx); err == nil {
		out.facts.OperationCommitted = true
		if err := out.storage.store.ConfirmPublicationDurable(ctx, out.publication, MaxBytes); err != nil {
			return out, err
		}
		out.mergeRegistryFixed(safeio.FixedOutcome{Published: true, Committed: true, Durable: true, Target: out.storage.target(), Status: "recovered-current-durable"})
		return out, out.checkRecoveryInputs(ctx)
	}
	if out.facts.OperationCommitted {
		return out, safeio.ErrChanged
	}
	if err := out.selectRecoveryOriginal(ctx, before); err != nil {
		return out, err
	}
	r.noApply = true
	return out, out.checkRecoveryNoApply(ctx)
}

func (m *MachineRegistry) mergeRegistryFixed(value safeio.FixedOutcome) {
	if old := m.facts.Fixed; old != nil {
		value.Published = value.Published || old.Published
		value.Committed = value.Committed || old.Committed
		value.Durable = value.Durable || old.Durable
		if value.Target == "" {
			value.Target = old.Target
		}
	}
	m.facts.Fixed = &value
}

func (m *MachineRegistry) selectRecoveryOriginal(ctx context.Context, before machineRegistryPrivateBefore) error {
	if before.Before.Present {
		raw, version, err := m.storage.selectOwnedInput(ctx, m.storage.target(), MaxBytes)
		if err != nil {
			return err
		}
		facts, err := version.Facts()
		if err != nil || facts.NativeID != before.Before.NativeID || facts.SHA256 != before.Before.SHA256 || registryInputPublicationMode(facts) != before.Before.Mode || !bytes.Equal(raw, before.Raw) {
			return errors.Join(safeio.ErrChanged, err, version.Close())
		}
		m.before.version = version
	} else if _, err := m.storage.store.EntryKind(m.storage.target()); !absent(err) {
		return errors.Join(safeio.ErrChanged, err)
	}
	return nil
}

func (m *MachineRegistry) acquireRecoveryLock(ctx context.Context, expected *safeio.InputFacts) error {
	s := m.storage
	metadata, err := s.store.SelectMetadata(ctx, s.lockPath(), safeio.MetadataPrivateOwned)
	if err != nil {
		if expected != nil || !absent(err) {
			return err
		}
		for _, d := range s.dirs {
			if d.version == nil {
				// No ready reference means no registry write could start.
				// Recheck absence without creating a registry just to settle.
				return m.checkBefore(ctx)
			}
		}
		return m.lock(ctx)
	}
	s.lockMetadata = metadata
	if expected != nil {
		facts, err := metadata.Facts()
		if err != nil || facts.NativeID != expected.NativeID {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	if err := s.check(ctx); err != nil {
		return err
	}
	held, err := s.store.LockExistingNative(ctx, s.lockPath())
	if err != nil {
		return err
	}
	m.release = held.Close
	s.heldLock = held
	if err := s.check(ctx); err != nil {
		return err
	}
	// The authenticated journal supplies the original digest across process
	// death. Read only after acquisition, through this actual byte-range owner,
	// and bind every observed byte back to that recorded native identity.
	_, version, err := held.SelectInput(ctx, 1024)
	if err != nil {
		return err
	}
	s.lockVersion = version
	if expected != nil {
		facts, err := version.Facts()
		if err != nil || facts.NativeID != expected.NativeID || facts.SHA256 != expected.SHA256 || facts.Mode != expected.Mode {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	return s.check(ctx)
}

func (m *MachineRegistry) mergeRecoveryRestoration(f MachineRegistryRestorationFacts) {
	old := m.facts.Restoration
	f.Attempted = f.Attempted || old.Attempted
	f.ProofIssued = f.ProofIssued || old.ProofIssued
	f.Published = f.Published || old.Published
	f.Committed = f.Committed || old.Committed
	f.Durable = f.Durable || old.Durable
	f.Captured = f.Captured || old.Captured
	f.Finalized = f.Finalized || old.Finalized
	m.facts.Restoration = f
	if f.Fixed != nil {
		m.restoreOutcome = *f.Fixed
	}
}

func (m *MachineRegistry) restoreRecoveryRemoval(ctx context.Context, record machineRegistryRemovalRecord) error {
	r := m.recovery
	m.facts.OperationCommitted = true
	parent := filepath.ToSlash(filepath.Dir(filepath.FromSlash(m.storage.target())))
	var err error
	m.removalParent, err = m.storage.store.RetainDirectory(ctx, parent)
	if err != nil {
		return err
	}
	if record.Anchor.Format != "" {
		r.removalAnchor = record.Anchor
		_, r.removalAnchorInput, err = m.storage.store.SelectPublicationAnchorInput(ctx, record.Anchor, 32*1024)
		if err != nil {
			return err
		}
		m.removal = &machineRegistryRemoval{proof: record.Proof, receiptFacts: record.Receipt, bound: true, finalized: m.facts.Restoration.Finalized}
		return m.checkAnchoredRemovalScene(ctx)
	}
	// The selected event precedes anchoring/move. Only the original still-named
	// receipt can qualify this interrupted authorizer; no sidecar is adopted.
	_, receipt, err := m.storage.selectOwnedInput(ctx, record.Proof.PrivatePath+"/receipt.json", 32*1024)
	if err != nil {
		return err
	}
	facts, err := receipt.Facts()
	if err != nil || facts.NativeID != record.Receipt.NativeID || facts.SHA256 != record.Receipt.SHA256 {
		return errors.Join(safeio.ErrChanged, err, receipt.Close())
	}
	directory, err := m.storage.store.SelectMetadata(ctx, record.Proof.PrivatePath, safeio.MetadataPrivateOwned)
	if err != nil {
		return errors.Join(err, receipt.Close())
	}
	df, err := directory.Facts()
	if err != nil || df.NativeID != record.Proof.DirectoryID {
		return errors.Join(safeio.ErrChanged, err, receipt.Close(), directory.Close())
	}
	m.removal = &machineRegistryRemoval{proof: record.Proof, receipt: receipt, receiptFacts: record.Receipt, directory: directory, bound: true}
	return m.checkRemovalScene(ctx)
}

func (m *MachineRegistry) checkAnchoredRemovalScene(ctx context.Context) error {
	r := m.recovery
	if r == nil || !r.authenticated || m.removal == nil || !m.removal.bound || r.removalAnchorInput == nil {
		return safeio.ErrChanged
	}
	if _, err := m.storage.store.ReadInput(ctx, r.removalAnchor.Anchor, 32*1024, r.removalAnchorInput); err != nil {
		return err
	}
	if _, err := m.storage.store.EntryKind(m.storage.target()); err == nil {
		if err := m.storage.store.CheckPublication(ctx, m.publication); err != nil {
			return err
		}
	} else if !absent(err) {
		return err
	}
	proof := m.removal.proof
	if _, err := m.storage.store.EntryKind(proof.PrivatePath); err == nil {
		metadata, e := m.storage.store.SelectMetadata(ctx, proof.PrivatePath, safeio.MetadataPrivateOwned)
		if e != nil {
			return e
		}
		facts, e := metadata.Facts()
		closeErr := metadata.Close()
		if e != nil || closeErr != nil || facts.NativeID != proof.DirectoryID {
			return errors.Join(safeio.ErrChanged, e, closeErr)
		}
	} else if !absent(err) {
		return err
	}
	for _, path := range []string{proof.PrivatePath + "/receipt.json", proof.PrivatePath + ".receipt.json"} {
		_, version, err := m.storage.selectOwnedInput(ctx, path, 32*1024)
		if absent(err) {
			continue
		}
		if err != nil {
			return err
		}
		facts, e := version.Facts()
		closeErr := version.Close()
		if e != nil || closeErr != nil || facts.NativeID != r.removalAnchor.FileID || facts.SHA256 != r.removalAnchor.SHA {
			return errors.Join(safeio.ErrChanged, e, closeErr)
		}
	}
	if _, err := m.storage.store.EntryKind(proof.PrivatePath + "/value"); err == nil {
		if err := m.storage.store.CheckPublicationFile(ctx, m.publication, proof.PrivatePath+"/value"); err != nil {
			return err
		}
		m.facts.Restoration.Captured = true
		m.facts.Restoration.Published = true
	} else if !absent(err) {
		return err
	}
	return m.checkStorage(ctx)
}

// FinalizeRecovery is called only after Root's durable machine decision. It
// authenticates that actual terminal publication and records the explicit
// lifetime transition; normal Close never retires restart anchors implicitly.
func (m *MachineRegistry) FinalizeRecovery(ctx context.Context, terminal safeio.PublicationProof) error {
	if m == nil {
		return safeio.ErrChanged
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.recovery == nil || !m.recovery.authenticated {
		return safeio.ErrChanged
	}
	if err := m.recovery.control.CheckPublication(ctx, terminal); err != nil {
		return err
	}
	if err := m.recoveryRecord(ctx, "finalized", terminal); err != nil {
		return err
	}
	m.recovery.finalized = true
	return nil
}
