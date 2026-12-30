package installregistry

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// MachineRegistryBefore contains only bounded observations. Neither these facts
// nor a decoded inventory document can reconstruct a mutation capability.
type MachineRegistryBefore struct {
	RegistryPath string                   `json:"registry"`
	Present      bool                     `json:"present"`
	Revision     uint64                   `json:"revision"`
	SHA256       string                   `json:"sha256,omitempty"`
	NativeID     string                   `json:"native_id,omitempty"`
	Mode         uint32                   `json:"mode,omitempty"`
	LockPresent  bool                     `json:"lock_present"`
	Target       installcoord.TargetFacts `json:"target"`
}

// MachineRegistryRestorationFacts keep already observed effects monotonic.
// Verified describes the current validation; Committed/Durable/Finalized record
// completed producer steps even when later cancellation prevents verification.
type MachineRegistryRestorationFacts struct {
	Attempted        bool                 `json:"attempted"`
	ProofIssued      bool                 `json:"proof_issued"`
	Published        bool                 `json:"published"`
	Committed        bool                 `json:"committed"`
	Durable          bool                 `json:"durable"`
	Captured         bool                 `json:"captured"`
	Finalized        bool                 `json:"finalized"`
	Verified         bool                 `json:"verified"`
	RecoveryRequired bool                 `json:"recovery_required"`
	Status           string               `json:"status,omitempty"`
	Fixed            *safeio.FixedOutcome `json:"fixed,omitempty"`
	Removal          *safeio.RemovalProof `json:"removal,omitempty"`
}

type machineRegistryRemoval struct {
	proof        safeio.RemovalProof
	directory    *safeio.MetadataVersion
	receipt      *safeio.InputVersion
	receiptFacts safeio.InputFacts
	captured     *safeio.InputVersion
	bound        bool
	finalized    bool
}

type MachineRegistryFacts struct {
	Before                MachineRegistryBefore            `json:"before"`
	Preparation           *installcoord.PreparationFacts   `json:"preparation,omitempty"`
	Created               []installcoord.CreatedDirectory  `json:"created,omitempty"`
	SelectedAfterCreate   []safeio.DirectorySelectionFacts `json:"selected_after_create,omitempty"`
	Uncertain             []string                         `json:"uncertain,omitempty"`
	LockCreated           bool                             `json:"lock_created"`
	LockPublicationIssued bool                             `json:"lock_publication_issued"`
	PublicationIssued     bool                             `json:"publication_issued"`
	OperationCommitted    bool                             `json:"operation_committed"`
	Compensated           bool                             `json:"compensated"`
	Fixed                 *safeio.FixedOutcome             `json:"fixed,omitempty"`
	LockFixed             *safeio.FixedOutcome             `json:"lock_fixed,omitempty"`
	Restoration           MachineRegistryRestorationFacts  `json:"restoration"`
}

func (m *MachineRegistry) UpgradePublication(ctx context.Context) (safeio.PublicationProof, error) {
	if err := m.Check(ctx); err != nil {
		return safeio.PublicationProof{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.publication.Format == "" || m.after == nil {
		return safeio.PublicationProof{}, safeio.ErrChanged
	}
	return m.publication, nil
}

type MachineRegistryCompensation struct {
	Status   string `json:"status"`
	Restored bool   `json:"restored"`
	// Business containers and the producer lock are retained and reported.
	// Their presence is never described as restoring the original namespace.
	Retained []string `json:"retained,omitempty"`
}

// MachineRegistry retains the complete private Before and exact producer-issued
// After. It never calls a public registry mutator or reacquires a new Before.
type MachineRegistry struct {
	mu                 sync.Mutex
	options            Options
	storage            *storageSelection
	target             *installcoord.Target
	prepared           *installcoord.PreparedTarget
	before             *registryInput
	beforeFacts        MachineRegistryBefore
	after              *safeio.InputVersion
	afterRaw           []byte
	publication        safeio.PublicationProof
	restorePublication safeio.PublicationProof
	restoreOutcome     safeio.FixedOutcome
	restored           *safeio.InputVersion
	removal            *machineRegistryRemoval
	removalParent      *os.Root
	// Same-package recovery verification seam. No CLI/environment input can
	// install it, and ordinary producer calls leave it nil.
	compensationStep func(string) error
	lockPublication  safeio.PublicationProof
	release          func() error
	selectedDirs     []*safeio.DirectorySelection
	facts            MachineRegistryFacts
	beforePayload    []byte
	recovery         *machineRegistryRecovery
	ownsTarget       bool
	prepareAttempted bool
	started          bool
	closed           bool
	closeErr         error
	// Same-package close-boundary seam; no CLI or environment input sets it.
	closeAfterLockRelease func() error
}

func (*MachineRegistry) String() string   { return "machine registry (sealed)" }
func (*MachineRegistry) GoString() string { return "machine registry (sealed)" }

// CaptureMachineRegistry is read-only, including for a missing RegistryHome.
// The coordinator must durably seal every participant's Before before Apply.
func CaptureMachineRegistry(ctx context.Context, options Options) (out *MachineRegistry, returned error) {
	h, err := normalizedHomes(options.Homes)
	if err != nil {
		return nil, err
	}
	options.Homes = h
	if options.ExpectedRevision != nil {
		revision := *options.ExpectedRevision
		options.ExpectedRevision = &revision
	}
	out = &MachineRegistry{options: options, ownsTarget: true}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, out.Close())
			out = nil
		}
	}()
	out.target, err = installcoord.Capture(ctx, h.RegistryHome)
	if err != nil {
		return out, err
	}
	out.storage, err = selectStorage(ctx, h)
	if err != nil {
		return out, err
	}
	out.before, err = readInput(ctx, out.storage)
	if err != nil {
		return out, err
	}
	if options.ExpectedRevision != nil && *options.ExpectedRevision != out.before.snapshot.Document.Revision {
		return out, errors.New("registry revision changed; reload the selected entries")
	}
	f := MachineRegistryBefore{RegistryPath: out.before.snapshot.RegistryPath, Present: out.before.snapshot.Present, Revision: out.before.snapshot.Document.Revision}
	f.Target, err = out.target.Facts()
	if err != nil {
		return out, err
	}
	if f.Present {
		observed, e := out.before.version.Facts()
		if e != nil {
			return out, e
		}
		// The publication contract owns the logical mode. On Windows a plain
		// Lstat reports 0666 for a private 0600 file, so replacements must
		// pin the recorded logical publication mode, never the display one.
		mode := registryInputPublicationMode(observed)
		f.SHA256, f.NativeID, f.Mode = observed.SHA256, observed.NativeID, mode
	}
	err = out.storage.captureLockInput(ctx)
	if err != nil && !absent(err) {
		return out, err
	}
	f.LockPresent = out.storage.lockVersion != nil
	out.beforeFacts = f
	out.facts.Before = f
	return out, out.checkBefore(ctx)
}

func (m *MachineRegistry) Target() *installcoord.Target {
	if m == nil {
		return nil
	}
	return m.target
}

func (m *MachineRegistry) Before() (MachineRegistryBefore, error) {
	if m == nil {
		return MachineRegistryBefore{}, safeio.ErrChanged
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.before == nil || m.storage == nil {
		return MachineRegistryBefore{}, safeio.ErrChanged
	}
	f := m.beforeFacts
	f.Target.Missing = append([]string(nil), f.Target.Missing...)
	return f, nil
}

// EncodeBefore returns a PRIVATE journal payload, including the exact original
// bytes. The caller must store it only in its private durable operation journal,
// never in public results/logs. This is recovery evidence, not replay authority:
// no recovery factory accepts these bytes or adopts a newly named selection.
func (m *MachineRegistry) EncodeBefore() ([]byte, error) {
	if m == nil {
		return nil, safeio.ErrChanged
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.before == nil || m.storage == nil || m.prepareAttempted || m.started {
		return nil, safeio.ErrChanged
	}
	type directory struct {
		Path     string                `json:"path"`
		Present  bool                  `json:"present"`
		Metadata *safeio.MetadataFacts `json:"metadata,omitempty"`
	}
	payload := struct {
		Format      string                `json:"format"`
		Before      MachineRegistryBefore `json:"before"`
		Raw         []byte                `json:"raw"`
		Directories []directory           `json:"directories"`
		Lock        *safeio.InputFacts    `json:"lock,omitempty"`
	}{Format: "tenetora-go-machine-registry-before-v1", Before: m.beforeFacts, Raw: append([]byte(nil), m.before.raw...), Directories: []directory{}}
	for _, d := range m.storage.dirs {
		entry := directory{Path: d.path, Present: d.version != nil}
		if d.version != nil {
			facts, err := d.version.Facts()
			if err != nil {
				return nil, err
			}
			entry.Metadata = &facts
		}
		payload.Directories = append(payload.Directories, entry)
	}
	if m.beforeFacts.LockPresent {
		facts, err := m.storage.lockVersion.Facts()
		if err != nil {
			return nil, err
		}
		payload.Lock = &facts
	}
	raw, err := json.Marshal(payload)
	if err == nil {
		m.beforePayload = append([]byte(nil), raw...)
	}
	return raw, err
}

func (m *MachineRegistry) Facts() (MachineRegistryFacts, error) {
	if m == nil {
		return MachineRegistryFacts{}, safeio.ErrChanged
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.before == nil || m.storage == nil {
		return MachineRegistryFacts{}, safeio.ErrChanged
	}
	f := m.facts
	f.Before.Target.Missing = append([]string(nil), f.Before.Target.Missing...)
	f.Created = append([]installcoord.CreatedDirectory(nil), f.Created...)
	f.SelectedAfterCreate = append([]safeio.DirectorySelectionFacts(nil), f.SelectedAfterCreate...)
	f.Uncertain = append([]string(nil), f.Uncertain...)
	if m.prepared != nil {
		p, err := m.prepared.Facts()
		if err != nil {
			return f, err
		}
		f.Preparation = &p
	}
	if f.Fixed != nil {
		fixed := *f.Fixed
		f.Fixed = &fixed
	}
	if f.LockFixed != nil {
		fixed := *f.LockFixed
		f.LockFixed = &fixed
	}
	if f.Restoration.Fixed != nil {
		fixed := *f.Restoration.Fixed
		f.Restoration.Fixed = &fixed
	}
	if f.Restoration.Removal != nil {
		removal := *f.Restoration.Removal
		f.Restoration.Removal = &removal
	}
	return f, nil
}

func (m *MachineRegistry) checkStorage(ctx context.Context) error {
	if m.closed || m.storage == nil || m.target == nil {
		return safeio.ErrChanged
	}
	if m.recovery != nil && m.recovery.authenticated {
		if err := m.checkRecoveryInputs(ctx); err != nil {
			return err
		}
	}
	if m.prepared != nil {
		if err := m.prepared.Check(ctx); err != nil {
			return err
		}
	} else if err := m.target.Check(ctx); err != nil {
		return err
	}
	for _, dir := range m.selectedDirs {
		if err := dir.Check(ctx); err != nil {
			return err
		}
	}
	return m.storage.check(ctx)
}

func (m *MachineRegistry) checkBefore(ctx context.Context) error {
	if err := m.checkStorage(ctx); err != nil {
		return err
	}
	for _, d := range m.storage.dirs {
		if d.version == nil {
			if _, err := m.storage.store.EntryKind(m.storage.relative(d.path)); !absent(err) {
				return errors.Join(safeio.ErrChanged, err)
			}
		}
	}
	if !m.beforeFacts.LockPresent && m.storage.lockVersion == nil {
		if _, err := m.storage.store.EntryKind(m.storage.lockPath()); !absent(err) {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	if m.before.snapshot.Present {
		_, err := m.storage.store.ReadInput(ctx, m.storage.target(), MaxBytes, m.before.version)
		return err
	}
	if _, err := m.storage.store.EntryKind(m.storage.target()); !absent(err) {
		return errors.Join(safeio.ErrChanged, err)
	}
	return ctx.Err()
}

func (m *MachineRegistry) Check(ctx context.Context) error {
	if m == nil {
		return safeio.ErrChanged
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.started {
		return m.checkBefore(ctx)
	}
	if err := m.checkStorage(ctx); err != nil {
		return err
	}
	if m.recovery != nil && m.recovery.noApply {
		return m.checkRecoveryNoApply(ctx)
	}
	if !m.facts.OperationCommitted {
		return m.checkBefore(ctx)
	}
	if m.facts.Compensated {
		if m.before.snapshot.Present {
			if m.restored == nil {
				return safeio.ErrChanged
			}
			_, err := m.storage.store.ReadInput(ctx, m.storage.target(), MaxBytes, m.restored)
			return err
		}
		if _, err := m.storage.store.EntryKind(m.storage.target()); !absent(err) {
			return errors.Join(safeio.ErrChanged, err)
		}
		return ctx.Err()
	}
	if m.after != nil && !m.facts.Compensated {
		_, err := m.storage.store.ReadInput(ctx, m.storage.target(), MaxBytes, m.after)
		return err
	}
	return safeio.ErrChanged
}

func (m *MachineRegistry) prepareStorage(ctx context.Context, lease *installcoord.Lease) error {
	var err error
	m.prepared, err = m.target.PrepareSelected(ctx, lease)
	if err != nil {
		return err
	}
	preparation, err := m.prepared.Facts()
	if err != nil {
		return err
	}
	for i := range m.storage.dirs {
		d := &m.storage.dirs[i]
		if d.version != nil {
			continue
		}
		if err := m.checkStorage(ctx); err != nil {
			return err
		}
		selected := slices.IndexFunc(preparation.SelectedAfterCreate, func(v safeio.DirectorySelectionFacts) bool { return v.Path == d.path })
		var expected string
		if selected >= 0 {
			expected = preparation.SelectedAfterCreate[selected].NativeID
		} else {
			parentPath := filepath.Dir(d.path)
			parentIndex := slices.IndexFunc(m.storage.dirs, func(parent storageDirectory) bool { return parent.path == parentPath && parent.version != nil })
			if parentIndex < 0 {
				return safeio.ErrChanged
			}
			originalParent := m.storage.dirs[parentIndex]
			parent, e := m.storage.store.RetainDirectory(ctx, m.storage.relative(parentPath))
			if e != nil {
				return e
			}
			parentFacts, e := originalParent.version.Facts()
			parentID, idErr := safeio.DirectoryIdentity(parent)
			if e != nil || idErr != nil || parentFacts.NativeID != parentID {
				return errors.Join(safeio.ErrChanged, e, idErr, parent.Close())
			}
			dir, e := m.storage.store.CreateAndSelectDirectoryIn(ctx, m.storage.relative(d.path), parent)
			e = errors.Join(e, parent.Close())
			if dir != nil {
				m.selectedDirs = append(m.selectedDirs, dir)
				facts, factsErr := dir.Facts()
				e = errors.Join(e, factsErr)
				if factsErr == nil && facts.ContinuationReady && facts.ParentDurabilityConfirmed {
					expected = facts.NativeID
					facts.Path = d.path
					m.facts.SelectedAfterCreate = append(m.facts.SelectedAfterCreate, facts)
				}
			}
			if e != nil || expected == "" {
				m.facts.Uncertain = append(m.facts.Uncertain, d.path)
				return errors.Join(e, safeio.ErrChanged)
			}
		}
		d.version, err = m.storage.selectDirectory(ctx, *d)
		if err != nil {
			return err
		}
		facts, e := d.version.Facts()
		if e != nil || facts.NativeID != expected {
			return errors.Join(e, safeio.ErrChanged)
		}
	}
	return m.checkStorage(ctx)
}

func (m *MachineRegistry) lock(ctx context.Context) error {
	s := m.storage
	if err := m.checkBefore(ctx); err != nil {
		return err
	}
	if s.lockVersion == nil {
		err := s.store.PublishModeContext(ctx, s.lockPath(), nil, 0600, func(p safeio.PublicationProof) error {
			m.lockPublication = p
			m.facts.LockPublicationIssued = true
			return m.checkStorage(ctx)
		})
		fixed, known := safeio.FixedOutcomeFromError(err)
		if known {
			m.facts.LockFixed = &fixed
		}
		if err == nil || known && fixed.Committed || m.lockPublication.Format != "" && s.store.CheckPublication(context.Background(), m.lockPublication) == nil {
			m.facts.LockCreated = true
		} else if m.lockPublication.Format != "" {
			m.facts.Uncertain = append(m.facts.Uncertain, filepath.Join(m.options.Homes.RegistryHome, filepath.FromSlash(LockPath)))
		}
		if err != nil {
			return err
		}
		var e error
		if e = s.store.CheckPublication(ctx, m.lockPublication); e != nil {
			return e
		}
		e = s.captureLockInput(ctx)
		if e != nil {
			return e
		}
		facts, e := s.lockVersion.Facts()
		if e != nil || facts.NativeID != m.lockPublication.FileID {
			return errors.Join(e, safeio.ErrChanged)
		}
		if e = s.store.CheckPublication(ctx, m.lockPublication); e != nil {
			return e
		}
	}
	held, err := s.store.LockExistingNative(ctx, s.lockPath())
	if err != nil {
		return err
	}
	m.release = held.Close
	s.heldLock = held
	return m.checkBefore(ctx)
}

// Prepare is called only after the machine has durably sealed every Before.
// It retains the original registry producer exclusion before any unit changes;
// Apply reuses that exact lock rather than reopening a public mutation path.
func (m *MachineRegistry) Prepare(ctx context.Context, lease *installcoord.Lease) error {
	if m == nil {
		return safeio.ErrChanged
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started || m.closed {
		return safeio.ErrChanged
	}
	return m.prepare(ctx, lease)
}

func (m *MachineRegistry) prepare(ctx context.Context, lease *installcoord.Lease) error {
	if err := lease.Covers(ctx, m.target); err != nil {
		return err
	}
	// An empty runtime home has its own native creation/activation producer.
	// Creating registry state first would make that producer see foreign data.
	// This existing-runtime slice cannot adopt a later home; a future shared
	// opaque native continuation must bridge that boundary explicitly.
	if !m.beforeFacts.Target.Present && m.options.Homes.RegistryHome == m.options.Homes.RuntimeHome {
		return errors.New("fresh shared runtime home requires the native producer continuation before registry preparation")
	}
	if m.release != nil {
		return m.checkBefore(ctx)
	}
	if m.prepareAttempted {
		return errors.New("machine registry preparation failed; preserve the recorded scene")
	}
	if err := m.checkBefore(ctx); err != nil {
		return err
	}
	m.prepareAttempted = true
	if err := m.prepareStorage(ctx, lease); err != nil {
		return err
	}
	return m.lock(ctx)
}

// Apply registers only successful observations provided by the machine. It
// merges each selected tool while preserving all other inventory and governance.
// The same producer lock remains held through conditional compensation/Close.
func (m *MachineRegistry) Apply(ctx context.Context, lease *installcoord.Lease, projects []ProjectRegistration, globals []string, now time.Time) (result Mutation, returned error) {
	result = Mutation{Status: "error", Selected: []string{}}
	if m == nil {
		return result, safeio.ErrChanged
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started || m.closed {
		return result, errors.New("machine registry participant was already used or closed")
	}
	if err := lease.Covers(ctx, m.target); err != nil {
		return result, err
	}
	if err := m.checkBefore(ctx); err != nil {
		return result, err
	}
	doc, selected, changed, err := m.registration(projects, globals, now)
	if err != nil {
		return result, err
	}
	result.Snapshot = m.before.snapshot
	result.Snapshot.Document = cloneDocument(result.Snapshot.Document)
	result.Selected = selected
	m.started = true
	if !changed {
		result.Status = "unchanged"
		return result, nil
	}
	if err := m.prepare(ctx, lease); err != nil {
		return result, err
	}
	if m.options.BeforeCommit != nil {
		if err := m.options.BeforeCommit(ctx); err != nil {
			return result, err
		}
	}
	if err := m.checkBefore(ctx); err != nil {
		return result, err
	}
	if err := lease.Covers(ctx, m.target); err != nil {
		return result, err
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return result, err
	}
	raw = append(raw, '\n')
	if err := m.recoveryApplyIntent(ctx, projects, globals, now, raw); err != nil {
		return result, err
	}
	capture := func(p safeio.PublicationProof) error {
		m.publication = p
		m.facts.PublicationIssued = true
		if err := m.recoveryRecord(ctx, "apply-issued", p); err != nil {
			return err
		}
		if m.recovery != nil {
			if err := m.recoveryStep("apply-issued"); err != nil {
				return safeio.RetainIssuedPublication(p, err)
			}
		}
		err := errors.Join(lease.Check(ctx), m.checkStorage(ctx))
		if m.recovery != nil {
			return safeio.RetainIssuedPublication(p, err)
		}
		return err
	}
	s := m.storage
	if m.before.snapshot.Present {
		err = s.store.ReplaceInput(ctx, s.target(), m.beforeFacts.SHA256, fs.FileMode(m.beforeFacts.Mode), m.before.version, raw, fs.FileMode(m.beforeFacts.Mode), MaxBytes, capture)
	} else {
		err = s.store.PublishModeContext(ctx, s.target(), raw, 0600, capture)
	}
	fixed, known := safeio.FixedOutcomeFromError(err)
	if known {
		m.facts.Fixed = &fixed
	}
	if err == nil || known && fixed.Committed || !known && m.publication.Format != "" && s.store.CheckPublication(context.Background(), m.publication) == nil {
		result.OperationCommitted = true
		m.facts.OperationCommitted = true
	}
	if m.recovery != nil && err == nil {
		m.mergeRegistryFixed(safeio.FixedOutcome{Published: true, Committed: true, Durable: true, Target: s.target(), Status: "committed"})
	}
	if m.recovery != nil {
		if e := m.recoveryStep("apply-published-before-observed"); e != nil {
			return result, errors.Join(err, e)
		}
	}
	if e := m.recoveryRecord(context.WithoutCancel(ctx), "apply-observed", m.facts); e != nil {
		err = errors.Join(err, e)
	}
	if !result.OperationCommitted {
		result.Status = "publication-unconfirmed"
		return result, errors.Join(err, errors.New("machine registry publication unconfirmed"))
	}
	result.Changed = true
	result.Status = "updated"
	result.Snapshot = Snapshot{RegistryPath: m.before.snapshot.RegistryPath, Present: true, Document: doc}
	m.afterRaw = append([]byte(nil), raw...)
	m.after, returned = s.publicationInput(context.Background(), m.publication)
	if returned != nil {
		result.Status = "committed-output-changed"
		return result, errors.Join(err, returned)
	}
	if e := m.checkStorage(context.Background()); e != nil {
		result.Status = "committed-storage-changed"
		return result, errors.Join(err, e)
	}
	if err != nil {
		result.Status = "committed-durability-unconfirmed"
	}
	if ctx.Err() != nil {
		result.Status = "committed-cancelled"
		err = errors.Join(err, ctx.Err())
	}
	return result, err
}

func (m *MachineRegistry) registration(projects []ProjectRegistration, globals []string, now time.Time) (Document, []string, bool, error) {
	doc := cloneDocument(m.before.snapshot.Document)
	selected := []string{}
	if now.IsZero() {
		return doc, selected, false, errors.New("an explicit registry mutation clock is required")
	}
	if len(projects) > MaxProjects {
		return doc, selected, false, errors.New("registration request exceeds project bound")
	}
	global, err := tools(globals)
	if err != nil {
		return doc, selected, false, err
	}
	seen := map[string]bool{}
	changed := len(global) > 0
	for _, value := range projects {
		value, err = normalizeProject(value, m.options.Homes)
		if err != nil {
			return doc, selected, false, err
		}
		if seen[value.Path] {
			return doc, selected, false, errors.New("duplicate project in machine registration")
		}
		seen[value.Path] = true
		if len(value.Surfaces) == 0 && value.Governance == nil {
			continue
		}
		index := slices.IndexFunc(doc.Projects, func(entry ProjectEntry) bool { return entry.Path == value.Path })
		entry := ProjectEntry{Path: value.Path, ProjectID: projectID(value.Path), Surfaces: map[string][]string{}}
		if index >= 0 {
			entry = doc.Projects[index]
		}
		for tool, scopes := range value.Surfaces {
			entry.Surfaces[tool] = append([]string(nil), scopes...)
		}
		if value.Governance != nil {
			gov := *value.Governance
			entry.Governance = &gov
		}
		entry.LastSeenAt = now.UTC().Format(time.RFC3339)
		if index >= 0 {
			doc.Projects[index] = entry
		} else {
			doc.Projects = append(doc.Projects, entry)
		}
		selected = append(selected, value.Path)
		changed = true
	}
	for _, tool := range global {
		doc.Global.Surfaces[tool] = []string{"global"}
		doc.Global.IgnoredTools = slices.DeleteFunc(doc.Global.IgnoredTools, func(v string) bool { return v == tool })
	}
	if len(global) > 0 {
		doc.Global.LastSeenAt = now.UTC().Format(time.RFC3339)
		selected = append(selected, global...)
	}
	if len(doc.Projects) > MaxProjects {
		return doc, selected, false, errors.New("installation registry exceeds project bound")
	}
	if changed {
		if err := validateOutput(&doc, m.options.Homes, now); err != nil {
			return doc, selected, false, err
		}
	}
	slices.Sort(selected)
	return doc, selected, changed, nil
}

// Compensate resumes only producer-issued proofs after a displacement. A late
// failure cannot erase a real terminal or force a retry through the old After.
func (m *MachineRegistry) Compensate(ctx context.Context) (out MachineRegistryCompensation, returned error) {
	out = MachineRegistryCompensation{Status: "not-required"}
	if m == nil {
		return out, safeio.ErrChanged
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.before == nil || m.storage == nil {
		return out, safeio.ErrChanged
	}
	for _, d := range m.facts.Created {
		out.Retained = append(out.Retained, d.Path)
	}
	for _, d := range m.facts.SelectedAfterCreate {
		out.Retained = append(out.Retained, d.Path)
	}
	if m.prepared != nil {
		f, err := m.prepared.Facts()
		if err != nil {
			return out, err
		}
		for _, d := range f.Created {
			out.Retained = append(out.Retained, d.Path)
		}
		for _, d := range f.SelectedAfterCreate {
			out.Retained = append(out.Retained, d.Path)
		}
	}
	if m.facts.LockCreated {
		out.Retained = append(out.Retained, filepath.Join(m.options.Homes.RegistryHome, filepath.FromSlash(LockPath)))
	}
	if m.recovery != nil && (!m.recovery.authenticated || m.recovery.finalized || m.recovery.finalizedHistory) {
		return out, errors.New("registry recovery is not active/qualified")
	}
	if m.recovery != nil && m.recovery.noApply {
		return out, m.checkRecoveryNoApply(ctx)
	}
	if !m.facts.OperationCommitted {
		if m.recovery != nil {
			if err := m.checkBefore(ctx); err != nil {
				return out, err
			}
			if err := m.checkNoRecoveryMutationScene(ctx); err != nil {
				return out, err
			}
		}
		return out, nil
	}
	f := &m.facts.Restoration
	f.Attempted = true
	f.Verified = false
	f.RecoveryRequired = true
	f.Status = "restoration-unconfirmed"
	defer func() {
		if returned != nil {
			out.Status = f.Status
		}
	}()
	if err := m.checkStorage(ctx); err != nil {
		return out, err
	}
	if m.after == nil && m.restorePublication.Format == "" && m.removal == nil {
		if err := m.bindRecoveredAfter(ctx); err != nil {
			return out, errors.Join(errors.New("machine registry issued output unavailable"), err)
		}
	}
	var err error
	if m.before.snapshot.Present {
		err = m.restorePresent(ctx)
	} else {
		err = m.restoreAbsent(ctx)
	}
	if err != nil {
		return out, err
	}
	if err = m.recoveryStep("verified"); err != nil {
		return out, err
	}
	if err = m.checkStorage(ctx); err != nil {
		return out, err
	}
	f.Verified = true
	f.RecoveryRequired = false
	f.Status = "restored"
	m.facts.Compensated = true
	if err := m.recoveryRecord(context.WithoutCancel(ctx), "compensated", m.facts.Restoration); err != nil {
		return out, err
	}
	out.Status = "restored"
	out.Restored = true
	return out, nil
}

func (m *MachineRegistry) recoveryStep(stage string) error {
	if m.compensationStep != nil {
		return m.compensationStep(stage)
	}
	return nil
}

func (m *MachineRegistry) retainRestoration(outcome safeio.FixedOutcome) {
	old := m.restoreOutcome
	outcome.Published = outcome.Published || old.Published
	outcome.Committed = outcome.Committed || old.Committed
	outcome.Durable = outcome.Durable || old.Durable
	if outcome.Target == "" {
		outcome.Target = old.Target
	}
	m.restoreOutcome = outcome
	f := &m.facts.Restoration
	f.Published = f.Published || outcome.Published
	f.Committed = f.Committed || outcome.Committed
	f.Durable = f.Durable || outcome.Durable
	current := outcome
	f.Fixed = &current
}

func (m *MachineRegistry) restorePresent(ctx context.Context) error {
	s := m.storage
	f := &m.facts.Restoration
	if m.restorePublication.Format != "" {
		outcome, err := s.store.RecoverFixedPublication(ctx, m.publication, m.restorePublication)
		m.retainRestoration(outcome)
		if err != nil {
			return err
		}
		if err = m.recoveryStep("recovery-returned"); err != nil {
			return err
		}
		if err = s.store.CheckPublication(ctx, m.restorePublication); err != nil {
			// An authenticated pre-terminal abort can leave only the original
			// issued After. Settle that exact attempt before issuing another.
			if m.restoreOutcome.Committed || s.store.CheckPublication(ctx, m.publication) != nil {
				f.Status = "restoration-conflict"
				return errors.Join(safeio.ErrChanged, err)
			}
			if err = s.store.CleanupPublication(ctx, m.restorePublication); err != nil {
				return err
			}
			m.restorePublication = safeio.PublicationProof{}
			m.restoreOutcome = safeio.FixedOutcome{}
		}
	}
	if m.restorePublication.Format == "" {
		if m.after == nil {
			if err := m.bindRecoveredAfter(ctx); err != nil {
				return err
			}
		}
		if _, err := s.store.ReadInput(ctx, s.target(), MaxBytes, m.after); err != nil {
			f.Status = "restoration-conflict"
			return err
		}
		after, err := m.after.Facts()
		if err != nil {
			return err
		}
		// Restore pins the same logical publication mode as Apply; the raw
		// Lstat display mode cannot describe a Windows private file target.
		expectedMode := after.Mode.Perm()
		targetMode := fs.FileMode(m.beforeFacts.Mode)
		if runtime.GOOS == "windows" {
			expectedMode, targetMode = 0600, 0600
		}
		err = s.store.ReplaceInput(ctx, s.target(), hash(m.afterRaw), expectedMode, m.after, m.before.raw, targetMode, MaxBytes, func(proof safeio.PublicationProof) error {
			m.restorePublication = proof
			f.ProofIssued = true
			if err := m.recoveryRecord(ctx, "restore-issued", proof); err != nil {
				return err
			}
			if err := m.recoveryStep("restore-issued"); err != nil {
				if m.recovery != nil {
					return safeio.RetainIssuedPublication(proof, err)
				}
				return err
			}
			err := m.checkStorage(ctx)
			if m.recovery != nil {
				return safeio.RetainIssuedPublication(proof, err)
			}
			return err
		})
		if outcome, known := safeio.FixedOutcomeFromError(err); known {
			m.retainRestoration(outcome)
		}
		if err == nil {
			m.retainRestoration(safeio.FixedOutcome{Published: true, Committed: true, Durable: true, Target: s.target(), Status: "committed"})
			f.Finalized = true
		}
		if m.recovery != nil {
			if e := m.recoveryStep("restore-published-before-observed"); e != nil {
				return errors.Join(err, e)
			}
		}
		if e := m.recoveryRecord(context.WithoutCancel(ctx), "restore-observed", m.facts.Restoration); e != nil {
			err = errors.Join(err, e)
		}
		// Preserve the real primitive result before a modeled caller failure,
		// cancellation, output open, or read can interrupt this continuation.
		if err != nil {
			return err
		}
		if err = m.recoveryStep("restore-returned"); err != nil {
			return err
		}
	}
	if err := s.store.ConfirmPublicationDurable(ctx, m.restorePublication, MaxBytes); err != nil {
		return err
	}
	m.retainRestoration(safeio.FixedOutcome{Published: true, Committed: true, Durable: true, Target: s.target(), Status: "restored"})
	f.Finalized = true
	if m.restored == nil {
		var err error
		m.restored, err = s.publicationInput(ctx, m.restorePublication)
		if err != nil {
			return err
		}
	}
	raw, err := s.store.ReadInput(ctx, s.target(), MaxBytes, m.restored)
	if err != nil || !bytesEqual(raw, m.before.raw) {
		f.Status = "restoration-conflict"
		return errors.Join(safeio.ErrChanged, err)
	}
	return nil
}

func (m *MachineRegistry) bindRemoval(ctx context.Context, proof safeio.RemovalProof) error {
	// The proof is retained before any owner callback can fail. These native
	// selections complete without request cancellation once the producer has
	// issued its receipt; errors preserve an explicitly unbound scene.
	r := &machineRegistryRemoval{proof: proof}
	m.removal = r
	f := &m.facts.Restoration
	f.ProofIssued = true
	copied := proof
	f.Removal = &copied
	if err := safeio.ValidateRemovalProof(proof); err != nil {
		return err
	}
	if proof.Original != m.storage.target() || proof.SHA256 != m.publication.SHA || proof.MaxBytes != MaxBytes {
		return safeio.ErrChanged
	}
	var err error
	r.directory, err = m.storage.store.SelectMetadata(context.Background(), proof.PrivatePath, safeio.MetadataPrivateOwned)
	if err != nil {
		return err
	}
	observed, err := r.directory.Facts()
	if err != nil || observed.NativeID != proof.DirectoryID {
		return errors.Join(safeio.ErrChanged, err)
	}
	_, r.receipt, err = m.storage.selectOwnedInput(context.Background(), proof.PrivatePath+"/receipt.json", 32*1024)
	if err != nil {
		return err
	}
	r.receiptFacts, err = r.receipt.Facts()
	if err != nil {
		return err
	}
	r.bound = true
	if m.recovery != nil {
		record := machineRegistryRemovalRecord{Proof: proof, Receipt: r.receiptFacts}
		if err := m.recoveryRecord(ctx, "removal-selected", record); err != nil {
			return err
		}
		anchor, err := m.storage.store.AnchorRemovalReceipt(ctx, proof, r.receipt, m.removalParent)
		if err != nil {
			return err
		}
		m.recovery.removalAnchor = anchor
		m.recovery.cleanupProofs = append(m.recovery.cleanupProofs, anchor)
		if m.recovery.removalAnchorInput != nil {
			if err := m.recovery.removalAnchorInput.Close(); err != nil {
				return err
			}
		}
		_, m.recovery.removalAnchorInput, err = m.storage.store.SelectPublicationAnchorInput(ctx, anchor, 32*1024)
		if err != nil {
			return err
		}
		record.Anchor = anchor
		if err := m.recoveryRecord(ctx, "removal-issued", record); err != nil {
			return err
		}
	}
	if err = m.recoveryStep("removal-issued"); err != nil {
		return err
	}
	return m.checkStorage(ctx)
}

func (m *MachineRegistry) checkRemovalScene(ctx context.Context) error {
	r := m.removal
	s := m.storage
	if m.recovery != nil && m.recovery.removalAnchor.Format != "" {
		return m.checkAnchoredRemovalScene(ctx)
	}
	if r == nil || !r.bound {
		return errors.New("issued registry removal scene could not be natively bound; preserved")
	}
	// A public replacement is never permission to discard a captured value.
	if _, err := s.store.EntryKind(s.target()); err == nil {
		if err = s.store.CheckPublication(ctx, m.publication); err != nil {
			return err
		}
	} else if !absent(err) {
		return err
	}
	_, dirErr := s.store.EntryKind(r.proof.PrivatePath)
	if dirErr == nil {
		if err := r.directory.CheckDirectory(ctx, s.store, r.proof.PrivatePath); err != nil {
			return err
		}
	} else if !absent(dirErr) {
		return dirErr
	}
	receiptFound := false
	for _, path := range []string{r.proof.PrivatePath + "/receipt.json", r.proof.PrivatePath + ".receipt.json"} {
		_, version, err := s.selectOwnedInput(ctx, path, 32*1024)
		if absent(err) {
			continue
		}
		if err != nil {
			return err
		}
		facts, e := version.Facts()
		closeErr := version.Close()
		if e != nil || closeErr != nil || facts.NativeID != r.receiptFacts.NativeID || facts.SHA256 != r.receiptFacts.SHA256 || facts.Mode != r.receiptFacts.Mode {
			return errors.Join(safeio.ErrChanged, e, closeErr)
		}
		receiptFound = true
	}
	if dirErr == nil && !receiptFound {
		return safeio.ErrChanged
	}
	captured := r.proof.PrivatePath + "/value"
	if _, err := s.store.EntryKind(captured); err == nil {
		if err = s.store.CheckPublicationFile(ctx, m.publication, captured); err != nil {
			return err
		}
		if r.captured == nil {
			_, r.captured, err = s.store.SelectPublicationInput(ctx, m.publication, captured, MaxBytes)
		} else {
			_, err = s.store.ReadInput(ctx, captured, MaxBytes, r.captured)
		}
		if err != nil {
			return err
		}
		m.facts.Restoration.Captured = true
		m.facts.Restoration.Published = true
	} else if !absent(err) {
		return err
	}
	return m.checkStorage(ctx)
}

func (m *MachineRegistry) capturedRemovalGuard(ctx context.Context) error {
	if err := m.checkRemovalScene(ctx); err != nil {
		return err
	}
	return m.recoveryStep("removal-captured")
}

func (m *MachineRegistry) releaseRemoval() error {
	if m.removal == nil {
		return nil
	}
	r := m.removal
	var err error
	if r.directory != nil {
		err = errors.Join(err, r.directory.Close())
	}
	if r.receipt != nil {
		err = errors.Join(err, r.receipt.Close())
	}
	if r.captured != nil {
		err = errors.Join(err, r.captured.Close())
	}
	m.removal = nil
	return err
}

func (m *MachineRegistry) restoreAbsent(ctx context.Context) error {
	s := m.storage
	f := &m.facts.Restoration
	if m.removalParent == nil {
		parent := filepath.ToSlash(filepath.Dir(filepath.FromSlash(s.target())))
		var err error
		m.removalParent, err = s.store.OpenDirectory(parent)
		if err != nil {
			return err
		}
		id, err := safeio.DirectoryIdentity(m.removalParent)
		if err != nil {
			return err
		}
		found := false
		for _, d := range s.dirs {
			if s.relative(d.path) == parent && d.version != nil {
				facts, e := d.version.Facts()
				if e != nil || facts.NativeID != id {
					return errors.Join(safeio.ErrChanged, e)
				}
				found = true
			}
		}
		if !found {
			return safeio.ErrChanged
		}
	}
	if m.removal != nil && !m.removal.finalized {
		if err := m.checkRemovalScene(ctx); err != nil {
			f.Status = "restoration-conflict"
			return err
		}
		if err := m.recoveryStep("removal-before-recovery"); err != nil {
			return err
		}
		var err error
		if m.recovery != nil && m.recovery.removalAnchor.Format != "" {
			err = s.store.RecoverRemovalAnchoredInput(ctx, m.removal.proof, m.recovery.removalAnchor, m.recovery.removalAnchorInput, m.removalParent, func() error { return m.capturedRemovalGuard(ctx) })
		} else {
			err = s.store.RecoverRemovalInput(ctx, m.removal.proof, m.removal.receipt, func() error { return m.capturedRemovalGuard(ctx) })
		}
		if err != nil {
			return err
		}
		m.removal.finalized = true
		f.Finalized = true // Actual cleanup success precedes later seams/barriers.
		if err := m.recoveryRecord(context.WithoutCancel(ctx), "removal-observed", m.facts.Restoration); err != nil {
			return err
		}
		if err = m.recoveryStep("recovery-returned"); err != nil {
			return err
		}
	}
	if m.removal != nil && m.removal.finalized {
		if _, err := s.store.EntryKind(s.target()); absent(err) {
			parent := filepath.ToSlash(filepath.Dir(filepath.FromSlash(s.target())))
			if err := s.store.ConfirmDirectoryDurable(ctx, parent, m.removalParent); err != nil {
				return err
			}
			f.Published = true
			f.Committed = true
			f.Durable = true
			f.Finalized = true
			return nil
		} else if err != nil {
			return err
		}
		// Authorization/guard failures can leave the exact original After.
		// Its issued scene is settled above before another attempt is allowed.
		if f.Committed {
			f.Status = "restoration-conflict"
			return safeio.ErrChanged
		}
		if err := s.store.CheckPublication(ctx, m.publication); err != nil {
			f.Status = "restoration-conflict"
			return err
		}
		if err := m.releaseRemoval(); err != nil {
			return err
		}
	}
	if m.after == nil {
		if err := m.bindRecoveredAfter(ctx); err != nil {
			return err
		}
	}
	if _, err := s.store.ReadInput(ctx, s.target(), MaxBytes, m.after); err != nil {
		f.Status = "restoration-conflict"
		return err
	}
	err := s.store.RemovePublishedWithProof(ctx, m.publication, MaxBytes, func(proof safeio.RemovalProof) error { return m.bindRemoval(ctx, proof) }, func() error { return m.capturedRemovalGuard(ctx) })
	if err != nil {
		return err
	}
	if m.removal == nil {
		return errors.New("registry removal returned without its issued proof")
	}
	m.removal.finalized = true
	f.Published = true
	f.Committed = true
	f.Durable = true
	f.Finalized = true
	if m.recovery != nil {
		if err := m.recoveryStep("removal-unlinked-before-observed"); err != nil {
			return err
		}
	}
	if err := m.recoveryRecord(context.WithoutCancel(ctx), "removal-observed", m.facts.Restoration); err != nil {
		return err
	}
	if err = m.recoveryStep("removal-returned"); err != nil {
		return err
	}
	if _, err = s.store.EntryKind(s.target()); !absent(err) {
		f.Status = "restoration-conflict"
		return errors.Join(safeio.ErrChanged, err)
	}
	return nil
}

// Close releases producer exclusion and exact private publication anchors. It
// never guesses ownership of a directory, foreign output, or partial write.
func (m *MachineRegistry) Close() (returned error) {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return m.closeErr
	}
	if m.storage != nil && (m.recovery == nil || m.recovery.finalized) {
		for _, proof := range []safeio.PublicationProof{m.publication, m.restorePublication} {
			if proof.Format != "" {
				returned = errors.Join(returned, m.storage.store.CleanupPublication(context.Background(), proof))
			}
		}
	}
	if m.recovery != nil {
		if m.recovery.finalized && m.storage != nil {
			for _, proof := range append([]safeio.PublicationProof{m.recovery.header.BeforeAnchor}, m.recovery.cleanupProofs...) {
				if proof.Format != "" {
					returned = errors.Join(returned, m.storage.store.CleanupPublication(context.Background(), proof))
				}
			}
		}
		if m.recovery.beforeInput != nil {
			returned = errors.Join(returned, m.recovery.beforeInput.Close())
		}
		if m.recovery.removalAnchorInput != nil {
			returned = errors.Join(returned, m.recovery.removalAnchorInput.Close())
		}
		if m.recovery.journal != nil {
			returned = errors.Join(returned, m.recovery.journal.Close())
		}
	}
	if m.release != nil {
		returned = errors.Join(returned, m.release())
	}
	if m.storage != nil && m.lockPublication.Format != "" && (m.recovery == nil || m.recovery.finalized) {
		// This anchor is a hard link to the real locked object. Windows cannot
		// read/unlink that alias through another handle until exclusion closes.
		// The independently retained original input, metadata and parent handles
		// stay alive through the exact-proof cleanup; releasing the range never
		// authorizes a new object at either the canonical name or the anchor.
		var boundaryErr error
		if m.closeAfterLockRelease != nil {
			boundaryErr = m.closeAfterLockRelease()
		}
		if boundaryErr == nil {
			boundaryErr = m.storage.checkMetadata(context.Background())
		}
		if boundaryErr == nil {
			boundaryErr = m.storage.store.CleanupPublication(context.Background(), m.lockPublication)
		}
		returned = errors.Join(returned, boundaryErr)
	}
	if m.restored != nil {
		returned = errors.Join(returned, m.restored.Close())
	}
	returned = errors.Join(returned, m.releaseRemoval())
	if m.removalParent != nil {
		returned = errors.Join(returned, m.removalParent.Close())
	}
	if m.after != nil {
		returned = errors.Join(returned, m.after.Close())
	}
	if m.before != nil && m.before.version != nil {
		returned = errors.Join(returned, m.before.version.Close())
	}
	for i := len(m.selectedDirs) - 1; i >= 0; i-- {
		returned = errors.Join(returned, m.selectedDirs[i].Close())
	}
	if m.prepared != nil {
		returned = errors.Join(returned, m.prepared.Close())
	}
	if m.storage != nil {
		if m.storage.lockVersion != nil {
			returned = errors.Join(returned, m.storage.lockVersion.Close())
		}
		if m.storage.lockMetadata != nil {
			returned = errors.Join(returned, m.storage.lockMetadata.Close())
		}
		for _, d := range m.storage.dirs {
			if d.version != nil {
				returned = errors.Join(returned, d.version.Close())
			}
		}
		returned = errors.Join(returned, m.storage.store.Close())
	}
	if m.target != nil && m.ownsTarget {
		returned = errors.Join(returned, m.target.Close())
	}
	m.closed = true
	m.closeErr = returned
	return returned
}
