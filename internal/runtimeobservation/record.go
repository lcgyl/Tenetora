package runtimeobservation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"path/filepath"
	"runtime"
	"time"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type selectedProject struct {
	store                   *safeio.Store
	root, hash              string
	rootVersion, governance *safeio.MetadataVersion
}

func openProject(ctx context.Context, raw string, requireGovernance ...bool) (*selectedProject, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := installregistry.NormalizePath(raw, "")
	if err != nil {
		return nil, err
	}
	store, err := safeio.Open(root)
	if err != nil {
		return nil, err
	}
	p := &selectedProject{store: store, root: store.Path(), hash: store.Fingerprint()}
	p.rootVersion, err = store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		p.close()
		return nil, err
	}
	p.governance, err = store.SelectMetadata(ctx, ".tenetora", safeio.MetadataObserve)
	if absent(err) && len(requireGovernance) == 1 && !requireGovernance[0] {
		err = nil
	} else if err != nil {
		p.close()
		return nil, errors.New("observation requires an existing safe governance directory")
	}
	if p.governance != nil {
		facts, e := p.governance.Facts()
		if e != nil || facts.Kind != "directory" {
			p.close()
			return nil, errors.New("observation governance is not a directory")
		}
	}
	if err = p.check(ctx); err != nil {
		p.close()
		return nil, err
	}
	return p, nil
}
func (p *selectedProject) close() {
	if p.governance != nil {
		p.governance.Close()
	}
	if p.rootVersion != nil {
		p.rootVersion.Close()
	}
	if p.store != nil {
		p.store.Close()
	}
}
func (p *selectedProject) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if runtime.GOOS == "darwin" && p.governance != nil {
		return p.store.CheckDirectoryChain(ctx, []*safeio.MetadataVersion{p.rootVersion, p.governance})
	}
	// The retained metadata check reopens and verifies the root's original
	// absolute ancestor chain as well as the directory itself.
	if err := p.rootVersion.CheckDirectory(ctx, p.store, "."); err != nil {
		return err
	}
	if p.governance == nil {
		_, err := p.store.EntryKind(".tenetora")
		if absent(err) {
			return nil
		}
		return safeio.ErrChanged
	}
	return p.governance.CheckDirectory(ctx, p.store, ".tenetora")
}
func selectStorage(ctx context.Context, options Options, platform, projectHash string) (*selection, error) {
	base, suffix := options.Home, DefaultDirectory
	if options.Directory != "" {
		base, suffix = options.Directory, ""
	}
	if base == "" {
		return nil, errors.New("explicit observation home is required")
	}
	return selectHome(ctx, base, suffix, platform, projectHash)
}

type input struct {
	raw      []byte
	version  *safeio.InputVersion
	present  bool
	document Document
}

func (i *input) close() {
	if i.version != nil {
		i.version.Close()
	}
}
func decode(raw []byte, d *Document) error {
	var fields map[string]json.RawMessage
	names := []string{"format", "schema_version", "storage_fingerprint", "project_hash", "platform", "revision", "source", "event", "observed_at", "current_session", "last_dispatch_observation"}
	if err := strictjson.Decode(raw, &fields); err != nil {
		return err
	}
	if len(fields) != len(names) {
		return errors.New("observation fields are incomplete")
	}
	for _, name := range names {
		v, ok := fields[name]
		if !ok || name != "last_dispatch_observation" && bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return errors.New("observation field missing or null")
		}
	}
	var source Source
	if err := strictjson.DecodeFields(fields["source"], &source, "kind", "fingerprint", "version"); err != nil {
		return err
	}
	var session Session
	if err := strictjson.DecodeFields(fields["current_session"], &session, "session_hash", "continuity_hash", "attempt_hash", "last_event", "observed_at", "dispatch_observed"); err != nil {
		return err
	}
	if !bytes.Equal(bytes.TrimSpace(fields["last_dispatch_observation"]), []byte("null")) {
		var dispatch Dispatch
		if err := strictjson.DecodeFields(fields["last_dispatch_observation"], &dispatch, "event", "dispatch_hash", "child_hash", "owner_hash", "session_hash", "continuity_hash", "reason", "observed_at"); err != nil {
			return err
		}
	}
	return strictjson.Decode(raw, d)
}
func (s *selection) read(ctx context.Context) (*input, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	i := &input{}
	var err error
	i.raw, i.version, err = s.store.SelectInput(ctx, s.target(s.dataPath), MaxBytes, safeio.InputPrivateState)
	if absent(err) {
		return i, s.check(ctx)
	}
	if err != nil {
		return i, errors.Join(errors.New("observation record is unavailable or unsafe"), err)
	}
	if err = decode(i.raw, &i.document); err != nil {
		return i, err
	}
	if err = validate(i.document, s); err != nil {
		return i, err
	}
	i.present = true
	return i, s.check(ctx)
}

// Read performs no preparation, locks, recovery or state writes. Legacy records
// are deliberately outside this native ordinary namespace and remain untouched.
func Read(ctx context.Context, options Options, platform string) (Document, bool, error) {
	if !Platform(platform) {
		return Document{}, false, errors.New("unsupported observation platform")
	}
	p, err := openProject(ctx, options.Root, false)
	if err != nil {
		return Document{}, false, err
	}
	defer p.close()
	s, err := selectStorage(ctx, options, platform, p.hash)
	if err != nil {
		return Document{}, false, err
	}
	defer s.close()
	i, err := s.read(ctx)
	if i != nil {
		defer i.close()
	}
	if err != nil {
		return Document{}, false, err
	}
	if i.present && p.governance == nil {
		return Document{}, false, errors.New("retained observation has no safe governance binding")
	}
	if err = p.check(ctx); err != nil {
		return Document{}, false, err
	}
	return i.document, i.present, nil
}
func merged(previous Document, in Input, s *selection, now time.Time) Document {
	at := now.Format(time.RFC3339Nano)
	session := Session{SessionHash: Hash(in.SessionID), ContinuityHash: Hash(in.ContinuityID), AttemptHash: Hash(in.DispatchID), LastEvent: in.Event, ObservedAt: at}
	same := session.SessionHash != "" && session.SessionHash == previous.CurrentSession.SessionHash && previous.Source == in.Source
	if same {
		session.DispatchObserved = previous.CurrentSession.DispatchObserved
		if session.ContinuityHash == "" {
			session.ContinuityHash = previous.CurrentSession.ContinuityHash
		}
		if session.AttemptHash == "" {
			session.AttemptHash = previous.CurrentSession.AttemptHash
		}
	}
	last := previous.LastDispatch
	if previous.Source != in.Source {
		// A new source cannot inherit an older source's dispatch, even when
		// the host keeps the same session id across the replacement.
		last = nil
	}
	if in.DispatchEvent != "" {
		last = &Dispatch{Event: in.DispatchEvent, DispatchHash: Hash(in.DispatchID), ChildHash: Hash(in.ChildID), OwnerHash: Hash(in.OwnerID), SessionHash: Hash(in.SessionID), ContinuityHash: Hash(in.ContinuityID), Reason: in.Reason, ObservedAt: at}
		session.DispatchObserved = in.DispatchEvent != "unavailable" && session.SessionHash != ""
	}
	return Document{Format: Format, SchemaVersion: 1, StorageFingerprint: s.storageFingerprint(), ProjectHash: s.projectHash, Platform: in.Platform, Revision: previous.Revision + 1, Source: in.Source, Event: in.Event, ObservedAt: at, CurrentSession: session, LastDispatch: last}
}
func Record(ctx context.Context, options Options, in Input) (Result, error) {
	return record(ctx, options, in, nil, nil)
}
func record(ctx context.Context, options Options, in Input, before, after func() error) (result Result, returned error) {
	result = Result{Status: "error"}
	in, err := normalized(in)
	if err != nil {
		return result, errors.Join(ErrInput, err)
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	p, err := openProject(ctx, options.Root)
	if err != nil {
		return result, errors.Join(ErrProject, err)
	}
	defer p.close()
	s, err := selectStorage(ctx, options, in.Platform, p.hash)
	if err != nil {
		return result, err
	}
	defer s.close()
	// Reject a corrupt/redirected input before preparing an absent storage suffix.
	initial, err := s.read(ctx)
	if initial != nil {
		initial.close()
	}
	if err != nil && !errors.Is(err, safeio.ErrFixedPending) {
		return result, err
	}
	if err = s.prepare(ctx); err != nil {
		return result, err
	}
	release, err := s.lock(ctx)
	if err != nil {
		return result, err
	}
	defer func() { finishRecordLock(&result, &returned, release) }()
	if recovery, recoverErr := s.store.RecoverFixed(ctx, s.target(s.dataPath)); recoverErr != nil {
		if recovery.RecoveryRequired {
			result.Status = "recovery-required"
		}
		return result, recoverErr
	}
	current, err := s.read(ctx)
	if current != nil {
		defer current.close()
	}
	if err != nil {
		return result, err
	}
	if current.document.Revision == math.MaxUint64 {
		return result, errors.New("observation revision is exhausted")
	}
	now := clock(options)
	if current.present {
		last, _ := time.Parse(time.RFC3339Nano, current.document.ObservedAt)
		if now.Before(last) {
			return result, errors.New("observation clock moved backwards")
		}
	}
	document := merged(current.document, in, s, now)
	if err = validate(document, s); err != nil {
		return result, err
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return result, err
	}
	raw = append(raw, '\n')
	fence := func(c context.Context) error {
		if err := s.check(c); err != nil {
			return err
		}
		if err := p.check(c); err != nil {
			return err
		}
		if options.BeforeCommit != nil {
			return options.BeforeCommit(c)
		}
		return nil
	}
	if before != nil {
		if err = before(); err != nil {
			return result, err
		}
	}
	if err = fence(ctx); err != nil {
		return result, err
	}
	var proof safeio.PublicationProof
	capture := func(value safeio.PublicationProof) error { proof = value; return fence(ctx) }
	if current.present {
		facts, factsErr := current.version.Facts()
		if factsErr != nil {
			return result, factsErr
		}
		err = s.store.ReplaceInput(safeio.PreferPrivateExchange(ctx), s.target(s.dataPath), fingerprint(string(current.raw)), facts.Mode.Perm(), current.version, raw, 0600, MaxBytes, capture)
	} else {
		err = s.store.PublishModeContext(ctx, s.target(s.dataPath), raw, 0600, capture)
	}
	publicationSucceeded := err == nil
	fixed, fixedError := safeio.FixedOutcomeFromError(err)
	if err == nil || fixedError && fixed.Committed || !fixedError && proof.Format != "" && s.store.CheckPublication(context.Background(), proof) == nil {
		result.OperationCommitted = true
	}
	if !result.OperationCommitted {
		result.Status = "publication-unconfirmed"
		if err == nil {
			err = errors.New("observation publication not confirmed")
		}
		return result, err
	}
	result.Status = "recorded"
	result.Observation = document
	if err != nil {
		result.Status = "committed-durability-unconfirmed"
	}
	if after != nil {
		if e := after(); e != nil {
			result.Status = "committed-followup-unconfirmed"
			err = errors.Join(err, e)
		}
	}
	if fixedError && fixed.Committed && fixed.RecoveryRequired {
		if fixed.Durable && result.Status == "committed-durability-unconfirmed" {
			result.Status = "committed-cleanup-unconfirmed"
		}
		return result, err
	}
	finalize := context.Background()
	if current.present && publicationSucceeded {
		if handled, e := s.store.FinalizePrivateExchange(finalize, proof, func() error { return fence(finalize) }); handled {
			if e != nil {
				result.Status = "committed-output-changed"
				if outcome, fixed := safeio.FixedOutcomeFromError(e); fixed && outcome.RecoveryRequired {
					result.Status = "committed-cleanup-unconfirmed"
				}
				return result, errors.Join(err, e)
			}
			if e := ctx.Err(); e != nil {
				result.Status = "committed-cancelled"
				return result, errors.Join(err, e)
			}
			return result, err
		}
	}
	path := s.target(s.dataPath)
	actual, output, e := s.publicationInput(finalize, proof)
	if e != nil {
		result.Status = "committed-output-changed"
		return result, errors.Join(err, e)
	}
	defer output.Close()
	exact := func() error {
		if e := fence(finalize); e != nil {
			return e
		}
		return output.Check(finalize, s.store, path)
	}
	if !bytes.Equal(actual, raw) {
		result.Status = "committed-output-changed"
		return result, errors.Join(err, safeio.ErrChanged)
	}
	if e := errors.Join(s.store.CheckPublication(finalize, proof), exact()); e != nil {
		result.Status = "committed-output-changed"
		return result, errors.Join(err, e)
	}
	if e := s.store.CleanupPublication(finalize, proof); e != nil {
		result.Status = "committed-cleanup-unconfirmed"
		err = errors.Join(err, e)
	}
	// After anchor cleanup, authenticate the same public inode and exact bytes.
	if e := exact(); e != nil {
		result.Status = "committed-output-changed"
		err = errors.Join(err, e)
	}
	if e := ctx.Err(); e != nil {
		result.Status = "committed-cancelled"
		err = errors.Join(err, e)
	}
	return result, err
}

func (s *selection) publicationInput(ctx context.Context, proof safeio.PublicationProof) ([]byte, *safeio.InputVersion, error) {
	path := s.target(s.dataPath)
	meta, err := s.store.SelectMetadata(ctx, path, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, nil, err
	}
	defer meta.Close()
	facts, err := meta.Facts()
	if err != nil || facts.NativeID != proof.FileID || runtime.GOOS != "windows" && uint32(facts.Mode.Perm()) != proof.Mode {
		return nil, nil, safeio.ErrChanged
	}
	return s.store.SelectInputFromMetadata(ctx, path, MaxBytes, meta)
}

// Project keeps source matching and freshness separate from a current session.
// Callers must not infer source installation/trust/authority from this view.
func Project(ctx context.Context, options Options, platform string, source Source, sessionID string) (View, error) {
	d, present, err := Read(ctx, options, platform)
	if err != nil {
		return View{Status: "invalid"}, err
	}
	if !present {
		return View{Status: "missing"}, nil
	}
	v := View{Status: "observed", Version: d.Source.Version, SourceFingerprint: d.Source.Fingerprint, ObservedAt: d.ObservedAt, DispatchStatus: "not-observed"}
	// Status source bindings use their own installation-kind taxonomy and may
	// query by exact fingerprint/version only. If the caller also supplies the
	// observation kind, it must match; this never grants source trust.
	if source.Fingerprint == "" || d.Source.Fingerprint != source.Fingerprint || d.Source.Version != source.Version || source.Kind != "" && d.Source.Kind != source.Kind {
		v.Status = "source-mismatch"
		return v, nil
	}
	at, _ := time.Parse(time.RFC3339Nano, d.ObservedAt)
	now := clock(options)
	if now.Sub(at) > 24*time.Hour || at.After(now.Add(time.Minute)) {
		v.Status = "stale"
		return v, nil
	}
	v.CurrentSession = sessionID != "" && Hash(sessionID) == d.CurrentSession.SessionHash
	if v.CurrentSession && d.LastDispatch != nil && d.LastDispatch.SessionHash == Hash(sessionID) {
		v.DispatchStatus = d.LastDispatch.Event
	}
	return v, nil
}

// StoragePath exposes only the selected deterministic locator for tests and
// tooling. It never inspects a real home or creates a directory.
func StoragePath(options Options, platform, projectHash string) string {
	base := filepath.Join(options.Home, filepath.FromSlash(DefaultDirectory))
	if options.Directory != "" {
		base = options.Directory
	}
	return filepath.Join(base, platform, projectHash+".json")
}
