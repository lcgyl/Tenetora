package safeio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// Publication describes only the selected original record. Authority must be
// supplied by its original outer owner, not inferred from a matching path.
type WindowsStoreTransactionPublication struct {
	Format         string                    `json:"format"`
	Home           string                    `json:"home"`
	RootID         string                    `json:"root_id"`
	StateID        string                    `json:"state_id"`
	Operation      string                    `json:"operation"`
	RecordSHA256   string                    `json:"record_sha256"`
	ReleaseID      string                    `json:"release_id"`
	ManifestSHA256 string                    `json:"manifest_sha256"`
	WorkerID       string                    `json:"worker_id"`
	WorkerSHA256   string                    `json:"worker_sha256"`
	Path           string                    `json:"path"`
	File           WindowsHandoffFileVersion `json:"file"`
	Security       string                    `json:"security"`
	ParentSecurity string                    `json:"parent_security"`
	RootSecurity   string                    `json:"root_security"`
}
type WindowsStoreTransactionAuthority struct {
	IssueFinal  func(context.Context, *WindowsStoreFinalProof) error
	VerifyFinal func(context.Context, WindowsStoreFinalPublication) error
	Issue       func(context.Context, WindowsStoreTransactionPublication, json.RawMessage) error
	Verify      func(context.Context, WindowsStoreTransactionPublication) error
}

const windowsStoreTransactionPublicationFormat = "tenetora-windows-store-transaction-publication-v1"

type windowsStoreTransactionAuthorityKey struct{}

func WithWindowsStoreTransactionAuthority(ctx context.Context, a WindowsStoreTransactionAuthority) (context.Context, error) {
	if a.Verify == nil || ctx.Value(windowsStoreTransactionAuthorityKey{}) != nil {
		return ctx, ErrChanged
	}
	return context.WithValue(ctx, windowsStoreTransactionAuthorityKey{}, a), nil
}

// This validates a description only. A caller must obtain it from the already
// selected original owner's durable issuance before treating it as authority.
func ValidateWindowsStoreTransactionPublication(p WindowsStoreTransactionPublication, raw []byte) error {
	r, err := decodeWindowsStoreRecord(raw)
	if err != nil {
		return err
	}
	if p.Format != windowsStoreTransactionPublicationFormat || p.Path != windowsStoreTransaction ||
		p.Home != r.Root || p.RootID != r.RootID || p.StateID != r.StateID || p.Operation != r.Operation ||
		p.RecordSHA256 != contentDigest(raw) || p.ReleaseID != r.ReleaseID || p.ManifestSHA256 != r.ManifestSHA256 ||
		p.WorkerID != r.WorkerID || p.WorkerSHA256 != r.WorkerSHA256 || !privateRuntimeNativeID.MatchString(p.File.ID) ||
		p.File.CreationTime <= 0 || p.File.WriteTime <= 0 || p.File.ChangeTime <= 0 || p.File.Size != int64(len(raw)) || p.File.Links != 1 ||
		p.File.Attributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		!windowsStoreDigest.MatchString(p.Security) || !windowsStoreDigest.MatchString(p.ParentSecurity) || !windowsStoreDigest.MatchString(p.RootSecurity) {
		return ErrChanged
	}
	return nil
}
func windowsSealTransactionRecord(ctx context.Context, f *windowsStoreFile) error {
	if f == nil || f.closed {
		return ErrChanged
	}
	reader, id, err := windowsRuntimeReadOnly(ctx, f.parent, f.name, true)
	if err != nil {
		return err
	}
	if id != f.id {
		return errors.Join(ErrChanged, reader.Close())
	}
	previous := f.file
	f.file = reader
	return previous.Close()
}
func (t *windowsStoreSession) transactionPublication(ctx context.Context, r windowsStoreRecord, f *windowsStoreFile) (p WindowsStoreTransactionPublication, returned error) {
	if f == nil || f.parent != t.state || f.name != "transaction.json" || f.closed {
		return p, ErrChanged
	}
	if err := f.check(ctx); err != nil {
		return p, err
	}
	version, err := windowsPublicationVersion(f.file)
	if err != nil {
		return p, err
	}
	security, err := windowsSecuritySnapshot(f.file)
	if err != nil {
		return p, err
	}
	root, rootID, err := windowsPinnedDirectory(t.store.root)
	if err != nil {
		return p, err
	}
	defer func() { returned = errors.Join(returned, root.Close()) }()
	state, stateID, err := windowsPinnedDirectory(t.state)
	if err != nil {
		return p, err
	}
	defer func() { returned = errors.Join(returned, state.Close()) }()
	rootSecurity, err := windowsSecuritySnapshot(root)
	if err != nil {
		return p, err
	}
	parentSecurity, err := windowsSecuritySnapshot(state)
	if err != nil {
		return p, err
	}
	if rootID.String() != r.RootID || stateID.String() != r.StateID || version.id != f.id.String() {
		return p, ErrChanged
	}
	p = WindowsStoreTransactionPublication{Format: windowsStoreTransactionPublicationFormat, Home: r.Root, RootID: r.RootID, StateID: r.StateID, Operation: r.Operation, RecordSHA256: contentDigest(f.raw), ReleaseID: r.ReleaseID, ManifestSHA256: r.ManifestSHA256, WorkerID: r.WorkerID, WorkerSHA256: r.WorkerSHA256, Path: windowsStoreTransaction, File: WindowsHandoffFileVersion{version.id, version.creation, version.write, version.change, version.size, version.attributes, version.links}, Security: security, ParentSecurity: parentSecurity, RootSecurity: rootSecurity}
	if err := ValidateWindowsStoreTransactionPublication(p, f.raw); err != nil {
		return p, err
	}
	after, err := windowsPublicationVersion(f.file)
	if err != nil || after != version {
		return p, errors.Join(ErrChanged, err)
	}
	again, err := windowsSecuritySnapshot(f.file)
	if err != nil || again != security {
		return p, errors.Join(ErrChanged, err)
	}
	again, err = windowsSecuritySnapshot(root)
	if err != nil || again != rootSecurity {
		return p, errors.Join(ErrChanged, err)
	}
	again, err = windowsSecuritySnapshot(state)
	if err != nil || again != parentSecurity {
		return p, errors.Join(ErrChanged, err)
	}
	return p, errors.Join(f.check(ctx), t.check(ctx))
}

// The native session already retains its original control directory and owns
// the native transaction exclusion (plus the worker gate in a continuation).
// Enumerate that descriptor directly; a public reader would request the same
// worker gate again through a second native owner and block itself.
func (t *windowsStoreSession) transactionInventoryEntries(ctx context.Context) (entries []fs.DirEntry, returned error) {
	if err := t.check(ctx); err != nil {
		return nil, err
	}
	file, err := t.state.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	id, err := windowsHandleIdentity(file, true)
	if err != nil || id.String() != t.stateID {
		return nil, errors.Join(ErrChanged, err)
	}
	entries, err = file.ReadDir(15)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > 14 {
		return nil, errors.New("native transaction control inventory exceeds its limit")
	}
	if err := t.check(ctx); err != nil {
		return nil, err
	}
	return entries, nil
}

func (t *windowsStoreSession) transactionInventory(ctx context.Context, r windowsStoreRecord, recordSHA string) error {
	entries, err := t.transactionInventoryEntries(ctx)
	if err != nil {
		return err
	}
	allowed := map[string]bool{"lock": true, "store.json": true, "transaction.json": true, "handoff.json": true}
	for n := range r.Slots {
		allowed[windowsStoreAux(n, false)] = true
		allowed[windowsStoreAux(n, true)] = true
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] || !entry.Type().IsRegular() {
			return fmt.Errorf("%w: unrecorded native transaction control entry preserved", ErrChanged)
		}

		if entry.Name() == "handoff.json" {
			owner, ok := ctx.Value(windowsHandoffAuthorityKey{}).(WindowsHandoffAuthority)
			if !ok || owner.Verify == nil {
				return errors.New("original handoff owner required for existing control packet; preserved")
			}
			packet, err := windowsStoreRead(ctx, t.state, "handoff.json", windowsStoreHandoffMaxBytes)
			if err != nil {
				return err
			}
			t.track(packet)
			request, err := decodeWindowsStoreHandoff(packet.raw)
			if err != nil || len(request.Owner) == 0 || !windowsStoreHandoffMatches(request, r, recordSHA) {
				return errors.Join(ErrChanged, err)
			}
			if err := t.verifyHandoffOwner(ctx, request, packet, WindowsHandoffRetireCheck); err != nil {
				return err
			}
		}
	}

	for n, slot := range r.Slots {
		if err := t.checkSlot(ctx, n, slot, false); err != nil {
			return err
		}
	}
	return t.check(ctx)
}
func (t *windowsStoreSession) verifyTransaction(ctx context.Context, r windowsStoreRecord, f *windowsStoreFile) error {
	a, ok := ctx.Value(windowsStoreTransactionAuthorityKey{}).(WindowsStoreTransactionAuthority)
	if !ok {
		return nil
	}
	if err := windowsSealTransactionRecord(ctx, f); err != nil {
		return err
	}
	if err := t.transactionInventory(ctx, r, contentDigest(f.raw)); err != nil {
		return err
	}
	p, err := t.transactionPublication(ctx, r, f)
	if err != nil {
		return err
	}
	if err := a.Verify(ctx, p); err != nil {
		return err
	}
	after, err := t.transactionPublication(ctx, r, f)
	if err != nil || after != p {
		return errors.Join(ErrChanged, err)
	}
	return t.transactionInventory(ctx, r, contentDigest(f.raw))
}
func (t *windowsStoreSession) issueTransaction(ctx context.Context, r windowsStoreRecord, f *windowsStoreFile) error {
	a, ok := ctx.Value(windowsStoreTransactionAuthorityKey{}).(WindowsStoreTransactionAuthority)
	if !ok {
		return nil
	}
	if a.Issue == nil {
		return errors.New("original native transaction issuer missing; original scene preserved")
	}
	if err := windowsSealTransactionRecord(ctx, f); err != nil {
		return err
	}
	if err := t.transactionInventory(ctx, r, contentDigest(f.raw)); err != nil {
		return err
	}
	p, err := t.transactionPublication(ctx, r, f)
	if err != nil {
		return err
	}
	if err := a.Issue(ctx, p, json.RawMessage(bytes.Clone(f.raw))); err != nil {
		return err
	}
	return t.verifyTransaction(ctx, r, f)
}

// Read the actual creator's retained transaction FD and candidates without
// issuing a transaction or recursively invoking its outer verifier.
func (c *WindowsReleaseStoreController) CheckWindowsStoreOriginalProposal(ctx context.Context, p WindowsStoreTransactionPublication, raw []byte) error {
	if err := c.check(ctx); err != nil {
		return err
	}
	if err := ValidateWindowsStoreTransactionPublication(p, raw); err != nil {
		return err
	}
	r, err := decodeWindowsStoreRecord(raw)
	if err != nil {
		return err
	}
	var original *windowsStoreFile
	for _, file := range c.session.files {
		if file != nil && !file.closed && file.parent == c.session.state && file.name == "transaction.json" && file.id.String() == p.File.ID {
			original = file
			break
		}
	}
	if original == nil || !bytes.Equal(original.raw, raw) {
		return ErrChanged
	}
	check := func() error {
		actual, err := c.session.transactionPublication(ctx, r, original)
		if err != nil {
			return err
		}
		if actual != p {
			return ErrChanged
		}
		return c.check(ctx)
	}
	if err := check(); err != nil {
		return err
	}
	if err := c.session.transactionInventory(ctx, r, contentDigest(raw)); err != nil {
		return err
	}
	return check()
}

// A consumer already selected the original issued publication. This reads and
// compares the actual record/candidates without calling its verifier again.
func (s *Store) CheckWindowsStoreRecordedProposal(ctx context.Context, p WindowsStoreTransactionPublication, raw []byte) (returned error) {
	if err := ValidateWindowsStoreTransactionPublication(p, raw); err != nil {
		return err
	}
	r, err := decodeWindowsStoreRecord(raw)
	if err != nil {
		return err
	}
	t, err := s.windowsStoreSession(ctx, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, t.close()) }()
	file, err := windowsStoreRead(ctx, t.state, "transaction.json", 262144)
	if err != nil {
		return err
	}
	t.track(file)
	if !bytes.Equal(file.raw, raw) {
		return ErrChanged
	}
	check := func() error {
		actual, err := t.transactionPublication(ctx, r, file)
		if err != nil {
			return err
		}
		if actual != p {
			return ErrChanged
		}
		return t.check(ctx)
	}
	if err := check(); err != nil {
		return err
	}
	if err := t.transactionInventory(ctx, r, contentDigest(raw)); err != nil {
		return err
	}
	return check()
}

// Exact protocol paths only; parsing this list grants no ownership or writes.
func WindowsStoreTransactionInventoryPaths(p WindowsStoreTransactionPublication, raw []byte) ([]string, error) {
	if err := ValidateWindowsStoreTransactionPublication(p, raw); err != nil {
		return nil, err
	}
	r, err := decodeWindowsStoreRecord(raw)
	if err != nil {
		return nil, err
	}
	paths := []string{windowsStoreLock, windowsStoreState, windowsStoreTransaction, windowsStoreDirectory + "/handoff.json"}
	for n := range r.Slots {
		paths = append(paths, windowsStoreDirectory+"/"+windowsStoreAux(n, false), windowsStoreDirectory+"/"+windowsStoreAux(n, true))
	}
	return paths, nil
}

func (t *windowsStoreSession) readWindowsStoreProposalControl(ctx context.Context, p WindowsStoreTransactionPublication, raw []byte, file *windowsStoreFile, limit int) ([]fs.DirEntry, error) {
	if file == nil || len(raw) == 0 || len(raw) > 262144 || limit < 0 || limit > 10000 {
		return nil, ErrChanged
	}
	raw = bytes.Clone(raw)
	if err := ValidateWindowsStoreTransactionPublication(p, raw); err != nil {
		return nil, err
	}
	if !bytes.Equal(file.raw, raw) {
		return nil, ErrChanged
	}
	r, err := decodeWindowsStoreRecord(raw)
	if err != nil {
		return nil, err
	}
	check := func() error {
		actual, err := t.transactionPublication(ctx, r, file)
		if err != nil || actual != p {
			return errors.Join(ErrChanged, err)
		}
		return t.check(ctx)
	}
	if err := check(); err != nil {
		return nil, err
	}
	if err := t.transactionInventory(ctx, r, contentDigest(raw)); err != nil {
		return nil, err
	}
	entries, err := t.transactionInventoryEntries(ctx)
	if err != nil {
		return nil, err
	}
	if len(entries) > limit {
		return nil, errors.New("native proposal inventory exceeds inspection limit")
	}
	if err := t.transactionInventory(ctx, r, contentDigest(raw)); err != nil {
		return nil, err
	}
	if err := check(); err != nil {
		return nil, err
	}
	return entries, nil
}

func (c *WindowsReleaseStoreController) ReadWindowsStoreOriginalProposalControl(ctx context.Context, p WindowsStoreTransactionPublication, raw []byte, limit int) ([]fs.DirEntry, error) {
	if err := c.check(ctx); err != nil {
		return nil, err
	}
	var original *windowsStoreFile
	for _, file := range c.session.files {
		if file != nil && !file.closed && file.parent == c.session.state && file.name == "transaction.json" && file.id.String() == p.File.ID {
			original = file
			break
		}
	}
	entries, err := c.session.readWindowsStoreProposalControl(ctx, p, raw, original, limit)
	if err != nil {
		return nil, err
	}
	if err := c.check(ctx); err != nil {
		return nil, err
	}
	return entries, nil
}

func (s *Store) ReadWindowsStoreRecordedProposalControl(ctx context.Context, p WindowsStoreTransactionPublication, raw []byte, limit int) (entries []fs.DirEntry, returned error) {
	t, err := s.windowsStoreSession(ctx, false)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, t.close()) }()
	file, err := windowsStoreRead(ctx, t.state, "transaction.json", 262144)
	if err != nil {
		return nil, err
	}
	t.track(file)
	return t.readWindowsStoreProposalControl(ctx, p, raw, file, limit)
}

func (s *Store) requireNativeTransactionCreator(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a, ok := ctx.Value(windowsStoreTransactionAuthorityKey{}).(WindowsStoreTransactionAuthority)
	if !ok || a.Issue != nil {
		return nil
	}
	kind, err := s.EntryKind(windowsStoreTransaction)
	if err == nil {
		if !kind.IsRegular() {
			return ErrChanged
		}
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("original native transaction issuer required before creation; scene preserved")
	}
	return err
}
