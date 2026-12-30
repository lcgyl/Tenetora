package safeio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"os"
	"path"
	"sync"
	"syscall"
)

type WindowsStoreFinalFile struct {
	Path           string                    `json:"path"`
	ParentID       string                    `json:"parent_id"`
	ParentSecurity string                    `json:"parent_security"`
	File           WindowsHandoffFileVersion `json:"file"`
	SHA256         string                    `json:"sha256"`
	Security       string                    `json:"security"`
}
type WindowsStoreFinalPublication struct {
	Format      string                             `json:"format"`
	Transaction WindowsStoreTransactionPublication `json:"transaction"`
	Files       [5]WindowsStoreFinalFile           `json:"files"`
}

// Reject a truncated or extended final-file list before converting it to the
// fixed comparable value; encoding/json otherwise discards excess array items.
func (p *WindowsStoreFinalPublication) UnmarshalJSON(raw []byte) error {
	var fields struct {
		Format      string            `json:"format"`
		Transaction json.RawMessage   `json:"transaction"`
		Files       []json.RawMessage `json:"files"`
	}
	if err := strictjson.DecodeFields(raw, &fields, "format", "transaction", "files"); err != nil {
		return err
	}
	if len(fields.Files) != 5 {
		return ErrChanged
	}
	type plain WindowsStoreFinalPublication
	var value plain
	if err := strictjson.DecodeBounded(raw, &value, 32768); err != nil {
		return err
	}
	*p = WindowsStoreFinalPublication(value)
	return nil
}

const windowsStoreFinalFormat = "tenetora-windows-store-final-publication-v1"

// Only the native writer can construct this capability, while the actual
// flushed final FDs and original transaction remain selected and sealed.
// JSON publication values alone cannot call the original final issuer.
type WindowsStoreFinalProof struct {
	mu          sync.RWMutex
	active      bool
	issued      context.Context
	cancel      context.CancelFunc
	session     *windowsStoreSession
	record      windowsStoreRecord
	journal     *windowsStoreFile
	files       [5]*windowsStoreFile
	releases    []windowsStoreFinalRelease
	publication WindowsStoreFinalPublication
}

type windowsStoreFinalRelease struct {
	file     *windowsStoreFile
	expected runtimePreparedNode
}

func (p *WindowsStoreFinalProof) Check(ctx context.Context) error {
	if p == nil {
		return ErrChanged
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.check(ctx)
}
func (p *WindowsStoreFinalProof) Publication(ctx context.Context) (WindowsStoreFinalPublication, error) {
	if p == nil {
		return WindowsStoreFinalPublication{}, ErrChanged
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.check(ctx); err != nil {
		return WindowsStoreFinalPublication{}, err
	}
	return p.publication, nil
}
func (p *WindowsStoreFinalProof) revoke() { p.cancel(); p.mu.Lock(); p.active = false; p.mu.Unlock() }
func (p *WindowsStoreFinalProof) check(ctx context.Context) error {
	if !p.active || p.issued == nil || p.session == nil || p.journal == nil {
		return ErrChanged
	}
	if err := errors.Join(ctx.Err(), p.issued.Err()); err != nil {
		return err
	}
	result := p.checkSnapshot(ctx)
	return errors.Join(result, p.issued.Err())
}
func (p *WindowsStoreFinalProof) checkSnapshot(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	original, err := p.session.transactionPublication(ctx, p.record, p.journal)
	if err != nil || original != p.publication.Transaction {
		return errors.Join(ErrChanged, err)
	}
	if err := p.session.finalControlInventory(ctx, true); err != nil {
		return err
	}
	if err := p.session.finalReleaseInventory(ctx, p.record); err != nil {
		return err
	}
	for _, release := range p.releases {
		if err := p.session.checkFinalReleaseFile(ctx, release.file, release.expected); err != nil {
			return err
		}
	}

	for n, file := range p.files {
		actual, err := p.session.finalFile(ctx, file, p.record.Slots[n], true)
		if err != nil || actual != p.publication.Files[n] {
			return errors.Join(ErrChanged, err)
		}
	}
	return errors.Join(ctx.Err(), p.session.check(ctx))
}

func ValidateWindowsStoreFinalPublication(p WindowsStoreFinalPublication, raw []byte) error {
	if err := ValidateWindowsStoreTransactionPublication(p.Transaction, raw); err != nil {
		return err
	}
	r, err := decodeWindowsStoreRecord(raw)
	if err != nil {
		return err
	}
	if p.Format != windowsStoreFinalFormat {
		return ErrChanged
	}
	for n, file := range p.Files {
		slot := r.Slots[n]
		v := file.File
		if file.Path != slot.Path || file.ParentID != slot.ParentID || v.ID != slot.After.ID || file.SHA256 != slot.After.SHA256 || v.Size != slot.After.Size ||
			v.CreationTime <= 0 || v.WriteTime <= 0 || v.ChangeTime <= 0 || v.Links != 1 || v.Attributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
			!windowsStoreDigest.MatchString(file.Security) || !windowsStoreDigest.MatchString(file.ParentSecurity) {
			return ErrChanged
		}
	}
	return nil
}
func (t *windowsStoreSession) finalControlInventory(ctx context.Context, pending bool) error {
	entries, err := t.transactionInventoryEntries(ctx)
	if err != nil {
		return err
	}
	count := 2
	if pending {
		count++
	}
	if len(entries) != count {
		return errors.New("native final control inventory is pending or contains external entries; preserved")
	}
	allowed := map[string]bool{"lock": true, "store.json": true}
	if pending {
		allowed["transaction.json"] = true
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] || !entry.Type().IsRegular() {
			return ErrChanged
		}
	}
	return t.check(ctx)
}
func (t *windowsStoreSession) finalFile(ctx context.Context, f *windowsStoreFile, slot windowsStoreSlot, requireFlush bool) (result WindowsStoreFinalFile, returned error) {
	if f == nil || f.closed || f.name != path.Base(slot.Path) || f.version() != slot.After {
		return result, ErrChanged
	}
	if requireFlush && (!f.finalized || f.durable == nil) {
		return result, errors.New("original final file flush witness is missing")
	}
	if err := f.check(ctx); err != nil {
		return result, err
	}
	current, err := windowsRuntimePreparedNode(&windowsRuntimeNode{file: f.file, id: f.id, content: f.raw})
	if err != nil {
		return result, err
	}
	if requireFlush && current != *f.durable {
		return result, errors.New("original final file native version changed after its actual flush")
	}
	parentID, err := windowsStoreDirectoryID(ctx, f.parent)
	if err != nil || parentID != slot.ParentID {
		return result, errors.Join(ErrChanged, err)
	}
	parent, id, err := windowsPinnedDirectory(f.parent)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	if id.String() != slot.ParentID {
		return result, ErrChanged
	}
	parentSecurity, err := windowsSecuritySnapshot(parent)
	if err != nil {
		return result, err
	}
	security, err := windowsSecuritySnapshot(f.file)
	if err != nil {
		return result, err
	}
	v, err := windowsPublicationVersion(f.file)
	if err != nil {
		return result, err
	}
	result = WindowsStoreFinalFile{Path: slot.Path, ParentID: slot.ParentID, ParentSecurity: parentSecurity, File: WindowsHandoffFileVersion{v.id, v.creation, v.write, v.change, v.size, v.attributes, v.links}, SHA256: slot.After.SHA256, Security: security}
	again, err := windowsRuntimePreparedNode(&windowsRuntimeNode{file: f.file, id: f.id, content: f.raw})
	if err != nil || again != current {
		return result, errors.Join(ErrChanged, err)
	}
	return result, f.check(ctx)
}
func (t *windowsStoreSession) issueFinal(ctx context.Context, r windowsStoreRecord, journal *windowsStoreFile) (returned error) {
	a, configured := ctx.Value(windowsStoreTransactionAuthorityKey{}).(WindowsStoreTransactionAuthority)
	if !configured {
		return nil
	}
	if a.IssueFinal == nil || a.VerifyFinal == nil {
		return errors.New("original final file/barrier issuer required before native transaction retirement")
	}
	original, err := t.transactionPublication(ctx, r, journal)
	if err != nil {
		return err
	}
	issued, cancel := context.WithCancel(ctx)
	proof := &WindowsStoreFinalProof{active: true, issued: issued, cancel: cancel, session: t, record: r, journal: journal, publication: WindowsStoreFinalPublication{Format: windowsStoreFinalFormat, Transaction: original}}
	defer proof.revoke()
	for n, slot := range r.Slots {
		for _, file := range t.files {
			if file != nil && !file.closed && file.finalized && file.durable != nil && file.version() == slot.After {
				actual, err := t.finalFile(ctx, file, slot, true)
				if err != nil {
					return err
				}
				proof.files[n] = file
				proof.publication.Files[n] = actual
				break
			}
		}
		if proof.files[n] == nil {
			return errors.New("actual flushed final file selection is missing")
		}
	}
	for _, release := range r.Releases {
		for _, expected := range []runtimePreparedNode{release.Binary, release.Manifest} {
			var selected *windowsStoreFile
			for _, file := range t.files {
				if file != nil && !file.closed && file.finalized && file.id.String() == expected.ID && file.name == path.Base(expected.Path) {
					selected = file
					break
				}
			}
			if selected == nil {
				return errors.New("original immutable release barrier FD is missing")
			}
			if err := t.checkFinalReleaseFile(ctx, selected, expected); err != nil {
				return err
			}
			proof.releases = append(proof.releases, windowsStoreFinalRelease{selected, expected})
		}
	}
	if err := ValidateWindowsStoreFinalPublication(proof.publication, journal.raw); err != nil {
		return err
	}
	if err := proof.Check(ctx); err != nil {
		return err
	}
	issueErr := a.IssueFinal(ctx, proof)
	proof.revoke()
	if issueErr != nil {
		return issueErr
	}
	if err := a.VerifyFinal(ctx, proof.publication); err != nil {
		return err
	}
	return proof.checkSnapshot(ctx)
}

// Confirm consumes an original owner's final publication, including the full
// native versions observed across actual file flushes. It never recreates a
// transaction or reopens a mapped executable for WRITE to repair missing proof.
// The final namespace barriers are performed again under the original domain.
func (s *Store) ConfirmWindowsStoreFinal(ctx context.Context, p WindowsStoreFinalPublication, raw []byte) (out WindowsReleaseStoreOutcome, returned error) {
	out = WindowsReleaseStoreOutcome{RecoveryRequired: true, RecoveryPath: windowsStoreTransaction, Phase: "completion-original-owner"}
	defer func() {
		if returned != nil {
			out.Durable = false
			out.RecoveryRequired = true
			returned = &WindowsReleaseStoreError{out, returned}
		}
	}()
	a, ok := ctx.Value(windowsStoreTransactionAuthorityKey{}).(WindowsStoreTransactionAuthority)
	if !ok || a.Verify == nil || a.VerifyFinal == nil {
		return out, errors.New("original transaction and final owner required; scene preserved")
	}
	if len(raw) == 0 || len(raw) > 262144 {
		return out, ErrChanged
	}
	frozen := bytes.Clone(raw)
	if err := ValidateWindowsStoreFinalPublication(p, frozen); err != nil {
		return out, err
	}
	r, err := decodeWindowsStoreRecord(frozen)
	if err != nil {
		return out, err
	}
	if err := a.Verify(ctx, p.Transaction); err != nil {
		return out, err
	}
	if err := a.VerifyFinal(ctx, p); err != nil {
		return out, err
	}
	out.TargetWrites = true
	out.Operation = p.Transaction.Operation
	out.RecordSHA = p.Transaction.RecordSHA256
	t, err := s.windowsStoreSession(ctx, false)
	if err != nil {
		return out, err
	}
	var gate func() error
	var release func() error
	defer func() {
		closeErr := t.close()
		if release != nil {
			closeErr = errors.Join(closeErr, release())
		}
		if gate != nil {
			closeErr = errors.Join(closeErr, gate())
		}
		if closeErr != nil {
			out.Durable = false
			out.RecoveryRequired = true
			returned = errors.Join(returned, closeErr)
		}
	}()
	if t.rootID != p.Transaction.RootID || t.stateID != p.Transaction.StateID || s.Fingerprint() != p.Transaction.Home {
		return out, ErrChanged
	}
	gate, err = fixedGate(ctx, t.state, true)
	if err != nil {
		return out, err
	}
	release, err = s.LockExisting(ctx, windowsStoreLock)
	if err != nil {
		return out, err
	}
	if err := t.finalControlInventory(ctx, false); err != nil {
		return out, err
	}
	if err := t.finalDirectories(ctx, p.Transaction); err != nil {
		return out, err
	}
	var files [5]*windowsStoreFile
	// Observe the original published receipt/commit even if another final file
	// fails later. Those real facts survive later validation/barrier errors.
	for _, n := range []int{3, 4, 0, 1, 2} {
		slot := r.Slots[n]
		parent, leaf, err := t.parent(slot.Path)
		if err != nil {
			return out, err
		}
		f, err := windowsStoreExpected(ctx, parent, leaf, slot.After)
		if err != nil {
			return out, err
		}
		t.track(f)
		if err := windowsStoreFinalSeal(ctx, f); err != nil {
			return out, err
		}
		actual, err := t.finalFile(ctx, f, slot, false)
		if err != nil || actual != p.Files[n] {
			return out, errors.Join(ErrChanged, err)
		}
		files[n] = f
		if n == 3 {
			out.Published = true
		}
		if n == 4 {
			out.Committed = true
		}
	}
	if err := t.finalReleaseInventory(ctx, r); err != nil {
		return out, err
	}
	for _, barrier := range r.Releases {
		if err := t.checkReleaseBarrier(ctx, barrier); err != nil {
			return out, err
		}
	}
	out.SourceVerified = true
	out.ReleasePublished = true
	out.Phase = "completion-namespace-barriers"
	seen := map[string]bool{}
	for _, f := range files {
		parentID, err := windowsStoreDirectoryID(ctx, f.parent)
		if err != nil {
			return out, err
		}
		if !seen[parentID] {
			if err := windowsSyncDirectory(f.parent); err != nil {
				return out, err
			}
			seen[parentID] = true
		}
	}
	if err := errors.Join(windowsSyncDirectory(t.state), windowsSyncDirectory(s.root)); err != nil {
		return out, err
	}
	for n, f := range files {
		actual, err := t.finalFile(ctx, f, r.Slots[n], false)
		if err != nil || actual != p.Files[n] {
			return out, errors.Join(ErrChanged, err)
		}
	}
	if err := t.finalControlInventory(ctx, false); err != nil {
		return out, err
	}
	if err := a.Verify(ctx, p.Transaction); err != nil {
		return out, err
	}
	if err := a.VerifyFinal(ctx, p); err != nil {
		return out, err
	}
	if err := t.finalDirectories(ctx, p.Transaction); err != nil {
		return out, err
	}
	for n, f := range files {
		actual, err := t.finalFile(ctx, f, r.Slots[n], false)
		if err != nil || actual != p.Files[n] {
			return out, errors.Join(ErrChanged, err)
		}
	}
	if err := t.finalReleaseInventory(ctx, r); err != nil {
		return out, err
	}
	for _, barrier := range r.Releases {
		if err := t.checkReleaseBarrier(ctx, barrier); err != nil {
			return out, err
		}
	}
	if err := t.finalControlInventory(ctx, false); err != nil {
		return out, err
	}
	if err := t.check(ctx); err != nil {
		return out, err
	}
	out.Durable = true
	out.RecoveryRequired = false
	out.Phase = "completion-confirmed"
	return out, nil
}

func (t *windowsStoreSession) finalDirectories(ctx context.Context, p WindowsStoreTransactionPublication) (returned error) {
	if err := t.check(ctx); err != nil {
		return err
	}
	for n, root := range []*os.Root{t.store.root, t.state} {
		file, id, err := windowsPinnedDirectory(root)
		if err != nil {
			return err
		}
		actual, err := windowsSecuritySnapshot(file)
		err = errors.Join(err, file.Close())
		if err != nil {
			return err
		}
		expectedID, expectedSecurity := p.RootID, p.RootSecurity
		if n == 1 {
			expectedID, expectedSecurity = p.StateID, p.ParentSecurity
		}
		if id.String() != expectedID || actual != expectedSecurity {
			return ErrChanged
		}
	}
	return t.check(ctx)
}
func (t *windowsStoreSession) finalReleaseInventory(ctx context.Context, r windowsStoreRecord) error {
	entries, err := t.store.ReadDirModesBounded(ctx, "releases", len(r.Releases))
	if err != nil {
		return err
	}
	if len(entries) != len(r.Releases) {
		return errors.New("native final immutable release inventory differs; external entries preserved")
	}
	allowed := map[string]bool{}
	for _, release := range r.Releases {
		allowed[release.ReleaseID] = true
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] || !entry.IsDir() {
			return ErrChanged
		}
	}
	for _, release := range r.Releases {
		root := "releases/" + release.ReleaseID
		children, err := t.store.ReadDirModesBounded(ctx, root, 2)
		if err != nil {
			return err
		}
		if len(children) != 2 {
			return errors.New("native final release contains unrecorded entries; preserved")
		}
		for _, entry := range children {
			if entry.Name() == "bin" && entry.IsDir() {
				continue
			}
			if entry.Name() == "manifest.json" && entry.Mode().IsRegular() {
				continue
			}
			return ErrChanged
		}
		binary, err := t.store.ReadDirModesBounded(ctx, root+"/bin", 1)
		if err != nil {
			return err
		}
		if len(binary) != 1 || binary[0].Name() != "tenetora.exe" || !binary[0].Mode().IsRegular() {
			return ErrChanged
		}
	}
	return t.check(ctx)
}

func (t *windowsStoreSession) checkFinalReleaseFile(ctx context.Context, f *windowsStoreFile, expected runtimePreparedNode) error {
	if f == nil || f.closed || !f.finalized || f.id.String() != expected.ID || f.name != path.Base(expected.Path) {
		return ErrChanged
	}
	if err := f.check(ctx); err != nil {
		return err
	}
	actual, err := windowsRuntimePreparedNode(&windowsRuntimeNode{file: f.file, id: f.id, content: f.raw, relative: expected.Path})
	if err != nil || actual != expected {
		return errors.Join(ErrChanged, err)
	}
	named, err := t.store.OpenDirectory(path.Dir(expected.Path))
	if err != nil {
		return err
	}
	namedID, err := windowsStoreDirectoryID(ctx, named)
	err = errors.Join(err, named.Close())
	if err != nil {
		return err
	}
	originalID, err := windowsStoreDirectoryID(ctx, f.parent)
	if err != nil || originalID != namedID {
		return errors.Join(ErrChanged, err)
	}
	return f.check(ctx)
}
