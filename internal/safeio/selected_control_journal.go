package safeio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"sync"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const controlJournalFormat = "tenetora-go-selected-control-journal-v1"
const controlJournalMaxBytes = 64 * 1024 * 1024
const controlJournalMaxEntry = 2 * 1024 * 1024

func decodeControlFields(raw []byte, destination any, required ...string) error {
	var fields map[string]json.RawMessage
	if err := strictjson.DecodeBounded(raw, &fields, controlJournalMaxEntry+1024); err != nil {
		return err
	}
	if fields == nil || len(fields) != len(required) {
		return errors.New("control journal requires exact fields")
	}
	for _, name := range required {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errors.New("control journal requires exact non-null fields")
		}
	}
	return strictjson.DecodeBounded(raw, destination, controlJournalMaxEntry+1024)
}

func validControlPayload(raw []byte) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return errors.New("null control journal payload")
	}
	var value any
	return strictjson.DecodeBounded(raw, &value, controlJournalMaxEntry)
}

// ControlJournalRef must come from the owner's durably sealed original record.
// HeaderProof authenticates the original inode/anchor and initial prefix, not a
// freshly selected filename or an immutable digest of later appended records.
type ControlJournalRef struct {
	HeaderProof    PublicationProof `json:"header_proof"`
	HeaderSize     int64            `json:"header_size"`
	Limit          int64            `json:"limit"`
	ParentSecurity string           `json:"parent_security,omitempty"`
}
type ControlJournalEntry struct {
	Sequence       uint64          `json:"sequence"`
	PreviousSHA256 string          `json:"previous_sha256"`
	SHA256         string          `json:"sha256"`
	Payload        json.RawMessage `json:"payload"`
}
type ControlJournalRead struct {
	Header  json.RawMessage       `json:"header"`
	Entries []ControlJournalEntry `json:"entries"`
	SHA256  string                `json:"sha256"`
	Size    int64                 `json:"size"`
}
type ControlJournalOutcome struct {
	Appended         bool   `json:"appended"`
	Durable          bool   `json:"durable"`
	Sequence         uint64 `json:"sequence"`
	SHA256           string `json:"sha256"`
	RecoveryRequired bool   `json:"recovery_required"`
}
type controlJournalLine struct {
	Sequence       uint64          `json:"sequence"`
	PreviousSHA256 string          `json:"previous_sha256"`
	Payload        json.RawMessage `json:"payload"`
}

// ControlJournal owns native file/parent handles; the Store is borrowed. Close
// preserves its public journal and original hardlink anchor for later recovery.
// The domain owner must retain its original exclusion across every append.
type ControlJournal struct {
	mu             sync.Mutex
	store          *Store
	ref            ControlJournalRef
	parent         *os.Root
	parentMetadata *MetadataVersion
	file           *os.File
	anchor         *os.File
	name           string
	anchorName     string
	raw            []byte
	parsed         ControlJournalRead
	closed         bool
	poisoned       bool
}

func (*ControlJournal) String() string   { return "selected control journal (sealed)" }
func (*ControlJournal) GoString() string { return "selected control journal (sealed)" }

func (s *Store) CreateControlJournal(ctx context.Context, name string, header json.RawMessage, limit int64) (*ControlJournal, ControlJournalRef, error) {
	return s.createControlJournalAuthorized(ctx, name, header, limit, nil)
}

// CreateControlJournalAuthorized gives the enclosing transaction its original
// journal reference before public header publication. Interruption can resume
// only this exact header object; matching names and bytes are insufficient.
func (s *Store) CreateControlJournalAuthorized(ctx context.Context, name string, header json.RawMessage, limit int64, authorize func(ControlJournalRef) error) (*ControlJournal, ControlJournalRef, error) {
	if authorize == nil {
		return nil, ControlJournalRef{}, errors.New("control journal requires its original transaction authorizer")
	}
	return s.createControlJournalAuthorized(ctx, name, header, limit, authorize)
}
func (s *Store) createControlJournalAuthorized(ctx context.Context, name string, header json.RawMessage, limit int64, authorize func(ControlJournalRef) error) (out *ControlJournal, ref ControlJournalRef, returned error) {
	if limit <= 0 || limit > controlJournalMaxBytes || len(header) == 0 || len(header) > controlJournalMaxEntry || !json.Valid(header) {
		return nil, ref, errors.New("invalid bounded control journal header")
	}
	if err := validControlPayload(header); err != nil {
		return nil, ref, err
	}
	if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return nil, ref, err
	}
	raw, err := json.Marshal(struct {
		Format string          `json:"format"`
		Header json.RawMessage `json:"header"`
	}{controlJournalFormat, header})
	if err != nil {
		return nil, ref, err
	}
	raw = append(raw, '\n')
	if int64(len(raw)) > limit {
		return nil, ref, errors.New("control journal header exceeds its bound")
	}
	ref.HeaderSize, ref.Limit = int64(len(raw)), limit
	err = s.PublishModeContext(ctx, name, raw, 0600, func(proof PublicationProof) error {
		ref.HeaderProof = proof
		var err error
		ref.ParentSecurity, err = s.controlJournalParentSecurity(proof.Path, proof.ParentID)
		if err != nil {
			return err
		}
		if authorize != nil {
			return authorize(ref)
		}
		return nil
	})
	if err != nil {
		return nil, ref, err
	}
	out, err = s.OpenControlJournal(ctx, ref)
	if err != nil {
		return nil, ref, &FixedError{Outcome: FixedOutcome{Published: true, Committed: true, Durable: true, RecoveryRequired: true, Target: name, Status: "journal-header-open-unconfirmed"}, Cause: err}
	}
	return out, ref, nil
}

func (s *Store) OpenControlJournal(ctx context.Context, ref ControlJournalRef) (out *ControlJournal, returned error) {
	return s.openControlJournal(ctx, ref, false)
}

// ReadControlJournalAnchor reads the original issued header before its public
// name is available. It grants no writer and retains the same original inode,
// prefix, private descriptor and parent seal checks as ordinary journal reads.
func (s *Store) ReadControlJournalAnchor(ctx context.Context, ref ControlJournalRef) (read ControlJournalRead, returned error) {
	journal, err := s.openControlJournal(ctx, ref, true)
	if err != nil {
		return read, err
	}
	defer func() { returned = errors.Join(returned, journal.Close()) }()
	return journal.Read(ctx)
}

func (s *Store) openControlJournal(ctx context.Context, ref ControlJournalRef, anchorOnly bool) (out *ControlJournal, returned error) {
	if err := validateControlJournalParentSecurity(ref.ParentSecurity); err != nil {
		return nil, err
	}
	if err := validatePublication(ref.HeaderProof, s); err != nil {
		return nil, err
	}
	if ref.HeaderProof.Mode != 0600 || ref.HeaderProof.NativeProfile != "" || ref.HeaderSize <= 0 || ref.HeaderSize > controlJournalMaxEntry+1024 || ref.Limit < ref.HeaderSize || ref.Limit > controlJournalMaxBytes {
		return nil, errors.New("invalid selected control journal reference")
	}
	if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return nil, err
	}
	if err := s.prepareInputRoot(); err != nil {
		return nil, err
	}
	parent, name, err := s.parent(ref.HeaderProof.Path, false)
	if err != nil {
		return nil, err
	}
	parentPath, _ := splitRelative(ref.HeaderProof.Path)
	if parentPath == "" {
		parentPath = "."
	}
	_, anchorName := splitRelative(ref.HeaderProof.Anchor)
	if anchorOnly {
		name = anchorName
	}
	out = &ControlJournal{store: s, ref: ref, parent: parent, name: name, anchorName: anchorName}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, out.Close())
			out = nil
		}
	}()
	parentPurpose := MetadataPrivateOwned
	if runtime.GOOS == "windows" {
		parentPurpose = MetadataOwnedDirectory
	}
	out.parentMetadata, err = s.SelectMetadata(ctx, parentPath, parentPurpose)
	if err != nil {
		return out, err
	}
	parentFacts, err := out.parentMetadata.Facts()
	if err != nil || parentFacts.NativeID != ref.HeaderProof.ParentID {
		return out, errors.Join(ErrChanged, err)
	}
	security, err := controlJournalParentSecurity(parent, ref.HeaderProof.ParentID)
	if err != nil || security != ref.ParentSecurity {
		return out, errors.Join(ErrChanged, err)
	}
	actualID, err := removalDirectoryID(parent)
	if err != nil || actualID != ref.HeaderProof.ParentID {
		return out, errors.Join(ErrChanged, err)
	}
	if anchorOnly {
		out.file, err = openInputLeaf(parent, name, InputPrivateState)
	} else {
		out.file, err = openSelectedControlJournal(ctx, parent, name)
	}
	if err != nil {
		return out, err
	}
	out.anchor, err = openInputLeaf(parent, anchorName, InputPrivateState)
	if err != nil {
		return out, err
	}
	if err := out.checkIdentity(ctx); err != nil {
		return out, err
	}
	out.raw, err = out.readOriginal()
	if err != nil {
		return out, err
	}
	out.parsed, err = parseControlJournal(out.raw, ref)
	if err != nil {
		return out, err
	}
	return out, out.checkIdentity(ctx)
}

func parseControlJournal(raw []byte, ref ControlJournalRef) (out ControlJournalRead, returned error) {
	if int64(len(raw)) > ref.Limit || int64(len(raw)) < ref.HeaderSize || raw[len(raw)-1] != '\n' || contentDigest(raw[:ref.HeaderSize]) != ref.HeaderProof.SHA {
		return out, ErrChanged
	}
	var first struct {
		Format string          `json:"format"`
		Header json.RawMessage `json:"header"`
	}
	if err := decodeControlFields(raw[:ref.HeaderSize], &first, "format", "header"); err != nil || first.Format != controlJournalFormat || !json.Valid(first.Header) {
		return out, errors.Join(ErrChanged, err)
	}
	out.Header = append(json.RawMessage(nil), first.Header...)
	out.Entries = []ControlJournalEntry{}
	previous := ref.HeaderProof.SHA
	tail := raw[ref.HeaderSize:]
	for len(tail) > 0 {
		if len(out.Entries) >= 4096 {
			return out, errors.New("control journal exceeds entry bound")
		}
		end := bytes.IndexByte(tail, '\n')
		if end < 0 || end == 0 || end > controlJournalMaxEntry {
			return out, ErrChanged
		}
		line := tail[:end+1]
		tail = tail[end+1:]
		var value controlJournalLine
		if err := decodeControlFields(line, &value, "sequence", "previous_sha256", "payload"); err != nil || value.Sequence != uint64(len(out.Entries))+1 || value.PreviousSHA256 != previous || !json.Valid(value.Payload) {
			return out, errors.Join(ErrChanged, err)
		}
		sha := contentDigest(line)
		out.Entries = append(out.Entries, ControlJournalEntry{value.Sequence, value.PreviousSHA256, sha, append(json.RawMessage(nil), value.Payload...)})
		previous = sha
	}
	out.SHA256, out.Size = previous, int64(len(raw))
	return out, nil
}

func (j *ControlJournal) Reference() ControlJournalRef {
	if j == nil {
		return ControlJournalRef{}
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.ref
}

func (j *ControlJournal) checkIdentity(ctx context.Context) error {
	if j == nil || j.closed || j.store == nil || j.file == nil || j.anchor == nil || j.parent == nil || j.parentMetadata == nil {
		return ErrChanged
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	j.store.inputLifetime.RLock()
	rootErr := j.store.checkInputRoot()
	j.store.inputLifetime.RUnlock()
	if rootErr != nil {
		return rootErr
	}
	parentPath, _ := splitRelative(j.ref.HeaderProof.Path)
	if parentPath == "" {
		parentPath = "."
	}
	if err := j.parentMetadata.CheckDirectory(ctx, j.store, parentPath); err != nil {
		return err
	}
	security, err := controlJournalParentSecurity(j.parent, j.ref.HeaderProof.ParentID)
	if err != nil || security != j.ref.ParentSecurity {
		return errors.Join(ErrChanged, err)
	}
	id, err := removalDirectoryID(j.parent)
	if err != nil || id != j.ref.HeaderProof.ParentID {
		return errors.Join(ErrChanged, err)
	}
	for _, entry := range []struct {
		name string
		file *os.File
	}{{j.name, j.file}, {j.anchorName, j.anchor}} {
		id, err := selectedInputFileIDAt(j.parent, entry.name, entry.file, true)
		if err != nil || id != j.ref.HeaderProof.FileID {
			return errors.Join(ErrChanged, err)
		}
		info, err := entry.file.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() < j.ref.HeaderSize || info.Size() > j.ref.Limit {
			return errors.Join(ErrChanged, err)
		}
		if err := validateInputPurpose(entry.file, info, InputPrivateState); err != nil {
			return err
		}
		if err := checkSelectedControlJournalMode(entry.file, info); err != nil {
			return err
		}
	}
	j.store.inputLifetime.RLock()
	rootErr = j.store.checkInputRoot()
	j.store.inputLifetime.RUnlock()
	return errors.Join(rootErr, ctx.Err())
}

func (j *ControlJournal) readOriginal() ([]byte, error) {
	info, err := j.file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > j.ref.Limit || info.Size() < j.ref.HeaderSize {
		return nil, ErrChanged
	}
	raw, err := io.ReadAll(io.NewSectionReader(j.file, 0, j.ref.Limit+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, errors.Join(ErrChanged, err)
	}
	return raw, nil
}

func (j *ControlJournal) check(ctx context.Context) error {
	if err := j.checkIdentity(ctx); err != nil {
		return err
	}
	if j.poisoned {
		return errors.New("control journal contains an unsealed tail; preserved")
	}
	raw, err := j.readOriginal()
	if err != nil || !bytes.Equal(raw, j.raw) {
		return errors.Join(ErrChanged, err)
	}
	return j.checkIdentity(ctx)
}
func (j *ControlJournal) Check(ctx context.Context) error {
	if j == nil {
		return ErrChanged
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.check(ctx)
}
func (j *ControlJournal) Read(ctx context.Context) (ControlJournalRead, error) {
	if j == nil {
		return ControlJournalRead{}, ErrChanged
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.check(ctx); err != nil {
		return ControlJournalRead{}, err
	}
	return parseControlJournal(j.raw, j.ref)
}

func (j *ControlJournal) Append(ctx context.Context, payload json.RawMessage) (out ControlJournalOutcome, returned error) {
	if j == nil {
		return out, ErrChanged
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return out, err
	}
	if len(payload) == 0 || len(payload) > controlJournalMaxEntry-256 || !json.Valid(payload) {
		return out, errors.New("invalid bounded control journal event")
	}
	if err := validControlPayload(payload); err != nil {
		return out, err
	}
	if err := j.check(ctx); err != nil {
		return out, err
	}
	sequence := uint64(len(j.parsed.Entries)) + 1
	raw, err := json.Marshal(controlJournalLine{sequence, j.parsed.SHA256, payload})
	if err != nil {
		return out, err
	}
	raw = append(raw, '\n')
	if len(j.parsed.Entries) >= 4096 || int64(len(j.raw)+len(raw)) > j.ref.Limit {
		return out, errors.New("control journal exceeds append budget")
	}
	if _, err := j.file.Seek(0, io.SeekEnd); err != nil {
		return out, err
	}
	n, err := j.file.Write(raw)
	out.Sequence, out.SHA256 = sequence, contentDigest(raw)
	if n != len(raw) || err != nil {
		j.poisoned = true
		out.RecoveryRequired = true
		return out, errors.Join(err, io.ErrShortWrite)
	}
	j.raw = append(j.raw, raw...)
	j.parsed, err = parseControlJournal(j.raw, j.ref)
	out.Appended = true
	out.RecoveryRequired = true
	if err != nil {
		j.poisoned = true
		return out, err
	}
	if err := syncHeldPublication(j.file); err != nil {
		return out, err
	}
	if err := syncDirectory(j.parent); err != nil {
		return out, err
	}
	out.Durable = true
	if err := j.check(ctx); err != nil {
		return out, err
	}
	out.RecoveryRequired = false
	return out, nil
}

func (j *ControlJournal) ConfirmDurable(ctx context.Context) error {
	if j == nil {
		return ErrChanged
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return err
	}
	if err := j.check(ctx); err != nil {
		return err
	}
	if err := syncHeldPublication(j.file); err != nil {
		return err
	}
	if err := syncDirectory(j.parent); err != nil {
		return err
	}
	return j.check(ctx)
}

func (j *ControlJournal) Close() (returned error) {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil
	}
	j.closed = true
	if j.file != nil {
		returned = errors.Join(returned, j.file.Close())
	}
	if j.anchor != nil {
		returned = errors.Join(returned, j.anchor.Close())
	}
	if j.parentMetadata != nil {
		returned = errors.Join(returned, j.parentMetadata.Close())
	}
	if j.parent != nil {
		returned = errors.Join(returned, j.parent.Close())
	}
	return returned
}
