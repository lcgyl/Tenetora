// Package history stores the new Go journal. Python history is never loaded
// as execution authority. Retained raw events remain immutable; the current
// view is explicitly derived and can be rebuilt without rewriting history.
package history

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const (
	Directory         = ".tenetora/state/go-v1/history"
	activePath        = Directory + "/active.jsonl"
	viewPath          = Directory + "/current.jsonl"
	lockPath          = Directory + "/.history.lock"
	Format            = "tenetora-go-event-v1"
	MaxEventBytes     = 16 * 1024
	MaxSegmentBytes   = 64 * 1024 * 1024
	MaxRetainedBytes  = 256 * 1024 * 1024
	MaxRetainedEvents = 1_000_000
	CurrentEvents     = 500
	CompactAt         = 2000
)

var (
	ErrInvalid       = errors.New("Go history is invalid or conflicting; preserve it and inspect the reported boundary")
	ErrView          = errors.New("Go history current view is missing or inconsistent; explicitly rebuild the derived view")
	ErrMissing       = errors.New("Go history is missing")
	identity         = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:@+/-]{3,127}$`)
	kindPattern      = lazypattern.New(`^[a-z][a-z0-9-]{0,79}$`)
	idPattern        = lazypattern.New(`^evtg-[0-9a-f]{32}$`)
	digestPattern    = lazypattern.New(`^[0-9a-f]{64}$`)
	archivePattern   = lazypattern.New(`^[0-9a-f]{64}\.jsonl\.gz$`)
	temporaryPattern = lazypattern.New(`^\.tenetora-write-[0-9a-f]{32}$`)
	posixHome        = lazypattern.New(`(^|[^A-Za-z0-9_.-])/(Users|home)/[^/\\\s]+`)
	windowsHome      = lazypattern.New(`(?i)(^|[^A-Za-z0-9_.-])[A-Z]:\\Users\\[^\\\s]+`)
)

type Body struct {
	Sequence        uint64          `json:"sequence"`
	EventID         string          `json:"event_id"`
	RootFingerprint string          `json:"root_fingerprint"`
	OwnerID         string          `json:"owner_id"`
	SessionID       string          `json:"session_id"`
	Kind            string          `json:"kind"`
	Timestamp       time.Time       `json:"timestamp"`
	Data            json.RawMessage `json:"data"`
}

type Event struct {
	Format string `json:"format"`
	Body   Body   `json:"body"`
	SHA256 string `json:"sha256"`
}

type record struct {
	event Event
	raw   []byte
}

type Snapshot struct {
	Status       string  `json:"status"`
	Events       []Event `json:"events"`
	Retained     int     `json:"retained_events"`
	LastSequence uint64  `json:"last_sequence"`
	Archives     int     `json:"archives"`
}

type journal struct {
	records        []record
	active         []record
	activeRaw      []byte
	archives       int
	retainedBytes  int
	viewErr        error
	activeSHA      string // Exact bytes observed by load; empty means genuinely absent.
	viewSHA        string
	viewRepairable bool
	segments       []segment
}

type journalReader interface {
	Fingerprint() string
	ReadDir(path string) ([]fs.DirEntry, error)
	ReadFile(path string, limit int64) ([]byte, error)
}

func sum(raw []byte) string {
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func redact(value any) any {
	switch value := value.(type) {
	case string:
		value = posixHome.ReplaceAllString(value, "${1}<HOME>")
		return windowsHome.ReplaceAllString(value, "${1}<HOME>")
	case map[string]any:
		for key, child := range value {
			lower := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
			// Native context observations carry a numeric token estimate and a
			// fixed, non-secret basis. Preserve those typed contract fields so
			// history redaction does not turn valid observations into strings.
			if lower == "estimated_tokens" {
				switch child.(type) {
				case json.Number, float64, float32, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
					value[key] = child
					continue
				}
			}
			if basis, ok := child.(string); ok && lower == "token_estimate_basis" && basis == "heuristic_chars_div_4" {
				value[key] = basis
				continue
			}
			if strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.Contains(lower, "token") ||
				strings.Contains(lower, "api_key") || lower == "authorization" || lower == "prompt" || lower == "command" || lower == "argv" {
				value[key] = "<REDACTED>"
			} else {
				value[key] = redact(child)
			}
		}
		return value
	case []any:
		for i, child := range value {
			value[i] = redact(child)
		}
		return value
	default:
		return value
	}
}

// Metadata is a small programmatic object, not a user receipt or free-form log.
// Callers must select non-secret facts. Redaction is an additional safeguard,
// not a guarantee that arbitrary private text can safely be stored.
func metadata(raw []byte) (json.RawMessage, error) {
	var value map[string]any
	if len(raw) > MaxEventBytes/2 {
		return nil, errors.New("history metadata exceeds bound")
	}
	if err := strictjson.Decode(raw, &value); err != nil || value == nil {
		return nil, errors.New("history metadata must be a strict JSON object")
	}
	return json.Marshal(redact(value))
}

func encode(body Body) (record, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return record{}, err
	}
	value := Event{Format: Format, Body: body, SHA256: sum(raw)}
	sealed, err := json.Marshal(value)
	if err != nil || len(sealed) > MaxEventBytes {
		return record{}, errors.New("history event exceeds bound")
	}
	return record{event: value, raw: sealed}, nil
}

var eventFields = strictjson.ObjectFields{
	"format": nil,
	"body": {
		"sequence": nil, "event_id": nil, "root_fingerprint": nil, "owner_id": nil,
		"session_id": nil, "kind": nil, "timestamp": nil, "data": nil,
	},
	"sha256": nil,
}

type eventBodyInput struct {
	body Body
	sha  string
}

func (in *eventBodyInput) UnmarshalJSON(raw []byte) error {
	in.sha = sum(raw)
	return json.Unmarshal(raw, &in.body)
}

func decode(raw []byte, root string) (record, error) {
	var validator strictjson.ObjectValidator
	return decodeChecked(raw, root, &validator)
}

func decodeChecked(raw []byte, root string, validator *strictjson.ObjectValidator) (record, error) {
	if len(raw) > MaxEventBytes {
		return record{}, ErrInvalid
	}
	var header struct {
		Format string         `json:"format"`
		Body   eventBodyInput `json:"body"`
		SHA256 string         `json:"sha256"`
	}
	if err := validator.Check(raw, eventFields); err != nil {
		return record{}, ErrInvalid
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return record{}, ErrInvalid
	}
	sha := header.SHA256
	if header.Format != Format || !digestPattern.MatchString(sha) || header.Body.sha != sha {
		return record{}, ErrInvalid
	}
	body := header.Body.body
	if body.Sequence == 0 || body.Sequence > MaxRetainedEvents || !idPattern.MatchString(body.EventID) || body.RootFingerprint != root ||
		!identity.MatchString(body.OwnerID) || (body.SessionID != "" && !identity.MatchString(body.SessionID)) || !kindPattern.MatchString(body.Kind) || body.Timestamp.IsZero() {
		return record{}, ErrInvalid
	}
	if !bytes.HasPrefix(bytes.TrimSpace(body.Data), []byte("{")) {
		return record{}, ErrInvalid
	}
	return record{event: Event{Format: Format, Body: body, SHA256: sha}, raw: raw}, nil
}

func lines(raw []byte, root string) ([]record, error) {
	return parseLines(context.Background(), raw, root)
}

func parseLines(ctx context.Context, raw []byte, root string) ([]record, error) {
	if len(raw) == 0 {
		return []record{}, nil
	}
	if raw[len(raw)-1] != '\n' {
		return nil, ErrInvalid
	}
	count := bytes.Count(raw, []byte{'\n'})
	if count > MaxRetainedEvents {
		return nil, ErrInvalid
	}
	// The caller owns this segment buffer. Retain its original line bytes
	// for comparisons and publication without cloning every record.
	result := make([]record, 0, count)
	var validator strictjson.ObjectValidator
	for line := range bytes.SplitSeq(raw[:len(raw)-1], []byte{'\n'}) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		value, err := decodeChecked(line, root, &validator)
		if err != nil {
			return nil, err
		}
		result = append(result, value)
	}
	return result, nil
}

func serialize(records []record) []byte {
	if len(records) == 0 {
		return nil
	}
	size := 0
	for _, value := range records {
		size += len(value.raw) + 1
	}
	result := make([]byte, 0, size)
	for _, value := range records {
		result = append(result, value.raw...)
		result = append(result, '\n')
	}
	return result
}

func matchesSerialized(raw []byte, records []record) bool {
	for _, value := range records {
		n := len(value.raw)
		if len(raw) <= n || raw[n] != '\n' || !bytes.Equal(raw[:n], value.raw) {
			return false
		}
		raw = raw[n+1:]
	}
	return len(raw) == 0
}

func current(records []record) []record {
	if len(records) > CurrentEvents {
		return records[len(records)-CurrentEvents:]
	}
	return records
}

// load is called under the same OS lock for readers and writers. Every retained
// raw record is checked before deduplication or bounded-view projection.
func load(ctx context.Context, store *safeio.Store) (journal, error) {
	return loadWithLimit(ctx, store, MaxRetainedBytes)
}

func loadWithLimit(ctx context.Context, store *safeio.Store, byteLimit int) (journal, error) {
	return loadJournal(ctx, store, byteLimit, true)
}

func loadJournal(ctx context.Context, store journalReader, byteLimit int, inspectView bool) (journal, error) {
	result := journal{}
	totalBytes := 0
	entries, err := store.ReadDir(Directory + "/archive")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return result, err
	}
	if len(entries) > 10000 {
		return result, ErrInvalid
	}
	all := []record{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if temporaryPattern.MatchString(entry.Name()) && entry.Type().IsRegular() {
			continue
		}
		if !archivePattern.MatchString(entry.Name()) || !entry.Type().IsRegular() {
			return result, ErrInvalid
		}
		raw, err := store.ReadFile(Directory+"/archive/"+entry.Name(), MaxSegmentBytes)
		if err != nil {
			return result, err
		}
		reader, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return result, ErrInvalid
		}
		plain, readErr := io.ReadAll(io.LimitReader(reader, MaxSegmentBytes+1))
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil || len(plain) > MaxSegmentBytes || sum(plain) != strings.TrimSuffix(entry.Name(), ".jsonl.gz") {
			return result, ErrInvalid
		}
		totalBytes += len(plain)
		// One active segment may overlap its durable archive after a crash.
		// Bound physical reads separately from unique retained authority.
		if totalBytes > byteLimit+MaxSegmentBytes {
			return result, errors.New("retained Go history exceeds the supported byte bound; existing data preserved")
		}
		values, err := parseLines(ctx, plain, store.Fingerprint())
		if err != nil {
			return result, err
		}
		result.addSegment(Directory+"/archive/"+entry.Name(), sum(raw), values)
		all = append(all, values...)
		if len(all) > MaxRetainedEvents*2 {
			return result, ErrInvalid
		}
		result.archives++
	}
	active, err := store.ReadFile(activePath, MaxSegmentBytes)
	if err == nil {
		result.activeSHA = sum(active)
	}
	if errors.Is(err, fs.ErrNotExist) {
		if result.archives != 0 {
			return result, ErrInvalid
		}
		active = nil
	} else if err != nil {
		return result, err
	}
	if totalBytes+len(active) > byteLimit+MaxSegmentBytes {
		return result, errors.New("retained Go history exceeds the supported byte bound; existing data preserved")
	}
	result.activeRaw = active
	result.active, err = parseLines(ctx, active, store.Fingerprint())
	if err != nil {
		return result, err
	}
	if result.activeSHA != "" {
		result.addSegment(activePath, result.activeSHA, result.active)
	}
	if len(all) == 0 && activeSequenceOrdered(result.active) {
		// Already ordered with no possible byte-identical duplicates.
		all = result.active
	} else {
		all = append(all, result.active...)
	}
	indexByID := make(map[string]int, min(len(all), MaxRetainedEvents))
	unique := all[:0]
	for _, value := range all {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		id := value.event.Body.EventID
		if index, exists := indexByID[id]; exists {
			if !bytes.Equal(unique[index].raw, value.raw) {
				return result, ErrInvalid
			}
			continue
		}
		result.retainedBytes += len(value.raw) + 1
		if result.retainedBytes > byteLimit {
			return result, errors.New("retained Go history exceeds the supported byte bound; existing data preserved")
		}
		indexByID[id] = len(unique)
		unique = append(unique, value)
	}
	if len(unique) > MaxRetainedEvents {
		return result, ErrInvalid
	}
	// The active segment has its own slice for compaction. Reuse only the
	// combined slice and drop references to the discarded overlapping records.
	clear(all[len(unique):])
	result.records = unique
	sort.Slice(result.records, func(i, j int) bool {
		return result.records[i].event.Body.Sequence < result.records[j].event.Body.Sequence
	})
	for i, value := range result.records {
		if value.event.Body.Sequence != uint64(i+1) {
			return result, ErrInvalid
		}
	}
	if !inspectView {
		return result, nil
	}
	view, err := store.ReadFile(viewPath, MaxSegmentBytes)
	if err == nil {
		result.viewSHA = sum(view)
	}
	if errors.Is(err, safeio.ErrFixedPending) || errors.Is(err, safeio.ErrFixedConflict) || errors.Is(err, safeio.ErrFixedBusy) {
		return result, err
	}
	if errors.Is(err, fs.ErrNotExist) && len(result.records) == 0 {
		return result, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		result.viewRepairable = true
	}
	if err != nil || !matchesSerialized(view, current(result.records)) {
		// A valid view containing records absent from authority may indicate
		// lost/truncated history. Rebuild must not erase that evidence. Missing,
		// malformed or stale subset views remain explicitly repairable.
		if err == nil {
			if viewed, parseErr := lines(view, store.Fingerprint()); parseErr == nil {
				for _, item := range viewed {
					// Retained records are already validated in contiguous sequence order.
					sequence := item.event.Body.Sequence
					if sequence > uint64(len(result.records)) || !bytes.Equal(result.records[sequence-1].raw, item.raw) {
						return result, ErrInvalid
					}
				}
				result.viewRepairable = true
			}
		}
		result.viewErr = ErrView
	}
	return result, nil
}

func activeSequenceOrdered(values []record) bool {
	for index, value := range values {
		if value.event.Body.Sequence != uint64(index+1) {
			return false
		}
	}
	return true
}

func snapshot(value journal) Snapshot {
	recent := current(value.records)
	result := Snapshot{Status: "ok", Retained: len(value.records), Archives: value.archives, Events: make([]Event, 0, len(recent))}
	for _, event := range recent {
		result.Events = append(result.Events, event.event)
	}
	if len(value.records) != 0 {
		result.LastSequence = value.records[len(value.records)-1].event.Body.Sequence
	}
	return result
}

func existing(ctx context.Context, store *safeio.Store) (bool, error) {
	mode, err := store.EntryKind(Directory)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !mode.IsDir() {
		return false, ErrInvalid
	}
	lock, err := store.EntryKind(lockPath)
	if err == nil && lock.IsRegular() {
		return true, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return false, ErrInvalid
	}

	// The first writer creates the directory before publishing the lock.
	// Only an empty directory can be observed as uninitialized.
	entries, listErr := store.ReadDirBounded(ctx, Directory, 1)
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if listErr == nil && len(entries) == 0 {
		return false, nil
	}
	// If a writer populated the directory while we inspected it, the read
	// must take the newly published lock before inspecting the journal.
	lock, err = store.EntryKind(lockPath)
	if err == nil && lock.IsRegular() {
		return true, nil
	}
	return false, errors.Join(ErrInvalid, listErr)
}

func Read(ctx context.Context, store *safeio.Store) (Snapshot, error) {
	return read(ctx, store, false, nil)
}

// ReadRetained exposes all validated retained records to obligation readers;
// the telemetry window is never the lifetime of an execution obligation.
func ReadRetained(ctx context.Context, store *safeio.Store) (Snapshot, error) {
	return read(ctx, store, true, nil)
}

// WithRetained holds the existing journal lock through a bounded external
// commit. The callback must not call public history or verification readers
// which would reacquire this lock. It may only consume the supplied snapshot.
func WithRetained(ctx context.Context, store *safeio.Store, commit func(Snapshot) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if ok, err := existing(ctx, store); err != nil {
		return err
	} else if !ok {
		return errors.New("completion candidate journal is missing")
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return err
	}
	defer release()
	value, err := load(ctx, store)
	if err != nil {
		return err
	}
	if value.viewErr != nil {
		return value.viewErr
	}
	view := snapshot(value)
	view.Events = make([]Event, 0, len(value.records))
	for _, entry := range value.records {
		view.Events = append(view.Events, entry.event)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return commit(view)
}

func read(ctx context.Context, store *safeio.Store, retained bool, proof *compactedViewProof) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{Status: "unavailable"}, err
	}
	ok, err := existing(ctx, store)
	if err != nil {
		return Snapshot{Status: "invalid"}, err
	}
	if !ok {
		return Snapshot{Status: "missing", Events: []Event{}}, nil
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return Snapshot{Status: "unavailable"}, err
	}
	defer release()
	if proof != nil && proof.matches(ctx, store) {
		return proof.view, ctx.Err()
	}
	value, err := load(ctx, store)
	if err != nil {
		return Snapshot{Status: "invalid"}, err
	}
	result := snapshot(value)
	if retained {
		result.Events = make([]Event, 0, len(value.records))
		for _, item := range value.records {
			result.Events = append(result.Events, item.event)
		}
	}
	if value.viewErr != nil {
		result.Status = "view-needs-rebuild"
		return result, value.viewErr
	}
	return result, nil
}

func archive(ctx context.Context, store *safeio.Store, records []record) (string, error) {
	return archiveBytes(ctx, store, serialize(records))
}

func archiveBytes(ctx context.Context, store *safeio.Store, plain []byte) (string, error) {
	return archiveWithProof(ctx, store, plain, nil)
}

func archiveWithProof(ctx context.Context, store *safeio.Store, plain []byte, proof *archivePublication) (string, error) {
	name := Directory + "/archive/" + sum(plain) + ".jsonl.gz"
	previous, err := store.ReadFile(name, MaxSegmentBytes)
	if err == nil {
		reader, err := gzip.NewReader(bytes.NewReader(previous))
		if err != nil {
			return "", ErrInvalid
		}
		content, err := io.ReadAll(io.LimitReader(reader, MaxSegmentBytes+1))
		reader.Close()
		if err != nil || !bytes.Equal(content, plain) {
			return "", ErrInvalid
		}
		sumBefore := sum(previous)
		if err := store.ConfirmFileDurable(ctx, name, sumBefore, MaxSegmentBytes); err != nil {
			return name, err
		}
		if proof != nil {
			proof.path, proof.sha = name, sumBefore
		}
		return name, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	var compressed bytes.Buffer
	writer, err := gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
	if err != nil {
		return "", err
	}
	if _, err := writer.Write(plain); err != nil {
		return "", err
	}
	if err := writer.Close(); err != nil {
		return "", err
	}
	if err := store.PublishNew(name, compressed.Bytes()); err != nil {
		return name, err
	}
	if proof != nil {
		proof.path, proof.sha = name, sum(compressed.Bytes())
	}
	return name, nil
}

func recoverHistoryWrites(ctx context.Context, store *safeio.Store) error {
	for _, path := range []string{activePath, viewPath} {
		if _, err := store.RecoverFixed(ctx, path); err != nil {
			return err
		}
	}
	return nil
}

func writeLoadedHistory(ctx context.Context, store *safeio.Store, path, previousSHA string, raw []byte) error {
	if previousSHA == "" {
		return store.PublishNewContext(ctx, path, raw)
	}
	return store.ReplaceExistingIfDigest(ctx, path, previousSHA, raw, MaxSegmentBytes)
}

func Append(ctx context.Context, store *safeio.Store, owner, session, kind string, data json.RawMessage) (Event, error) {
	return appendEvent(ctx, store, owner, session, kind, data, nil)
}

func appendEvent(ctx context.Context, store *safeio.Store, owner, session, kind string, data json.RawMessage, afterArchive func() error) (Event, error) {
	return appendWithLimit(ctx, store, owner, session, kind, data, afterArchive, MaxRetainedBytes)
}

func appendWithLimit(ctx context.Context, store *safeio.Store, owner, session, kind string, data json.RawMessage, afterArchive func() error, byteLimit int) (Event, error) {
	return appendChecked(ctx, store, owner, session, kind, data, afterArchive, byteLimit, nil)
}

// AppendChecked validates the retained pre-append snapshot under the same
// journal lock as publication. The callback must not reacquire history locks.
// It is used to append an advisory observation without crossing an earlier
// verification fence or mistaking a new failure for the checked history.
func AppendChecked(ctx context.Context, store *safeio.Store, owner, session, kind string, data json.RawMessage, validate func(Snapshot) error) (Event, error) {
	return appendChecked(ctx, store, owner, session, kind, data, nil, MaxRetainedBytes, validate)
}

// AppendExistingChecked validates and appends against one retained history
// snapshot. Observations must neither initialize history nor recover an
// interrupted publication before inspecting it.
func AppendExistingChecked(ctx context.Context, store *safeio.Store, owner, session, kind string, data json.RawMessage, validate func(Snapshot) error) (Event, error) {
	return appendPrepared(ctx, store, owner, session, kind, data, nil, MaxRetainedBytes, validate, nil, true)
}

func appendChecked(ctx context.Context, store *safeio.Store, owner, session, kind string, data json.RawMessage, afterArchive func() error, byteLimit int, validate func(Snapshot) error) (Event, error) {
	return appendPrepared(ctx, store, owner, session, kind, data, afterArchive, byteLimit, validate, nil, false)
}

func appendPrepared(ctx context.Context, store *safeio.Store, owner, session, kind string, data json.RawMessage, afterArchive func() error, byteLimit int, validate func(Snapshot) error, prepare func(Snapshot, PreparedIdentity) (json.RawMessage, error), existingOnly bool) (result Event, returned error) {
	if !identity.MatchString(owner) || (session != "" && !identity.MatchString(session)) || !kindPattern.MatchString(kind) {
		return Event{}, errors.New("invalid history event identity or kind")
	}
	var clean json.RawMessage
	var err error
	if prepare == nil {
		clean, err = metadata(data)
		if err != nil {
			return Event{}, err
		}
	}
	lock := store.Lock
	if existingOnly {
		if present, err := existing(ctx, store); err != nil {
			return Event{}, err
		} else if !present {
			return Event{}, ErrMissing
		}
		lock = store.LockExisting
	}
	release, err := lock(ctx, lockPath)
	if err != nil {
		return Event{}, err
	}
	defer func() {
		if releaseErr := release(); releaseErr != nil {
			if result.Body.EventID != "" {
				outcome, ok := AppendOutcomeFromError(returned)
				if !ok {
					outcome = AppendOutcome{Event: result, Committed: true, Durable: true, ViewUpdated: returned == nil}
				}
				returned = &AppendError{Outcome: outcome, Cause: errors.Join(returned, releaseErr)}
			} else {
				returned = errors.Join(returned, releaseErr)
			}
		}
	}()
	if !existingOnly {
		if err := recoverHistoryWrites(ctx, store); err != nil {
			return Event{}, err
		}
	}
	value, err := loadWithLimit(ctx, store, byteLimit)
	if err != nil {
		return Event{}, err
	}
	if value.viewErr != nil {
		return Event{}, value.viewErr
	}
	var retained Snapshot
	if validate != nil || prepare != nil {
		retained = snapshot(value)
		retained.Events = make([]Event, 0, len(value.records))
		for _, item := range value.records {
			retained.Events = append(retained.Events, item.event)
		}
		if validate != nil {
			if err := validate(retained); err != nil {
				return Event{}, err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return Event{}, err
	}
	if len(value.records) >= MaxRetainedEvents {
		return Event{}, errors.New("retained history exceeds supported bound; existing history preserved")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Event{}, err
	}
	identity := PreparedIdentity{Sequence: uint64(len(value.records) + 1), EventID: "evtg-" + hex.EncodeToString(nonce[:]), RootFingerprint: store.Fingerprint(), OwnerID: owner, SessionID: session, Timestamp: time.Now().UTC()}
	if prepare != nil {
		prepared, err := prepare(retained, identity)
		if err != nil {
			return Event{}, err
		}
		clean, err = metadata(prepared)
		if err != nil {
			return Event{}, err
		}
	}
	event, err := encode(Body{Sequence: identity.Sequence, EventID: identity.EventID,
		RootFingerprint: identity.RootFingerprint, OwnerID: owner, SessionID: session, Kind: kind, Timestamp: identity.Timestamp, Data: clean})
	if err != nil {
		return Event{}, err
	}
	if value.retainedBytes+len(event.raw)+1 > byteLimit {
		return Event{}, errors.New("new event would exceed retained Go history byte bound; existing data preserved")
	}
	if len(value.active) >= CompactAt {
		if _, err := archiveBytes(ctx, store, value.activeRaw); err != nil {
			return Event{}, err
		}
		if afterArchive != nil {
			if err := afterArchive(); err != nil {
				return Event{}, err
			}
		}
		value.active = nil
		// Archive is durable before replacing active; a crash leaves identical
		// duplicates that are validated and deduplicated on the next read.
	}
	active := append(value.active, event)
	if err := ctx.Err(); err != nil {
		return Event{}, err
	}
	value.records = append(value.records, event)
	var viewUpdated bool
	var activeErr, viewErr error
	if value.activeSHA != "" && value.viewSHA != "" {
		viewUpdated, activeErr, viewErr = store.ReplaceExistingPairIfDigest(ctx,
			safeio.DigestReplacement{Path: activePath, SHA256: value.activeSHA, Content: serialize(active)},
			safeio.DigestReplacement{Path: viewPath, SHA256: value.viewSHA, Content: serialize(current(value.records))},
			MaxSegmentBytes)
	} else {
		activeErr = writeLoadedHistory(ctx, store, activePath, value.activeSHA, serialize(active))
		if activeErr == nil {
			viewErr = writeLoadedHistory(ctx, store, viewPath, value.viewSHA, serialize(current(value.records)))
		}
	}
	if activeErr != nil {
		if outcome, ok := safeio.FixedOutcomeFromError(activeErr); ok && outcome.Committed {
			return event.event, &AppendError{Outcome: AppendOutcome{Committed: true, Durable: outcome.Durable, ViewUpdated: viewUpdated, Event: event.event}, Cause: errors.Join(activeErr, viewErr)}
		}
		return Event{}, activeErr
	}
	if viewErr != nil {
		return event.event, &AppendError{Outcome: AppendOutcome{Committed: true, Durable: true, Event: event.event}, Cause: fmt.Errorf("event committed; derived view requires rebuild: %w", viewErr)}
	}
	return event.event, nil
}

// RebuildView repairs only the non-authoritative current view after validating
// all raw retained events. It never edits/truncates corrupt authority or imports
// Python history, and does not elevate an event to a completion proof.
func RebuildView(ctx context.Context, store *safeio.Store) (Snapshot, error) {
	ok, err := existing(ctx, store)
	if err != nil {
		return Snapshot{}, err
	}
	if !ok {
		return Snapshot{}, errors.New("no Go history to rebuild")
	}
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return Snapshot{}, err
	}
	defer release()
	if err := recoverHistoryWrites(ctx, store); err != nil {
		return Snapshot{}, err
	}
	value, err := load(ctx, store)
	if err != nil {
		return Snapshot{}, err
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if err := writeLoadedHistory(ctx, store, viewPath, value.viewSHA, serialize(current(value.records))); err != nil {
		if outcome, ok := safeio.FixedOutcomeFromError(err); ok && outcome.Committed {
			return snapshot(value), err
		}
		return Snapshot{}, err
	}
	return snapshot(value), nil
}
