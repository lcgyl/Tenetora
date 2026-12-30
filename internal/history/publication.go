package history

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// PreparedIdentity is allocated by the journal under its existing lock. A
// prepare callback may persist its intent, but must not reenter history.
type PreparedIdentity struct {
	Sequence                            uint64
	EventID                             string
	Timestamp                           time.Time
	RootFingerprint, OwnerID, SessionID string
}

// AppendOutcome separates the authoritative event from its derived view and
// from persistence confirmation. Committed alone is insufficient for retiring
// the last decision evidence of another native transaction.
type AppendOutcome struct {
	Event                           Event
	Committed, Durable, ViewUpdated bool
}
type AppendError struct {
	Outcome AppendOutcome
	Cause   error
}

func (e *AppendError) Error() string {
	return "native event committed; journal finalization requires attention: " + e.Cause.Error()
}
func (e *AppendError) Unwrap() error { return e.Cause }
func AppendOutcomeFromError(err error) (AppendOutcome, bool) {
	var value *AppendError
	if errors.As(err, &value) {
		return value.Outcome, true
	}
	return AppendOutcome{}, false
}

func CanonicalMetadata(raw json.RawMessage) (json.RawMessage, error) { return metadata(raw) }
func AppendPreparedChecked(ctx context.Context, store *safeio.Store, owner, session, kind string, prepare func(Snapshot, PreparedIdentity) (json.RawMessage, error)) (Event, error) {
	if prepare == nil {
		return Event{}, errors.New("native prepared append requires an intent callback")
	}
	return appendPrepared(ctx, store, owner, session, kind, nil, nil, MaxRetainedBytes, nil, prepare, false)
}

type segment struct {
	path, sha        string
	minimum, maximum uint64
}

func (j *journal) addSegment(path, sha string, values []record) {
	if len(values) == 0 {
		return
	}
	value := segment{path: path, sha: sha, minimum: values[0].event.Body.Sequence, maximum: values[0].event.Body.Sequence}
	for _, item := range values {
		value.minimum = min(value.minimum, item.event.Body.Sequence)
		value.maximum = max(value.maximum, item.event.Body.Sequence)
	}
	j.segments = append(j.segments, value)
}
func authoritySnapshot(value journal) Snapshot {
	result := snapshot(value)
	result.Events = make([]Event, 0, len(value.records))
	for _, item := range value.records {
		result.Events = append(result.Events, item.event)
	}
	return result
}

// ReadRetainedAuthority authenticates the original active/archive ledger only.
// It does not repair or ignore a pending original ledger. The derived current
// view is not the authority for native state publication decisions.
func ReadRetainedAuthority(ctx context.Context, store *safeio.Store) (result Snapshot, returned error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	present, err := existing(ctx, store)
	if err != nil {
		return Snapshot{}, err
	}
	if !present {
		return Snapshot{Status: "missing", Events: []Event{}}, nil
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return Snapshot{}, err
	}
	defer func() { returned = errors.Join(returned, release()) }()
	value, err := loadJournal(ctx, store, MaxRetainedBytes, false)
	if err != nil {
		return Snapshot{}, err
	}
	return authoritySnapshot(value), ctx.Err()
}

// ConfirmRetainedEvent confirms persistence of an existing exact event. It
// never appends a second terminal event or infers fsync from readable bytes.
func ConfirmRetainedEvent(ctx context.Context, store *safeio.Store, eventID, eventSHA string) (outcome AppendOutcome, returned error) {
	if !idPattern.MatchString(eventID) || !digestPattern.MatchString(eventSHA) {
		return AppendOutcome{}, errors.New("invalid retained event identity")
	}
	present, err := existing(ctx, store)
	if err != nil {
		return AppendOutcome{}, err
	}
	if !present {
		return AppendOutcome{}, errors.New("retained event ledger missing")
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return AppendOutcome{}, err
	}
	defer func() { returned = errors.Join(returned, release()) }()
	if err := recoverHistoryWrites(ctx, store); err != nil {
		return AppendOutcome{}, err
	}
	value, err := loadJournal(ctx, store, MaxRetainedBytes, false)
	if err != nil {
		return AppendOutcome{}, err
	}
	var selected *record
	for i := range value.records {
		if value.records[i].event.Body.EventID == eventID {
			selected = &value.records[i]
			break
		}
	}
	if selected == nil || selected.event.SHA256 != eventSHA {
		return AppendOutcome{}, errors.New("retained event is absent or differs from the selected event")
	}
	outcome = AppendOutcome{Event: selected.event, Committed: true}
	confirmed := false
	for _, part := range value.segments {
		if selected.event.Body.Sequence < part.minimum || selected.event.Body.Sequence > part.maximum {
			continue
		}
		raw, err := store.ReadFile(part.path, MaxSegmentBytes)
		if err != nil {
			return outcome, err
		}
		if sum(raw) != part.sha {
			return outcome, safeio.ErrChanged
		}
		plain := raw
		if part.path != activePath {
			reader, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				return outcome, ErrInvalid
			}
			plain, err = io.ReadAll(io.LimitReader(reader, MaxSegmentBytes+1))
			closeErr := reader.Close()
			if err != nil || closeErr != nil || len(plain) > MaxSegmentBytes {
				return outcome, ErrInvalid
			}
		}
		rows, err := parseLines(ctx, plain, store.Fingerprint())
		if err != nil {
			return outcome, err
		}
		contains := false
		for _, row := range rows {
			if row.event.Body.EventID == eventID {
				if !bytes.Equal(row.raw, selected.raw) {
					return outcome, ErrInvalid
				}
				contains = true
			}
		}
		if !contains {
			continue
		}
		if err := store.ConfirmFileDurable(ctx, part.path, part.sha, MaxSegmentBytes); err != nil {
			return outcome, err
		}
		confirmed = true
	}
	if !confirmed {
		return outcome, errors.New("retained event has no authenticated physical segment")
	}
	if err := ctx.Err(); err != nil {
		return outcome, err
	}
	outcome.Durable = true
	if view, err := store.ReadFile(viewPath, MaxSegmentBytes); err == nil {
		outcome.ViewUpdated = matchesSerialized(view, current(value.records))
	}
	return outcome, nil
}

// RecoverKnownView is an explicit mutating path for a missing or authenticated
// valid-subset view. Malformed, redirected, public-mode or unretained foreign
// content is preserved for an explicit repair decision. Selection is bound to
// the original inode and exact bytes, including a late same-byte replacement.
func RecoverKnownView(ctx context.Context, store *safeio.Store) (Snapshot, error) {
	return recoverKnownView(ctx, store, nil)
}
func recoverKnownView(ctx context.Context, store *safeio.Store, beforeWrite func() error) (result Snapshot, returned error) {
	present, err := existing(ctx, store)
	if err != nil {
		return Snapshot{}, err
	}
	if !present {
		return Snapshot{Status: "missing", Events: []Event{}}, nil
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return Snapshot{}, err
	}
	defer func() { returned = errors.Join(returned, release()) }()
	if err := recoverHistoryWrites(ctx, store); err != nil {
		return Snapshot{}, err
	}
	previous, selected, err := store.SelectInput(ctx, viewPath, MaxSegmentBytes, safeio.InputPrivateState)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Snapshot{}, err
	}
	if selected != nil {
		defer func() { returned = errors.Join(returned, selected.Close()) }()
	}
	value, err := loadJournal(ctx, store, MaxRetainedBytes, true)
	if err != nil {
		return Snapshot{}, err
	}
	result = authoritySnapshot(value)
	if value.viewErr == nil {
		return result, ctx.Err()
	}
	if !value.viewRepairable {
		return result, errors.New("malformed or foreign current view preserved; explicit repair required")
	}
	if beforeWrite != nil {
		if err := beforeWrite(); err != nil {
			return result, err
		}
	}
	raw := serialize(current(value.records))
	if selected == nil {
		if value.viewSHA != "" {
			return result, safeio.ErrChanged
		}
		err = store.PublishNewContext(ctx, viewPath, raw)
	} else {
		if sum(previous) != value.viewSHA {
			return result, safeio.ErrChanged
		}
		err = store.ReplaceInput(ctx, viewPath, value.viewSHA, 0600, selected, raw, 0600, MaxSegmentBytes)
	}
	if err != nil {
		return result, err
	}
	return result, ctx.Err()
}
