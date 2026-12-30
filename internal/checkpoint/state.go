// Package checkpoint owns the Go project checkpoint and detached rollback states.
package checkpoint

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const (
	Directory      = stateformat.Directory + "/checkpoints"
	planDirectory  = stateformat.Directory + "/rollback-plans"
	refPrefix      = "refs/tenetora/checkpoints/"
	lockPath       = Directory + "/.checkpoint.lock"
	recordFormat   = "tenetora-go-project-checkpoint-v1"
	planFormat     = "tenetora-go-project-rollback-v1"
	recordLimit    = 16 * 1024
	DefaultTTLDays = 30
)

var (
	checkpointID    = lazypattern.New(`^cp-[0-9a-f]{32}$`)
	planID          = lazypattern.New(`^rb-[0-9a-f]{32}$`)
	oidPattern      = lazypattern.New(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	digestPattern   = lazypattern.New(`^[0-9a-f]{64}$`)
	identityPattern = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:-]{3,127}$`)
	textPattern     = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:@+/-]{0,127}$`)
)

type Identity struct {
	Owner      string `json:"owner_id"`
	Session    string `json:"session_id"`
	Continuity string `json:"conversation_continuity_id"`
	Goal       string `json:"goal_fingerprint"`
	Attempt    string `json:"execution_attempt_id"`
	Provider   string `json:"provider"`
	Model      string `json:"model"`
	Tool       string `json:"tool"`
}

func (i Identity) validate() error {
	for _, field := range []string{i.Owner, i.Session, i.Continuity, i.Attempt} {
		if field != "" && !identityPattern.MatchString(field) {
			return errors.New("checkpoint identity is invalid")
		}
	}
	if i.Goal != "" && !digestPattern.MatchString(i.Goal) {
		return errors.New("goal fingerprint is invalid")
	}
	for _, field := range []string{i.Provider, i.Model, i.Tool} {
		if field != "" && !textPattern.MatchString(field) {
			return errors.New("checkpoint provider, model, or tool is invalid")
		}
	}
	return nil
}

type Record struct {
	ID   string `json:"checkpoint_id"`
	Root string `json:"project_root_fingerprint"`
	Identity
	Head         string    `json:"git_head"`
	Top          string    `json:"git_top_fingerprint"`
	Common       string    `json:"git_common_fingerprint"`
	Branch       string    `json:"git_branch"`
	State        string    `json:"git_state_fingerprint"`
	Scope        string    `json:"scope"`
	ProviderType string    `json:"snapshot_provider"`
	Content      string    `json:"content_digest"`
	Created      time.Time `json:"created_at"`
	Expires      time.Time `json:"expires_at"`
}

type View struct {
	Record
	Status        string `json:"status"`
	Integrity     string `json:"integrity"`
	CurrentHead   string `json:"current_git_head,omitempty"`
	CurrentState  string `json:"current_git_state_fingerprint,omitempty"`
	BaselineMatch *bool  `json:"baseline_match,omitempty"`
	GoalMatch     *bool  `json:"goal_match,omitempty"`
}

type envelope struct {
	Format string          `json:"format"`
	Body   json.RawMessage `json:"body"`
	SHA    string          `json:"sha256"`
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func newID(prefix string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

func encode(format string, value any) ([]byte, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(envelope{Format: format, Body: body, SHA: digest(body)})
	return append(raw, '\n'), err
}

func decode(raw []byte, format string, value any) (string, error) {
	var header envelope
	if err := strictjson.DecodeFields(raw, &header, "format", "body", "sha256"); err != nil ||
		header.Format != format || header.SHA != digest(header.Body) {
		return "", errors.New("checkpoint or rollback state failed its format or integrity check")
	}
	if err := strictjson.Decode(header.Body, value); err != nil {
		return "", errors.New("invalid checkpoint or rollback state")
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(header.Body, canonical) {
		return "", errors.New("checkpoint or rollback state fields are invalid")
	}
	return header.SHA, nil
}

func (r *repository) checkFormat() error {
	raw, err := r.store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		_, stateErr := r.store.EntryKind(stateformat.Directory)
		if errors.Is(stateErr, fs.ErrNotExist) {
			return nil
		}
		return errors.New("Go state format marker is missing or unsafe")
	}
	if err != nil {
		return err
	}
	return stateformat.Validate(raw, r.store)
}

func (r *repository) lock(ctx context.Context) (*safeio.NativeLock, error) {
	if err := stateformat.Ensure(r.store); err != nil {
		return nil, err
	}
	return r.store.LockNative(ctx, lockPath)
}

func recordPath(id string) string   { return Directory + "/" + id + ".json" }
func rollbackPath(id string) string { return planDirectory + "/" + id + ".json" }

func (r *repository) readRecord(id string) (Record, string, error) {
	if !checkpointID.MatchString(id) {
		return Record{}, "", errors.New("checkpoint id is invalid")
	}
	raw, err := r.store.ReadFile(recordPath(id), recordLimit)
	if err != nil {
		return Record{}, "", errors.New("checkpoint record is missing or unsafe")
	}
	var value Record
	sum, err := decode(raw, recordFormat, &value)
	days := value.Expires.Sub(value.Created) / (24 * time.Hour)
	if err != nil || value.ID != id || value.Identity.validate() != nil || value.Scope != "clean-git-ref" ||
		value.ProviderType != "git-object" || !oidPattern.MatchString(value.Head) || value.Content != digest([]byte(value.Head)) ||
		value.State != digest(nil) || !digestPattern.MatchString(value.Root) || !digestPattern.MatchString(value.Top) ||
		!digestPattern.MatchString(value.Common) || value.Created.IsZero() || days < 1 || days > 365 ||
		value.Expires.Sub(value.Created) != time.Duration(days)*24*time.Hour {
		return Record{}, "", errors.New("checkpoint record is corrupt or unsupported")
	}
	if value.Root != r.store.Fingerprint() || value.Top != digest([]byte(r.top)) || value.Common != digest([]byte(r.common)) {
		return Record{}, "", errors.New("checkpoint belongs to another project or repository")
	}
	return value, sum, nil
}

func (r *repository) view(ctx context.Context, value Record) View {
	result := View{Record: value, Status: "available", Integrity: "valid"}
	if !time.Now().Before(value.Expires) {
		result.Status = "expired"
	}
	if !r.refMatches(ctx, value.ID, value.Head) {
		result.Integrity = "ref-missing"
	}
	return result
}

func (r *repository) appendEvent(ctx context.Context, identity Identity, kind, id string, fields map[string]any) error {
	owner := identity.Owner
	if owner == "" {
		owner = "local-checkpoint"
	}
	fields["operation_id"] = id
	eventData, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	alreadyRecorded := errors.New("checkpoint event already recorded")
	_, err = history.AppendChecked(ctx, r.store, owner, identity.Session, kind, eventData, func(snapshot history.Snapshot) error {
		for _, event := range snapshot.Events {
			if event.Body.Kind != kind || event.Body.OwnerID != owner {
				continue
			}
			var data struct {
				ID string `json:"operation_id"`
			}
			if json.Unmarshal(event.Body.Data, &data) == nil && data.ID == id {
				return alreadyRecorded
			}
		}
		return nil
	})
	if errors.Is(err, alreadyRecorded) {
		return nil
	}
	return err
}

func (r *repository) createRecord(ctx context.Context, id string, identity Identity, ttl int, original gitState, lock *safeio.NativeLock) (Record, error) {
	path := recordPath(id)
	_, err := r.store.EntryKind(path)
	var value Record
	if errors.Is(err, fs.ErrNotExist) {
		branch, err := r.command(ctx, r.store.Path(), "symbolic-ref", "--quiet", "--short", "HEAD")
		if err != nil && !isExitOne(err) {
			return Record{}, errors.New("Git branch is unavailable")
		}
		now := time.Now().UTC().Truncate(time.Second)
		value = Record{
			ID: id, Root: r.store.Fingerprint(), Identity: identity, Head: original.Head,
			Top: digest([]byte(r.top)), Common: digest([]byte(r.common)), Branch: gitLine(branch),
			State: original.Digest, Scope: "clean-git-ref", ProviderType: "git-object",
			Content: digest([]byte(original.Head)), Created: now, Expires: now.Add(time.Duration(ttl) * 24 * time.Hour),
		}
		raw, err := encode(recordFormat, value)
		if err != nil {
			return Record{}, err
		}
		// Publish recoverable metadata first. A late failure leaves an inspectable
		// missing ref and never an untracked reference or overwritten metadata.
		if err := r.store.PublishNewContext(ctx, path, raw); err != nil {
			return Record{}, fmt.Errorf("checkpoint metadata could not be recorded: %w", err)
		}
	} else if err != nil {
		return Record{}, err
	} else {
		value, _, err = r.readRecord(id)
		if err != nil || value.Head != original.Head || value.State != original.Digest || value.Identity != identity ||
			!time.Now().Before(value.Expires) {
			return Record{}, errors.New("existing recovery checkpoint is conflicting or expired")
		}
	}
	current, err := r.snapshot(ctx)
	if err != nil || current != original || !current.Clean {
		return Record{}, errors.New("current Git worktree changed before checkpoint publication")
	}
	retained, _, err := r.readRecord(id)
	if err != nil || retained != value {
		return Record{}, errors.New("checkpoint metadata changed before Git ref publication")
	}
	if err := lock.Check(ctx); err != nil {
		return Record{}, err
	}
	if !r.refMatches(ctx, value.ID, value.Head) {
		// The expected all-zero old value makes this creation exclusive.
		if _, err := r.query(ctx, "update-ref", "--no-deref", refPrefix+value.ID, value.Head, strings.Repeat("0", len(value.Head))); err != nil {
			return Record{}, fmt.Errorf("checkpoint %s metadata was recorded but its Git ref could not be created", id)
		}
	}
	if err := r.appendEvent(ctx, identity, "checkpoint-create", id, map[string]any{"checkpoint_id": id, "scope": value.Scope, "snapshot_provider": value.ProviderType}); err != nil {
		return Record{}, fmt.Errorf("checkpoint %s exists but its audit event could not be recorded: %w", id, err)
	}
	return value, nil
}

func Create(ctx context.Context, root string, identity Identity, ttl int) (out View, returned error) {
	if err := identity.validate(); err != nil {
		return View{}, err
	}
	if ttl < 1 || ttl > 365 {
		return View{}, errors.New("ttl days must be between 1 and 365")
	}
	r, err := openRepository(ctx, root)
	if err != nil {
		return View{}, err
	}
	defer func() { returned = errors.Join(returned, r.store.Close()) }()
	initial, err := r.snapshot(ctx)
	if err != nil {
		return View{}, err
	}
	if !initial.Clean {
		return View{}, errors.New("clean-git-ref requires a clean Git worktree; dirty snapshots are unsupported")
	}
	lock, err := r.lock(ctx)
	if err != nil {
		return View{}, err
	}
	defer func() { returned = errors.Join(returned, lock.Close()) }()
	id, err := newID("cp-")
	if err != nil {
		return View{}, err
	}
	value, err := r.createRecord(ctx, id, identity, ttl, initial, lock)
	if err != nil {
		return View{}, err
	}
	return r.view(ctx, value), nil
}

func List(ctx context.Context, root string) (out []View, returned error) {
	r, err := openRepository(ctx, root)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, r.store.Close()) }()
	if err := r.checkFormat(); err != nil {
		return nil, err
	}
	entries, err := r.store.ReadDirBounded(ctx, Directory, 10000)
	if errors.Is(err, fs.ErrNotExist) {
		return []View{}, nil
	}
	if err != nil {
		return nil, err
	}
	rows := []View{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !checkpointID.MatchString(id) {
			continue
		}
		value, _, err := r.readRecord(id)
		if err != nil {
			rows = append(rows, View{Record: Record{ID: id}, Status: "corrupt", Integrity: "invalid"})
			continue
		}
		rows = append(rows, r.view(ctx, value))
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Created.After(rows[j].Created) })
	return rows, ctx.Err()
}

func Inspect(ctx context.Context, root, id string, identity Identity) (out View, returned error) {
	if err := identity.validate(); err != nil {
		return View{}, err
	}
	r, err := openRepository(ctx, root)
	if err != nil {
		return View{}, err
	}
	defer func() { returned = errors.Join(returned, r.store.Close()) }()
	if err := r.checkFormat(); err != nil {
		return View{}, err
	}
	value, _, err := r.readRecord(id)
	if err != nil {
		return View{}, err
	}
	return r.inspect(ctx, value, identity)
}

func (r *repository) inspect(ctx context.Context, value Record, identity Identity) (View, error) {
	if identity.Owner != "" && value.Owner != "" && identity.Owner != value.Owner {
		return View{}, errors.New("checkpoint belongs to another owner")
	}
	row := r.view(ctx, value)
	current, err := r.snapshot(ctx)
	if err != nil {
		return View{}, err
	}
	row.CurrentHead = current.Head
	row.CurrentState = current.Digest
	match := current.Head == value.Head && current.Digest == value.State
	row.BaselineMatch = &match
	if identity.Goal != "" {
		match := value.Goal == identity.Goal
		row.GoalMatch = &match
	}
	return row, nil
}
