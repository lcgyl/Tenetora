package impact

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/statepublication"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type wire struct {
	Format  string          `json:"format"`
	Body    json.RawMessage `json:"body"`
	SHA256  string          `json:"sha256"`
	EventID string          `json:"event_id"`
}
type event struct {
	Revision  uint64 `json:"revision"`
	SHA256    string `json:"state_sha256"`
	ID        string `json:"preflight_id"`
	Action    string `json:"action"`
	Lifecycle string `json:"lifecycle_status"`
	Recovery  bool   `json:"recovery,omitempty"`
}

func open(root string) (*safeio.Store, error) {
	store, err := safeio.Open(root)
	if err != nil {
		return nil, err
	}
	kind, err := store.EntryKind(".tenetora")
	if err != nil || !kind.IsDir() {
		store.Close()
		return nil, errors.New("project governance is missing or unsafe")
	}
	return store, nil
}
func publicationConfig() statepublication.Config {
	config, _ := statepublication.ConfigForDomain("impact")
	return config
}
func loadedRecord(store *safeio.Store, loaded statepublication.Loaded) (Record, error) {
	value := Record{Root: store.Fingerprint()}
	if !loaded.Present {
		return value, nil
	}
	marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err != nil || stateformat.Validate(marker, store) != nil {
		return value, errors.New("native impact marker is invalid")
	}
	if strictjson.Decode(loaded.Body, &value) != nil || !bytes.Equal(marshal(value), loaded.Body) || value.Revision != loaded.Revision || validate(value, store.Fingerprint()) != nil {
		return value, errors.New("native impact state is invalid")
	}
	return value, nil
}
func load(ctx context.Context, store *safeio.Store) (Record, string, error) {
	loaded, err := statepublication.LoadLocked(ctx, store, publicationConfig(), nil)
	if err != nil {
		return Record{}, "", err
	}
	value, err := loadedRecord(store, loaded)
	digest := ""
	if loaded.Present {
		digest = hash(loaded.Raw)
	}
	return value, digest, err
}
func readState(ctx context.Context, store *safeio.Store) (Record, string, error) {
	loaded, err := statepublication.Read(ctx, store, publicationConfig())
	if err != nil {
		return Record{}, "", err
	}
	value, err := loadedRecord(store, loaded)
	digest := ""
	if loaded.Present {
		digest = hash(loaded.Raw)
	}
	return value, digest, err
}
func beginMutation(ctx context.Context, store *safeio.Store) (func() error, error) {
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return nil, err
	}
	if err = statepublication.Recover(ctx, store, publicationConfig()); err != nil {
		release()
		return nil, err
	}
	return release, nil
}
func loadForMutation(ctx context.Context, store *safeio.Store) (Record, string, error) {
	release, err := beginMutation(ctx, store)
	if err != nil {
		return Record{}, "", err
	}
	defer release()
	return load(ctx, store)
}

func publish(ctx context.Context, store *safeio.Store, value Record, previous string, action string, allowInvalid bool, terminal func() error, beforeJournal func()) error {
	if err := validate(value, store.Fingerprint()); err != nil {
		return err
	}
	body := marshal(value)
	if len(body) > strictjson.MaxBytes-1024 {
		return errors.New("native impact state exceeds byte limit")
	}
	if err := stateformat.Ensure(store); err != nil {
		return err
	}
	prior, err := statepublication.LoadLocked(ctx, store, publicationConfig(), nil)
	if allowInvalid {
		prior, err = statepublication.PrepareReplacement(ctx, store, publicationConfig())
	}
	digest := ""
	if prior.Present {
		digest = hash(prior.Raw)
	}
	if err != nil || digest != previous || prior.Revision+1 != value.Revision {
		return errors.New("impact current changed before publication")
	}
	if beforeJournal != nil {
		beforeJournal()
	}
	_, err = statepublication.Commit(ctx, store, publicationConfig(), prior, "impact-lifecycle", "", func(_ uint64) (statepublication.Draft, error) {
		return statepublication.Draft{Body: body, Metadata: marshal(event{value.Revision, hash(body), value.ID, action, value.Lifecycle, allowInvalid})}, nil
	}, func(_ history.Snapshot) error {
		if terminal != nil {
			return terminal()
		}
		return ctx.Err()
	}, nil)
	return err
}

func recoveryCursor(ctx context.Context, store *safeio.Store) (uint64, string, error) {
	loaded, err := statepublication.PrepareReplacement(ctx, store, publicationConfig())
	if err != nil {
		return 0, "", err
	}
	digest := ""
	if loaded.Present {
		digest = hash(loaded.Raw)
	}
	return loaded.Revision, digest, nil
}

func publicationFailure(err error) Result {
	value := result()
	publication, ok := statepublication.ResultFromError(err)
	if !ok || !publication.Publication.Committed {
		return value
	}
	var actual Record
	if strictjson.Decode(publication.Body, &actual) != nil {
		return value
	}
	value = output(actual)
	value.Status, value.Code = "committed-unconfirmed", "impact-publication-unconfirmed"
	return value
}

func Status(ctx context.Context, root string) (Result, error) {
	store, err := open(root)
	if err != nil {
		return result(), err
	}
	defer store.Close()
	record, _, err := readState(ctx, store)
	if err != nil {
		return fail("impact-state-invalid", "Native impact state is invalid; explicitly inspect or replace it.", "invalid"), nil
	}
	return output(record), ctx.Err()
}
func validClock(now time.Time) error {
	if now.IsZero() {
		return errors.New("impact clock is invalid")
	}
	return nil
}
