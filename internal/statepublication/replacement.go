package statepublication

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func backupPath(c Config, sha string) string {
	return path.Dir(c.Target) + "/recovery/" + sha + ".json"
}

// PrepareReplacement is restricted to the existing explicit impact --replace
// repair. It binds actual corrupt bytes separately from the genuine retained
// authority floor, backs up those bytes, and never adopts their old body.
// The caller owns the impact domain lock and explicitly chose replacement.
func PrepareReplacement(ctx context.Context, store *safeio.Store, c Config) (Loaded, error) {
	if c.Domain != "impact" || c.validate() != nil {
		return Loaded{}, ErrConflict
	}
	snapshot, err := history.ReadRetainedAuthority(ctx, store)
	if err != nil {
		return Loaded{}, err
	}
	loaded, err := replacementInput(ctx, store, c, snapshot, false)
	if err != nil {
		return loaded, err
	}
	if loaded.Present {
		prior, err := privateRecord(ctx, store, loaded.BackupPath, strictjson.MaxBytes)
		if errors.Is(err, fs.ErrNotExist) {
			if err := store.PublishNewContext(ctx, loaded.BackupPath, loaded.Raw); err != nil {
				return loaded, err
			}
		} else if err != nil || !bytes.Equal(prior, loaded.Raw) {
			return loaded, ErrConflict
		}
		if err := store.ConfirmFileDurable(ctx, loaded.BackupPath, hash(loaded.Raw), strictjson.MaxBytes); err != nil {
			return loaded, err
		}
	}
	return replacementInput(ctx, store, c, snapshot, true)
}

func replacementInput(ctx context.Context, store *safeio.Store, c Config, snapshot history.Snapshot, requireBackup bool) (Loaded, error) {
	loaded := Loaded{Journal: snapshot, Recovery: true}
	if c.Domain != "impact" {
		return loaded, ErrConflict
	}
	if _, _, active, err := readIntent(ctx, store, c); err != nil || active {
		return loaded, errors.Join(err, ErrPending)
	}
	f, err := inspectFactsContext(ctx, snapshot, store.Fingerprint(), c)
	if err != nil || f.floor == 0 {
		return loaded, errors.Join(err, ErrConflict)
	}
	for sha := range f.candidates {
		if _, resolved := f.terminals[sha]; !resolved {
			return loaded, ErrConflict
		}
	}
	for _, t := range f.terminals {
		if t.Decision == "committed" && t.Binding.Revision == f.floor {
			loaded.AuthoritySHA = t.WireSHA
		}
	}
	loaded.Revision = f.floor
	raw, err := store.ReadFile(c.Target, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return loaded, nil
	}
	if err != nil {
		return loaded, err
	}
	loaded.Present, loaded.Raw = true, raw
	loaded.BackupPath = backupPath(c, hash(raw))
	if requireBackup {
		backup, err := privateRecord(ctx, store, loaded.BackupPath, strictjson.MaxBytes)
		if err != nil || !bytes.Equal(backup, raw) {
			return loaded, ErrConflict
		}
	}
	return loaded, nil
}
