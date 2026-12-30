package updatehint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// Success records a release already authenticated by the caller. It accepts
// stable versions only and never opens or creates a machine home itself.
func Success(ctx context.Context, store *safeio.Store, current string, release Release, now time.Time) (Hint, error) {
	if !validVersion(release.Version) || !commitPattern.MatchString(release.Commit) || !digestPattern.MatchString(release.SHA256) {
		return Hint{Status: "invalid"}, ErrInvalid
	}
	return mutate(ctx, store, current, &release, now, nil)
}

// Failure keeps last-good release metadata and updates only the current
// version, attempt time and bounded error code. Invalid data are preserved.
func Failure(ctx context.Context, store *safeio.Store, current string, now time.Time) (Hint, error) {
	return mutate(ctx, store, current, nil, now, nil)
}

type storage struct {
	store *safeio.Store
	dirs  []*safeio.MetadataVersion
	lock  *safeio.NativeLock
}

func (s *storage) close() error {
	var err error
	if s.lock != nil {
		err = s.lock.Close()
	}
	for i := len(s.dirs) - 1; i >= 0; i-- {
		err = errors.Join(err, s.dirs[i].Close())
	}
	return err
}

func (s *storage) check(ctx context.Context) error {
	if err := s.store.CheckDirectoryChain(ctx, s.dirs); err != nil {
		return err
	}
	if s.lock != nil {
		return s.lock.Check(ctx)
	}
	return ctx.Err()
}

func (s *storage) selectDirectories(ctx context.Context, create bool) error {
	for _, path := range []string{".", "state", "state/go-v1"} {
		if err := s.check(ctx); err != nil {
			return err
		}
		// The publication updates entries below these directories (and may
		// create the child directories on the first write). Retain the
		// directory identity and ownership, but allow child-entry metadata
		// changes; a generic SelectMetadata snapshot would treat our own
		// publication as an external governance-resource change.
		version, err := s.store.SelectDirectoryMetadata(ctx, path, safeio.MetadataPrivateOwned)
		if absent(err) && create && path != "." {
			if err = s.store.EnsureDirectory(ctx, path); err != nil {
				return err
			}
			version, err = s.store.SelectDirectoryMetadata(ctx, path, safeio.MetadataPrivateOwned)
		}
		if err != nil {
			return err
		}
		s.dirs = append(s.dirs, version)
		facts, err := version.Facts()
		if err != nil || facts.Kind != "directory" || !facts.OwnerVerified || path != "." && runtime.GOOS != "windows" && facts.Mode.Perm() != 0700 {
			return errors.Join(err, errors.New("update hint state directory is not private"))
		}
	}
	if err := s.check(ctx); err != nil {
		return err
	}
	return nil
}

func (s *storage) acquireLock(ctx context.Context, create bool) error {
	if err := s.check(ctx); err != nil {
		return err
	}
	var err error
	if create {
		s.lock, err = s.store.LockNative(ctx, LockPath)
	} else {
		s.lock, err = s.store.LockExistingNative(ctx, LockPath)
	}
	if err != nil {
		return err
	}
	// An existing lock is an empty private file, never an adopted user payload.
	raw, selected, err := s.store.SelectInput(ctx, LockPath, MaxBytes, safeio.InputPrivateState)
	if selected != nil {
		err = errors.Join(err, selected.Close())
	}
	if err != nil || len(raw) != 0 {
		return errors.Join(err, errors.New("update hint lock is not an empty private file"))
	}
	return s.check(ctx)
}

func (s *storage) prepare(ctx context.Context) error {
	if err := s.selectDirectories(ctx, true); err != nil {
		return err
	}
	return s.acquireLock(ctx, true)
}

func mutate(ctx context.Context, store *safeio.Store, current string, release *Release, now time.Time, beforePublish func() error) (hint Hint, returned error) {
	hint.Status = "invalid"
	if err := ctx.Err(); err != nil {
		return hint, err
	}
	if store == nil || !validVersion(current) {
		return hint, ErrInvalid
	}
	stamp := now.UTC().Format(time.RFC3339Nano)
	if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil {
		return hint, ErrInvalid
	}
	s := &storage{store: store}
	defer func() { returned = errors.Join(returned, s.close()) }()
	if err := s.prepare(ctx); err != nil {
		return hint, err
	}
	outcome, err := store.RecoverFixed(ctx, Path)
	if err != nil {
		return hint, err
	}
	if err := recoverySelectionError(outcome); err != nil {
		return hint, err
	}
	if err := s.check(ctx); err != nil {
		return hint, err
	}
	raw, selected, err := store.SelectInput(ctx, Path, MaxBytes, safeio.InputPrivateState)
	if selected != nil {
		defer func() { returned = errors.Join(returned, selected.Close()) }()
	}
	var value Payload
	if absent(err) {
		value = Payload{SchemaVersion: 1, Channel: "stable", Latest: strings.TrimSpace(current)}
	} else if err != nil {
		return hint, err
	} else if value, err = decode(raw); err != nil {
		return hint, err
	}
	value.Current, value.Attempt = strings.TrimSpace(current), stamp
	if release == nil {
		value.Error = "network-failed"
	} else {
		value.Latest = strings.TrimSpace(release.Version)
		value.Commit, value.ArtifactSHA = release.Commit, strings.ToLower(release.SHA256)
		value.Checked, value.Error = stamp, ""
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return hint, err
	}
	encoded = append(encoded, '\n')
	if _, err := decode(encoded); err != nil {
		return hint, err
	}
	if beforePublish != nil {
		if err := beforePublish(); err != nil {
			return hint, err
		}
	}
	if err := s.check(ctx); err != nil {
		return hint, err
	}
	if selected == nil {
		err = store.PublishModeCheckedContext(ctx, Path, encoded, 0600, s.check)
	} else {
		sum := sha256.Sum256(raw)
		err = store.ReplaceInputChecked(ctx, Path, hex.EncodeToString(sum[:]), 0600, selected, encoded, 0600, MaxBytes, s.check)
	}
	if err != nil {
		return hint, err
	}
	if err := s.check(ctx); err != nil {
		return hint, err
	}
	return project(value, current, now), nil
}
