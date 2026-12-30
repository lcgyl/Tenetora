// Package uipreferences reads and explicitly updates ordinary language data.
// It does not create a runtime marker, execution receipt or project authority.
package uipreferences

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const Path = "state/go-v1/preferences.json"
const LockPath = "state/go-v1/.preferences.lock"
const format = "tenetora-go-ui-preferences-v1"
const maxBytes = 4096

type Value struct {
	Language string `json:"language"`
	Source   string `json:"source"`
	Present  bool   `json:"present"`
}
type Mutation struct {
	Status             string `json:"status"`
	Changed            bool   `json:"changed"`
	OperationCommitted bool   `json:"operation_committed"`
	Value              Value  `json:"value"`
}
type document struct {
	Format          string `json:"format"`
	Version         int    `json:"version"`
	HomeFingerprint string `json:"home_fingerprint"`
	Language        string `json:"language"`
}

func fingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
func language(value string) bool { return value == "en" || value == "zh" }

type directory struct {
	path    string
	version *safeio.MetadataVersion
	managed bool
}
type selection struct {
	home, anchor string
	store        *safeio.Store
	dirs         []directory
	lockVersion  *safeio.InputVersion
	heldLock     *safeio.NativeLock
}

func absent(err error) bool {
	return !safeio.HasGateCompletionFailure(err) && errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) && !errors.Is(err, safeio.ErrFixedPending) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

func selectHome(ctx context.Context, raw string) (*selection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	home, err := installregistry.NormalizePath(raw, "")
	if err != nil {
		return nil, err
	}
	if home == filepath.Dir(home) {
		return nil, errors.New("language home cannot be a filesystem root")
	}
	anchor := home
	for {
		info, e := os.Lstat(anchor)
		if e == nil {
			if !info.IsDir() {
				return nil, errors.New("language home ancestor is not a directory")
			}
			break
		}
		if !errors.Is(e, fs.ErrNotExist) {
			return nil, e
		}
		anchor = filepath.Dir(anchor)
	}
	store, err := safeio.Open(anchor)
	if err != nil {
		return nil, err
	}
	s := &selection{home: home, anchor: anchor, store: store}
	paths := []string{anchor}
	rel, _ := filepath.Rel(anchor, home)
	current := anchor
	if rel != "." {
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			current = filepath.Join(current, part)
			paths = append(paths, current)
		}
	}
	paths = append(paths, filepath.Join(home, "state"), filepath.Join(home, "state/go-v1"))
	for _, path := range paths {
		d := directory{path: path, managed: path == home || strings.HasPrefix(path, home+string(filepath.Separator))}
		d.version, err = s.selectDirectory(ctx, d)
		if absent(err) {
			err = nil
		} // No version exists until explicit preparation succeeds.
		if err != nil {
			s.close()
			return nil, err
		}
		s.dirs = append(s.dirs, d)
	}
	if err = s.check(ctx); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}
func (s *selection) relative(path string) string {
	rel, _ := filepath.Rel(s.anchor, path)
	return filepath.ToSlash(rel)
}
func (s *selection) target(path string) string {
	return s.relative(filepath.Join(s.home, filepath.FromSlash(path)))
}
func (s *selection) selectDirectory(ctx context.Context, d directory) (*safeio.MetadataVersion, error) {
	purpose := safeio.MetadataObserve
	if d.managed {
		purpose = safeio.MetadataPrivateOwned
	}
	version, err := s.store.SelectDirectoryMetadata(ctx, s.relative(d.path), purpose)
	if err != nil {
		return nil, err
	}
	facts, err := version.Facts()
	if err != nil || facts.Kind != "directory" || d.managed && !facts.OwnerVerified {
		version.Close()
		return nil, errors.Join(err, errors.New("language storage directory is not private or changed kind"))
	}
	return version, nil
}
func (s *selection) close() {
	if s.lockVersion != nil {
		s.lockVersion.Close()
	}
	for _, d := range s.dirs {
		if d.version != nil {
			d.version.Close()
		}
	}
	if s.store != nil {
		s.store.Close()
	}
}
func (s *selection) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, d := range s.dirs {
		if d.version == nil {
			continue
		}
		named, err := installregistry.NormalizePath(d.path, "")
		if err != nil || named != d.path {
			return safeio.ErrChanged
		}
		if err := d.version.CheckDirectory(ctx, s.store, s.relative(d.path)); err != nil {
			return err
		}
	}
	if s.lockVersion != nil {
		if s.heldLock != nil {
			return s.heldLock.CheckInput(ctx, s.lockVersion)
		}
		return s.lockVersion.Check(ctx, s.store, s.target(LockPath))
	}
	return nil
}

func (s *selection) checkDirectories(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, d := range s.dirs {
		if d.version == nil {
			continue
		}
		named, err := installregistry.NormalizePath(d.path, "")
		if err != nil || named != d.path {
			return safeio.ErrChanged
		}
		if err := d.version.CheckDirectory(ctx, s.store, s.relative(d.path)); err != nil {
			return err
		}
	}
	return nil
}
func (s *selection) prepare(ctx context.Context) error {
	for i := range s.dirs {
		d := &s.dirs[i]
		if d.version == nil {
			if err := s.check(ctx); err != nil {
				return err
			}
			if err := s.store.EnsureDirectory(ctx, s.relative(d.path)); err != nil {
				return err
			}
			var err error
			d.version, err = s.selectDirectory(ctx, *d)
			if err != nil {
				return err
			}
		}
		if d.managed && d.path != s.home && runtime.GOOS != "windows" {
			facts, err := d.version.Facts()
			if err != nil {
				return err
			}
			if facts.Mode.Perm() != 0700 {
				return errors.New("language state directory is not private")
			}
		}
	}
	return s.check(ctx)
}
func (s *selection) lock(ctx context.Context) (func() error, error) {
	path := s.target(LockPath)
	if _, err := s.store.EntryKind(path); absent(err) {
		if err = s.store.PublishNewContext(ctx, path, nil); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	held, err := s.store.LockExistingNative(ctx, path)
	if err != nil {
		return nil, err
	}
	_, version, err := held.SelectInput(ctx, maxBytes)
	if err != nil {
		return nil, errors.Join(err, held.Close())
	}
	facts, factsErr := version.Facts()
	if factsErr != nil || runtime.GOOS != "windows" && facts.Mode.Perm() != 0600 {
		return nil, errors.Join(safeio.ErrChanged, factsErr, held.Close(), version.Close())
	}
	s.lockVersion = version
	s.heldLock = held
	if err = s.check(ctx); err != nil {
		err = errors.Join(err, held.Close())
		s.heldLock = nil
		version.Close()
		s.lockVersion = nil
		return nil, err
	}
	return held.Close, nil
}

type input struct {
	raw     []byte
	version *safeio.InputVersion
	present bool
	value   Value
}

func (i *input) close() {
	if i.version != nil {
		i.version.Close()
	}
}
func (s *selection) read(ctx context.Context) (*input, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	i := &input{value: Value{Source: "default"}}
	var err error
	i.raw, i.version, err = s.store.SelectInput(ctx, s.target(Path), maxBytes, safeio.InputPrivateState)
	if absent(err) {
		return i, s.check(ctx)
	}
	if err != nil {
		return i, errors.Join(errors.New("native language preference is unavailable or unsafe"), err)
	}
	i.raw, err = s.store.ReadInput(ctx, s.target(Path), maxBytes, i.version)
	if err != nil {
		return i, err
	}
	var d document
	if err = strictjson.DecodeFields(i.raw, &d, "format", "version", "home_fingerprint", "language"); err != nil || d.Format != format || d.Version != 1 || d.HomeFingerprint != fingerprint(s.home) || !language(d.Language) {
		return i, errors.New("native language preference has invalid schema or home binding")
	}
	i.present = true
	i.value = Value{Language: d.Language, Source: "native", Present: true}
	return i, s.check(ctx)
}

// Read never prepares state. A legacy language scalar is only a bounded
// ordinary preference hint; all old bytes and execution state remain untouched.
func Read(ctx context.Context, home string) (Value, error) {
	s, err := selectHome(ctx, home)
	if err != nil {
		return Value{Source: "default"}, err
	}
	defer s.close()
	i, err := s.read(ctx)
	if i != nil {
		defer i.close()
	}
	if err != nil {
		return Value{Source: "invalid"}, err
	}
	if i.present {
		return i.value, nil
	}
	raw, e := s.store.ReadFile(s.target("state/preferences.json"), maxBytes)
	if safeio.HasGateCompletionFailure(e) {
		return Value{Source: "invalid"}, e
	}
	if e == nil {
		var v map[string]json.RawMessage
		if strictjson.Decode(raw, &v) == nil {
			var choice string
			if json.Unmarshal(v["language"], &choice) == nil && language(choice) {
				return Value{Language: choice, Source: "legacy-preference-hint"}, nil
			}
		}
	}
	return i.value, nil
}
func Set(ctx context.Context, home, choice string) (Mutation, error) {
	return set(ctx, home, choice, nil, nil)
}
func set(ctx context.Context, home, choice string, before, after func() error) (result Mutation, returned error) {
	result = Mutation{Status: "error", Value: Value{Source: "default"}}
	if !language(choice) {
		return result, errors.New("language must be en or zh")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	s, err := selectHome(ctx, home)
	if err != nil {
		return result, err
	}
	defer s.close()
	initial, err := s.read(ctx)
	if initial != nil {
		initial.close()
	}
	if safeio.HasGateCompletionFailure(err) {
		return result, err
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
	defer func() {
		if err := release(); err != nil {
			if returned == nil {
				if result.OperationCommitted {
					result.Status = "committed-lock-release-unconfirmed"
				} else {
					result.Status = "lock-release-unconfirmed"
				}
			}
			returned = errors.Join(returned, err)
		}
	}()
	if recovery, recoverErr := s.store.RecoverFixed(ctx, s.target(Path)); recoverErr != nil {
		if recovery.RecoveryRequired {
			result.Status = "recovery-required"
		}
		return result, recoverErr
	}
	current, err := s.read(ctx)
	if current != nil {
		defer current.close()
		result.Value = current.value
	}
	if err != nil {
		return result, err
	}
	if current.present && current.value.Language == choice {
		result.Status = "unchanged"
		return result, s.check(ctx)
	}
	raw, err := json.Marshal(document{format, 1, fingerprint(s.home), choice})
	if err != nil {
		return result, err
	}
	raw = append(raw, '\n')
	if before != nil {
		if err = before(); err != nil {
			return result, err
		}
	}
	if err = s.check(ctx); err != nil {
		return result, err
	}
	var proof safeio.PublicationProof
	capture := func(p safeio.PublicationProof) error { proof = p; return s.check(ctx) }
	if current.present {
		facts, factsErr := current.version.Facts()
		if factsErr != nil {
			return result, factsErr
		}
		err = s.store.ReplaceInput(ctx, s.target(Path), fingerprint(string(current.raw)), facts.Mode.Perm(), current.version, raw, 0600, maxBytes, capture)
	} else {
		err = s.store.PublishModeContext(ctx, s.target(Path), raw, 0600, capture)
	}
	fixed, fixedError := safeio.FixedOutcomeFromError(err)
	if err == nil || fixedError && fixed.Committed || !fixedError && proof.Format != "" && s.store.CheckPublication(context.Background(), proof) == nil {
		result.OperationCommitted = true
	}
	if !result.OperationCommitted {
		result.Status = "publication-unconfirmed"
		if err == nil {
			err = errors.New("language publication was not confirmed")
		}
		return result, err
	}
	result.Changed = true
	result.Status = "configured"
	result.Value = Value{Language: choice, Source: "native", Present: true}
	if err != nil {
		result.Status = "committed-durability-unconfirmed"
	}
	if after != nil {
		if e := after(); e != nil {
			err = errors.Join(err, e)
			result.Status = "committed-followup-unconfirmed"
		}
	}
	output, e := s.publicationInput(context.Background(), proof)
	if e != nil {
		result.Status = "committed-output-changed"
		return result, errors.Join(err, e)
	}
	defer output.Close()
	check := func() error {
		if e := s.check(context.Background()); e != nil {
			return e
		}
		actualBytes, e := s.store.ReadInput(context.Background(), s.target(Path), maxBytes, output)
		if e != nil || !bytes.Equal(actualBytes, raw) {
			return safeio.ErrChanged
		}
		return nil
	}
	if e = s.store.CheckPublication(context.Background(), proof); e == nil {
		e = check()
	}
	if e != nil {
		result.Status = "committed-output-changed"
		return result, errors.Join(err, e)
	}
	if e = s.store.CleanupPublication(context.Background(), proof); e != nil {
		result.Status = "committed-cleanup-unconfirmed"
		err = errors.Join(err, e)
	}
	if e = check(); e != nil {
		result.Status = "committed-output-changed"
		err = errors.Join(err, e)
	}
	if ctx.Err() != nil {
		result.Status = "committed-cancelled"
		err = errors.Join(err, ctx.Err())
	}
	return result, err
}

func (s *selection) publicationInput(ctx context.Context, proof safeio.PublicationProof) (*safeio.InputVersion, error) {
	if err := s.store.CheckPublication(ctx, proof); err != nil {
		return nil, err
	}
	path := s.target(Path)
	meta, err := s.store.SelectMetadata(ctx, path, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	defer meta.Close()
	facts, err := meta.Facts()
	if err != nil || facts.NativeID != proof.FileID || runtime.GOOS != "windows" && uint32(facts.Mode.Perm()) != proof.Mode {
		return nil, safeio.ErrChanged
	}
	if err := s.store.CheckPublication(ctx, proof); err != nil {
		return nil, err
	}
	_, version, err := s.store.SelectInputFromMetadata(ctx, path, maxBytes, meta)
	if err != nil {
		return nil, err
	}
	if err := s.store.CheckPublication(ctx, proof); err != nil {
		version.Close()
		return nil, err
	}
	return version, nil
}
