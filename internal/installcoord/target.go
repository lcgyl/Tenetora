// Package installcoord retains native namespace observations and exclusion for
// a machine installation. Its values cannot be reconstructed from JSON facts.
package installcoord

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// TargetFacts describe the original directory namespace only. They do not
// establish resource ownership, a content snapshot, or a mutation capability.
type TargetFacts struct {
	Path       string   `json:"path"`
	Present    bool     `json:"present"`
	Ancestor   string   `json:"ancestor"`
	AncestorID string   `json:"ancestor_id"`
	TargetID   string   `json:"target_id,omitempty"`
	Missing    []string `json:"missing,omitempty"`
}

// Target keeps the original existing directory and its native namespace live.
// An absent target is tied to its first missing component under that directory.
// Copies share one lifetime; fact strings cannot construct a live selection.
type Target struct{ state *targetState }

type targetState struct {
	mu       sync.Mutex
	store    *safeio.Store
	metadata *safeio.MetadataVersion
	facts    TargetFacts
	closed   bool
}

func (*Target) String() string   { return "machine target (sealed)" }
func (*Target) GoString() string { return "machine target (sealed)" }

// Capture observes an explicitly selected absolute directory without creating
// any parent, target, lock, or control file. Existing root aliases canonicalize
// through SafeIO. Every later wait must recheck this same selection.
func Capture(ctx context.Context, target string) (out *Target, returned error) {
	return capture(ctx, target, false)
}

// CaptureForRemoval captures the same target, but its root shares DELETE so an
// authorized removal can retire the directory while the target is still held.
// Every identity, ownership and content fence is unchanged.
func CaptureForRemoval(ctx context.Context, target string) (out *Target, returned error) {
	return capture(ctx, target, true)
}

func capture(ctx context.Context, target string, removal bool) (out *Target, returned error) {
	if !filepath.IsAbs(target) || len(target) > 4096 || !utf8.ValidString(target) {
		return nil, errors.New("machine target requires a bounded absolute path")
	}
	for _, r := range target {
		if unicode.IsControl(r) {
			return nil, errors.New("machine target contains control characters")
		}
	}
	for _, part := range strings.Split(filepath.ToSlash(target), "/") {
		if part == ".." {
			return nil, errors.New("machine target contains parent traversal")
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	target = filepath.Clean(target)
	if target == filepath.Dir(target) {
		return nil, errors.New("filesystem root cannot be a machine target")
	}
	existing := target
	missing := []string{}
	for {
		info, err := os.Lstat(existing)
		if err == nil {
			if !info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
				return nil, errors.New("machine target ancestor is not a directory")
			}
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		missing = append([]string{filepath.Base(existing)}, missing...)
		existing = filepath.Dir(existing)
	}
	var store *safeio.Store
	var storeErr error
	if removal {
		store, storeErr = safeio.OpenRemovalInputRoot(existing)
	} else {
		store, storeErr = safeio.OpenInput(existing)
	}
	if storeErr != nil {
		return nil, storeErr
	}
	out = &Target{state: &targetState{store: store}}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, out.Close())
			out = nil
		}
	}()
	metadata, metaErr := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if metaErr != nil {
		return out, metaErr
	}
	out.state.metadata = metadata
	facts, err := out.state.metadata.Facts()
	if err != nil || facts.Kind != "directory" {
		return out, errors.Join(safeio.ErrChanged, err)
	}
	out.state.facts = TargetFacts{Path: filepath.Join(append([]string{store.Path()}, missing...)...), Present: len(missing) == 0, Ancestor: store.Path(), AncestorID: facts.NativeID, Missing: missing}
	if out.state.facts.Present {
		out.state.facts.TargetID = facts.NativeID
	}
	if err := out.state.checkLocked(ctx); err != nil {
		return out, err
	}
	return out, nil
}

func (t *targetState) checkLocked(ctx context.Context) error {
	if t == nil || t.closed || t.store == nil || t.metadata == nil {
		return safeio.ErrChanged
	}
	if err := t.metadata.CheckDirectory(ctx, t.store, "."); err != nil {
		return err
	}
	if len(t.facts.Missing) > 0 {
		// Validate the complete suffix with SafeIO's existing name policy even
		// when its first component is absent.
		_, err := t.store.EntryKind(strings.Join(t.facts.Missing, "/"))
		if !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(safeio.ErrChanged, err)
		}
		_, err = t.store.EntryKind(t.facts.Missing[0])
		if !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	return t.metadata.CheckDirectory(ctx, t.store, ".")
}

// Check keeps the original Before. It never recaptures a replacement or a
// formerly absent directory that appeared during a lock wait.
func (t *Target) Check(ctx context.Context) error {
	if t == nil || t.state == nil {
		return safeio.ErrChanged
	}
	s := t.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkLocked(ctx)
}

func (t *Target) Facts() (TargetFacts, error) {
	if t == nil || t.state == nil {
		return TargetFacts{}, safeio.ErrChanged
	}
	s := t.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.store == nil || s.metadata == nil {
		return TargetFacts{}, safeio.ErrChanged
	}
	facts := s.facts
	facts.Missing = append([]string(nil), facts.Missing...)
	return facts, nil
}

func (t *Target) Close() error {
	if t == nil || t.state == nil {
		return nil
	}
	s := t.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var err error
	if s.metadata != nil {
		err = s.metadata.Close()
	}
	if s.store != nil {
		err = errors.Join(err, s.store.Close())
	}
	return err
}
