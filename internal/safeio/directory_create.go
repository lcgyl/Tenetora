package safeio

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// NamespaceDirectoryFacts describe already retained input-root witnesses.
// These observations do not select new directories or grant mutation authority.
type NamespaceDirectoryFacts struct{ Name, NativeID string }

// ControlPathPattern describes a flat name used by private file publication.
// HexDigits is zero for an exact name; these observations grant no authority.
type ControlPathPattern struct {
	Prefix, Suffix string
	HexDigits      int
}

// PublicationControlPaths describes requested and auxiliary sibling names
// before plain PublishModeContext/ReplaceInput can create any of them.
func PublicationControlPaths(name string) ([]ControlPathPattern, error) {
	if err := ValidateComponent(name); err != nil {
		return nil, err
	}
	marker := fixedMarker(name)
	return []ControlPathPattern{
		{Prefix: name},
		{Prefix: ".tenetora-write-", HexDigits: 32},
		{Prefix: ".tenetora-init-pub-", HexDigits: 32},
		{Prefix: ".tenetora-remove-", HexDigits: 32},
		{Prefix: marker},
		{Prefix: fixedFinalMarker(name)},
		{Prefix: fixedCleanupMarker(marker)},
		{Prefix: marker + ".prepare-", HexDigits: 32},
		{Prefix: marker + ".prepare-", HexDigits: 32, Suffix: ".cleanup.json"},
	}, nil
}

// NamespaceFacts returns the original selected root and ancestor handle IDs,
// deepest first. It never reopens a replacement as the original namespace.
func (s *Store) NamespaceFacts(ctx context.Context) ([]NamespaceDirectoryFacts, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.prepareInputRoot(); err != nil {
		return nil, err
	}
	s.inputLifetime.RLock()
	defer s.inputLifetime.RUnlock()
	if err := s.checkInputRoot(); err != nil {
		return nil, err
	}
	facts := make([]NamespaceDirectoryFacts, 0, len(s.inputRoot.directories))
	for _, witness := range s.inputRoot.directories {
		facts = append(facts, NamespaceDirectoryFacts{Name: filepath.Base(witness.path), NativeID: witness.id})
	}
	return facts, ctx.Err()
}

// ErrDirectoryCreationUnattested means mkdir may have succeeded but no native
// creation handle identifies that new object. It grants no child-write,
// publication, cleanup or adoption authority for a later named directory.
var ErrDirectoryCreationUnattested = errors.New("directory creation has no native created-object attestation")

type directoryCreateHooks struct {
	beforeNative func() error
	afterNative  func() error
}

// ValidateComponent applies the existing SafeIO native/portable name policy.
// It validates syntax only and grants no filesystem or mutation authority.
func ValidateComponent(component string) error {
	parts, err := components(component)
	if err != nil {
		return err
	}
	if len(parts) != 1 {
		return errors.New("one native component is required")
	}
	return nil
}

// RetainDirectory observes an existing directory, including this store's root.
// It does not claim creation ownership. The caller owns the returned duplicate.
func (s *Store) RetainDirectory(ctx context.Context, path string) (out *os.Root, returned error) {
	metadata, err := s.SelectMetadata(ctx, path, MetadataObserve)
	if err != nil {
		return nil, err
	}
	defer func() {
		returned = errors.Join(returned, metadata.Close())
		if returned != nil && out != nil {
			returned = errors.Join(returned, out.Close())
			out = nil
		}
	}()
	if path == "." {
		out, err = s.root.OpenRoot(".")
	} else {
		out, err = s.OpenDirectory(path)
	}
	if err != nil {
		return nil, err
	}
	facts, err := metadata.Facts()
	id, idErr := DirectoryIdentity(out)
	checkErr := metadata.CheckDirectory(ctx, s, path)
	if err != nil || idErr != nil || checkErr != nil || facts.Kind != "directory" || facts.NativeID != id {
		return nil, errors.Join(ErrChanged, err, idErr, checkErr, out.Close())
	}
	return out, nil
}

// CreateDirectory attempts one new private directory under an existing parent.
// A returned root is creator-attested only on platforms whose native exclusive
// directory create returns the original object handle (currently Windows).
// Unix mkdir success returns ErrDirectoryCreationUnattested and no root, because
// a later Lstat/OpenRoot cannot prove which object mkdir created. Preserve that
// Maybe scene. Existing names are never adopted.
func (s *Store) CreateDirectory(ctx context.Context, path string) (created *os.Root, returned error) {
	parent, _, err := s.parent(path, false)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	return s.createDirectoryIn(ctx, path, parent, nil)
}

// CreateDirectoryIn uses the actual retained parent for the native basename
// mutation. The store path is only a namespace fence; it is never resolved as
// a replacement mutation parent. The caller owns any returned root, even on a
// late namespace/barrier failure. A nil root on error never proves no effects.
func (s *Store) CreateDirectoryIn(ctx context.Context, path string, originalParent *os.Root) (*os.Root, error) {
	return s.createDirectoryIn(ctx, path, originalParent, nil)
}

func (s *Store) createDirectoryIn(ctx context.Context, path string, originalParent *os.Root, hooks *directoryCreateHooks) (created *os.Root, returned error) {
	if originalParent == nil {
		return nil, ErrChanged
	}
	if err := operationSupported(ctx, privateDirectoryOperation, 0700); err != nil {
		return nil, err
	}
	parts, err := components(path)
	if err != nil {
		return nil, err
	}
	parentPath := "."
	if len(parts) > 1 {
		parentPath = strings.Join(parts[:len(parts)-1], "/")
	}
	metadata, err := s.SelectMetadata(ctx, parentPath, MetadataObserve)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, metadata.Close()) }()
	facts, err := metadata.Facts()
	id, idErr := DirectoryIdentity(originalParent)
	if err != nil || idErr != nil || facts.Kind != "directory" || facts.NativeID != id {
		return nil, errors.Join(ErrChanged, err, idErr)
	}
	check := func() error {
		if err := metadata.CheckDirectory(ctx, s, parentPath); err != nil {
			return err
		}
		current, err := DirectoryIdentity(originalParent)
		if err != nil || current != id {
			return errors.Join(ErrChanged, err)
		}
		return ctx.Err()
	}
	if err := check(); err != nil {
		return nil, err
	}
	if hooks != nil && hooks.beforeNative != nil {
		if err := hooks.beforeNative(); err != nil {
			return nil, err
		}
	}
	// Deliberately use originalParent, not s.parent(path) after the fence.
	created, err = createAttestedDirectory(ctx, originalParent, parts[len(parts)-1], hooks)
	postErr := check()
	if err != nil || postErr != nil {
		return created, errors.Join(err, postErr)
	}
	if created == nil {
		return nil, ErrDirectoryCreationUnattested
	}
	if err := checkCreatedDirectory(originalParent, parts[len(parts)-1], created); err != nil {
		return created, err
	}
	return created, errors.Join(syncDirectory(originalParent), check())
}
