package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

// PublishNewContext checks cancellation before any preparation and again
// after temporary bytes are durable, immediately before exclusive publication.
// It retains PublishNew's no-clobber and redirected-path protections.
func (s *Store) PublishNewContext(ctx context.Context, path string, content []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.writeModeAuthorizedContext(ctx, path, content, nil, true, func(_ *os.Root, _ string) error { return ctx.Err() }, 0600, nil, false)
}

// PublishModeContext publishes data and its selected ordinary permission bits
// together. There is no public-name interval with an unfinished executable mode.
func (s *Store) PublishModeContext(ctx context.Context, path string, content []byte, mode fs.FileMode, authorizers ...func(PublicationProof) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(authorizers) > 1 {
		return errors.New("at most one publication authorizer is supported")
	}
	var authorize func(PublicationProof) error
	if len(authorizers) == 1 {
		authorize = authorizers[0]
	}
	if err := s.writeModeAuthorizedContext(ctx, path, content, nil, true, func(_ *os.Root, _ string) error { return ctx.Err() }, mode, authorize, true); err != nil {
		return err
	}
	return nil
}

// ReplaceModeIfVersion binds both bytes and existing mode through the final
// replacement boundary. Domain callers serialize their own operation sets.
func (s *Store) ReplaceModeIfVersion(ctx context.Context, path, expected string, expectedMode fs.FileMode, content []byte, mode fs.FileMode, limit int64, authorizers ...func(PublicationProof) error) error {
	return s.replaceModeIfVersion(ctx, path, expected, expectedMode, nil, content, mode, limit, authorizers...)
}

// ReplaceModeIfFileVersion additionally binds the input inode. The caller
// retains the open input file for the duration, preventing inode reuse from
// turning a same-byte foreign replacement into the selected input.
func (s *Store) ReplaceModeIfFileVersion(ctx context.Context, path, expected string, expectedMode fs.FileMode, input fs.FileInfo, content []byte, mode fs.FileMode, limit int64, authorizers ...func(PublicationProof) error) error {
	if input == nil || !input.Mode().IsRegular() {
		return errors.New("missing pinned input identity")
	}
	return s.replaceModeIfVersion(ctx, path, expected, expectedMode, input, content, mode, limit, authorizers...)
}

func (s *Store) replaceModeIfVersion(ctx context.Context, path, expected string, expectedMode fs.FileMode, input fs.FileInfo, content []byte, mode fs.FileMode, limit int64, authorizers ...func(PublicationProof) error) error {
	// The legacy FileInfo/mode contract is deliberately not promoted to the
	// retained native Windows InputVersion contract by the private writer gate.
	if err := mutationSupported(ctx); err != nil {
		return err
	}
	if !removalDigest.MatchString(expected) || limit <= 0 || limit > 64*1024*1024 || expectedMode & ^fs.FileMode(0777) != 0 {
		return errors.New("invalid file-version replacement")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(authorizers) > 1 {
		return errors.New("at most one publication authorizer is supported")
	}
	var authorize func(PublicationProof) error
	if len(authorizers) == 1 {
		authorize = authorizers[0]
	}
	return s.writeModeAuthorizedContext(ctx, path, content, nil, false, func(directory *os.Root, name string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, info, err := readRegularAt(directory, name, limit)
		if err != nil || contentDigest(raw) != expected || info.Mode().Perm() != expectedMode {
			return ErrChanged
		}
		if input != nil && !os.SameFile(input, info) {
			return ErrChanged
		}
		live, liveName, err := s.parent(path, false)
		if err != nil {
			return ErrChanged
		}
		defer live.Close()
		before, beforeErr := directory.Stat(".")
		after, afterErr := live.Stat(".")
		entry, entryErr := live.Lstat(liveName)
		if beforeErr != nil || afterErr != nil || entryErr != nil || redirected(entry) || !os.SameFile(before, after) || !os.SameFile(info, entry) {
			return ErrChanged
		}
		return nil
	}, mode, authorize, true)
}
