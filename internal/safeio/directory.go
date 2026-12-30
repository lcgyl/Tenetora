package safeio

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
)

// ReadDirBounded pins the ordinary directory and requests at most limit+1
// entries from the descriptor. It rejects oversized listings before an
// unbounded slice is allocated. Limits include directories and non-code files.
func (s *Store) ReadDirBounded(ctx context.Context, path string, limit int) ([]fs.DirEntry, error) {
	return s.readDirBounded(ctx, path, limit, nil)
}

// ReadDirModesBounded reads each name's mode through the selected directory.
// The shared directory gate remains held for both the listing and leaf checks.
func (s *Store) ReadDirModesBounded(ctx context.Context, path string, limit int) ([]fs.FileInfo, error) {
	var modes []fs.FileInfo
	_, err := s.readDirBounded(ctx, path, limit, func(ctx context.Context, child *os.Root, entries []fs.DirEntry) error {
		modes = make([]fs.FileInfo, 0, len(entries))
		for _, entry := range entries {
			if err := publicationReadContextError(ctx); err != nil {
				return err
			}
			name := entry.Name()
			if err := ValidateComponent(name); err != nil {
				return err
			}
			if err := publicationReadIdentity(ctx, child, name, ""); err != nil {
				return err
			}
			if err := fixedGuard(child, name); err != nil {
				return err
			}
			info, err := child.Lstat(name)
			if err != nil {
				return err
			}
			if redirected(info) || !info.Mode().IsRegular() && !info.IsDir() {
				return errors.New("unsafe governance entry")
			}
			modes = append(modes, info)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return modes, nil
}

func (s *Store) readDirBounded(ctx context.Context, path string, limit int, inspect func(context.Context, *os.Root, []fs.DirEntry) error) (gateReturned0 []fs.DirEntry, gateReturnedError error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	if limit < 0 || limit > 10000 {
		return nil, errors.New("directory entry limit is invalid")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	directory, name, err := s.readParent(path)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	// Native directory selection supplies full retained IDs on Windows. Keep
	// this reader's original ctx/gate lease rather than entering a new public
	// Background-based OpenDirectory selection inside a publication callback.
	child, err := s.openInputDirectory(directory, name)
	if err != nil {
		return nil, err
	}
	defer child.Close()
	releaseGate, gateErr := fixedGate(ctx, child, false)
	if gateErr != nil {
		return nil, gateErr
	}
	defer func() {
		gateReturnedError = mergeCompletion(gateReturnedError, releaseGate())
	}()

	if gateErr = fixedDirectoryGuard(child); gateErr != nil {
		return nil, gateErr
	}
	selectedID, err := DirectoryIdentity(child)
	if err != nil {
		return nil, err
	}
	file, err := child.Open(".")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	openedID, err := publicationHandleID(file)
	if err != nil || openedID != selectedID {
		return nil, errors.Join(ErrChanged, err)
	}
	entries, err := file.ReadDir(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > limit {
		return nil, errors.New("directory listing exceeds entry limit")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	if inspect != nil {
		if err := inspect(ctx, child, entries); err != nil {
			return nil, err
		}
	}
	if err := s.checkInputDirectory(directory, name, child); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := publicationReadContextError(ctx); err != nil {
		return nil, err
	}
	return entries, nil
}

// ReadRootDirBounded uses the already selected root descriptor. It has the
// same limit+1 allocation bound as ReadDirBounded and never resolves a new root.
func (s *Store) ReadRootDirBounded(ctx context.Context, limit int) (gateReturned0 []fs.DirEntry, gateReturnedError error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	if limit < 0 || limit > 10000 {
		return nil, errors.New("root directory entry limit is invalid")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	releaseGate, gateErr := fixedGate(ctx, s.root, false)
	if gateErr != nil {
		return nil, gateErr
	}
	defer func() {
		gateReturnedError = mergeCompletion(gateReturnedError, releaseGate())
	}()

	if gateErr = fixedDirectoryGuard(s.root); gateErr != nil {
		return nil, gateErr
	}
	file, err := openRootDirectoryListing(s.root)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	entries, err := file.ReadDir(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > limit {
		return nil, errors.New("root listing exceeds entry limit")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	if err := publicationReadContextError(ctx); err != nil {
		return nil, err
	}
	return entries, nil
}

// ReadRootNamesMatching scans the retained root in batches and limits only
// matching names. Fixed-publication markers block the listing unless they
// belong to the one exact target that the caller independently authenticates
// and settles. This exception grants no authority to read or change the target.
func (s *Store) ReadRootNamesMatching(ctx context.Context, prefix string, limit int, recoveringTarget string, suffixes ...string) (gateReturned0 []string, gateReturnedError error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	ctx, observation, endObservation, err := fixedDirectoryObservation(ctx, s)
	if err != nil {
		return nil, err
	}
	defer endObservation()
	if prefix == "" || len(suffixes) == 0 || limit < 0 || limit > 10000 {
		return nil, errors.New("invalid root directory match")
	}
	var recoveringMarker string
	if recoveringTarget != "" {
		if err := ValidateComponent(recoveringTarget); err != nil {
			return nil, err
		}
		recoveringMarker = fixedMarker(recoveringTarget)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	release, err := fixedGate(ctx, s.root, false)
	if err != nil {
		return nil, err
	}
	defer func() {
		gateReturnedError = mergeCompletion(gateReturnedError, release())
	}()

	names := []string{}
	scan := func(checkCtx context.Context) error {
		if observation != nil {
			if err := observation.checkLocked(checkCtx); err != nil {
				return err
			}
		}
		err := scanDirectoryNames(checkCtx, s.root, func(name string) error {
			if fixedDirectoryMarkerName(name) && !(recoveringMarker != "" &&
				(name == recoveringMarker || name == recoveringMarker+".finalized.json" || name == fixedCleanupMarker(recoveringMarker))) && !(observation != nil && observation.allows(name)) {
				return ErrFixedPending
			}
			if !strings.HasPrefix(name, prefix) {
				return nil
			}
			for _, suffix := range suffixes {
				if strings.HasSuffix(name, suffix) {
					if len(names) == limit {
						return errors.New("matching root names exceed entry limit")
					}
					names = append(names, name)
					break
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		if observation != nil {
			return observation.checkLocked(checkCtx)
		}
		return nil
	}
	if observation != nil {
		err = runFixedObservationGate(ctx, s.root, scan)
	} else {
		err = scan(ctx)
	}
	if err != nil {
		return nil, err
	}
	if err := publicationReadContextError(ctx); err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, ctx.Err()
}

// The caller owns the directory gate. Only the caller's matched records count
// toward its namespace limit. Cancellation bounds scans of large directories.
func scanDirectoryNames(ctx context.Context, root *os.Root, visit func(string) error) error {
	file, err := openRootDirectoryListing(root)
	if err != nil {
		return err
	}
	defer file.Close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch, err := file.Readdirnames(128)
		for _, name := range batch {
			if err := visit(name); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
	}
}

func openRootDirectoryListing(root *os.Root) (*os.File, error) {
	file, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	selected, err := root.Stat(".")
	if err != nil {
		file.Close()
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !opened.IsDir() || !os.SameFile(selected, opened) {
		file.Close()
		return nil, errors.New("selected root descriptor changed")
	}
	return file, nil
}
