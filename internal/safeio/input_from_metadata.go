package safeio

import (
	"context"
	"errors"
	"os"
)

// SelectInputFromMetadata reads the exact originally selected private-owned
// file after validating its original metadata and owner profile before bytes.
// The returned InputVersion owns a distinct handle to that same object and
// remains valid after original.Close; both versions borrow the Store lifetime.
func (s *Store) SelectInputFromMetadata(ctx context.Context, path string, limit int64, original *MetadataVersion) ([]byte, *InputVersion, error) {
	return s.selectInputFromMetadata(ctx, path, limit, original, nil, nil, nil)
}

func (s *Store) selectInputFromMetadata(ctx context.Context, path string, limit int64, original *MetadataVersion, beforeOpen func() error, afterOpen func(*os.File) error, beforeRead func() error) ([]byte, *InputVersion, error) {
	return s.selectInputFromMetadataFile(ctx, path, limit, original, beforeOpen, afterOpen, beforeRead, nil)
}

func (s *Store) selectInputFromMetadataFile(ctx context.Context, path string, limit int64, original *MetadataVersion, beforeOpen func() error, afterOpen func(*os.File) error, beforeRead func() error, readFile *os.File) (gateReturned0 []byte, gateReturned1 *InputVersion, gateReturnedError error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	if original == nil || original.state == nil || limit <= 0 || limit > 64*1024*1024 {
		return nil, nil, errors.New("private-owned metadata selection and bounded read are required")
	}
	parts, err := components(path)
	if err != nil {
		return nil, nil, err
	}
	metadata := original.state
	metadata.mu.Lock()
	defer metadata.mu.Unlock()
	if metadata.closed || metadata.store != s || metadata.path != path || metadata.purpose != MetadataPrivateOwned || metadata.observation.facts.Kind != "file" || metadata.object == nil {
		return nil, nil, errors.New("original metadata is closed, unrelated or not a private-owned file")
	}
	// Do not call public Check/SelectInput or prepareInputRoot here. Holding one
	// Store read lock avoids recursive RWLock deadlock behind Store.Close.
	s.inputLifetime.RLock()
	defer s.inputLifetime.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := metadata.checkParents(); err != nil {
		return nil, nil, err
	}
	state := &inputVersionState{selectionNamespace: selectionNamespace{store: s, path: path}, limit: limit}
	version := &InputVersion{state: state}
	fail := func(cause error) ([]byte, *InputVersion, error) {
		return nil, nil, mergeCompletion(cause, version.Close())
	}
	parent, err := state.openParents(parts[:len(parts)-1])
	if err != nil {
		return fail(err)
	}
	name := parts[len(parts)-1]
	originalID := metadata.object.id
	release, err := s.inputGateOutsideLocks(ctx, parent,
		func(p *os.Root) (func() error, error) { return fixedReadGateIdentity(ctx, p, name, originalID) },
		func() { s.inputLifetime.RUnlock(); metadata.mu.Unlock() },
		func() { metadata.mu.Lock(); s.inputLifetime.RLock() })
	if err != nil {
		return fail(err)
	}
	defer func() {
		gateErr := release()
		gateReturnedError = mergeCompletion(gateReturnedError, gateErr)
		if gateErr != nil {
			gateReturned0 = nil
			if gateReturned1 != nil {
				gateReturnedError = mergeCompletion(gateReturnedError, gateReturned1.Close())
				gateReturned1 = nil
			}
		}
	}()

	if metadata.closed || metadata.object == nil {
		return fail(ErrChanged)
	}
	if err := metadata.checkParents(); err != nil {
		return fail(err)
	}
	if err := metadata.checkObject(ctx, parent, name); err != nil {
		return fail(err)
	}
	if beforeOpen != nil {
		if err := beforeOpen(); err != nil {
			return fail(err)
		}
	}
	// Zero is not accepted by SelectInput: this internal branch is bound only
	// to the still-live original private-owned metadata, never an authored read.
	validateBeforeRead := func() error {
		if err := metadata.checkParents(); err != nil {
			return err
		}
		if err := state.checkParents(); err != nil {
			return err
		}
		if beforeRead != nil {
			return beforeRead()
		}
		return nil
	}
	raw, selected, err := selectRetainedInputVersionFile(ctx, parent, name, limit, 0, &metadata.observation, afterOpen, validateBeforeRead, s.inputSharing, true, readFile)
	if err != nil {
		return fail(err)
	}
	state.input = selected
	if err := metadata.checkObject(ctx, parent, name); err != nil {
		return fail(err)
	}
	if err := state.checkParents(); err != nil {
		return fail(err)
	}
	if err := publicationReadContextError(ctx); err != nil {
		return fail(err)
	}
	return raw, version, nil
}
