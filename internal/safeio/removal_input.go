package safeio

import (
	"context"
	"errors"
	"os"
	"runtime"
)

// removalReceiptInput carries an actual opened receipt through relocation to
// its sidecar and final deletion. A copied proof/native-ID string cannot issue
// it, and no newly named receipt is adopted during cleanup.
type removalReceiptInput struct {
	pin       *inputPin
	relocated *removalReceiptRelocation
}

func (r *removalReceiptInput) use(ctx context.Context, action func(*retainedInput) error) error {
	s := r.pin.state
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store.inputLifetime.RLock()
	defer s.store.inputLifetime.RUnlock()
	if s.closed || s.store.inputClosed || s.input == nil {
		return ErrChanged
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.store.checkInputRoot(); err != nil {
		return err
	}
	// Only the final quarantine directory may have been retired. Its original
	// parents still name the same retained namespace; a relocated receipt is
	// never authority to operate inside a replacement parent.
	parent := s.store.root
	for index, selected := range s.parents {
		if index == len(s.parents)-1 && r.relocated == nil {
			break
		}
		current, err := s.store.openInputDirectory(parent, selected.name)
		if err != nil {
			return errors.Join(ErrChanged, err)
		}
		id, idErr := removalDirectoryID(current)
		closeErr := current.Close()
		if idErr != nil || closeErr != nil || id != selected.id {
			return errors.Join(ErrChanged, idErr, closeErr)
		}
		parent = selected.root
	}
	return action(s.input)
}

func (r *removalReceiptInput) check(ctx context.Context, parent *os.Root, name string) error {
	return r.use(ctx, func(original *retainedInput) error {
		if err := r.checkParent(parent, name); err != nil {
			return err
		}
		return original.check(ctx, parent, name, 32*1024)
	})
}

func (r *removalReceiptInput) remove(ctx context.Context, parent *os.Root, name string) error {
	return r.use(ctx, func(original *retainedInput) error {
		if err := r.checkParent(parent, name); err != nil {
			return err
		}
		return removeExactHeldFile(ctx, parent, name, original)
	})
}

// Caller holds the input state/lifetime through use. A name fence does not
// establish which directory an independently opened mutation handle denotes.
// Bind that actual handle to the corresponding still-retained original root.
func (r *removalReceiptInput) checkParent(parent *os.Root, name string) error {
	if r.relocated != nil {
		return r.relocated.checkParent(parent, name)
	}
	s := r.pin.state
	if parent == nil || len(s.parents) == 0 {
		return ErrChanged
	}
	privatePath, receiptName := splitRelative(s.path)
	_, privateName := splitRelative(privatePath)
	if receiptName != "receipt.json" {
		return ErrChanged
	}
	last := s.parents[len(s.parents)-1]
	expected, expectedID := last.root, last.id
	if name == privateName+".receipt.json" {
		expected = s.store.root
		var err error
		expectedID, err = removalDirectoryID(expected)
		if err != nil {
			return err
		}
		if len(s.parents) > 1 {
			before := s.parents[len(s.parents)-2]
			expected, expectedID = before.root, before.id
		}
	} else if name != "receipt.json" {
		return ErrChanged
	}
	heldID, heldErr := removalDirectoryID(expected)
	actualID, actualErr := removalDirectoryID(parent)
	if heldErr != nil || actualErr != nil || heldID != expectedID || actualID != expectedID {
		return errors.Join(ErrChanged, heldErr, actualErr)
	}
	return nil
}

// RecoverRemovalInput settles one issued removal using the original live
// receipt selected in its owner's authorizer. The input must belong to this
// store, original receipt path and exact bound. Cleanup carries that same native
// object through every remaining receipt/sidecar branch, including no-value and
// already-removed-directory scenes. The owner retains its domain exclusion.
func (s *Store) RecoverRemovalInput(ctx context.Context, proof RemovalProof, receipt *InputVersion, guards ...func() error) (returned error) {
	if err := ValidateRemovalProof(proof); err != nil {
		return err
	}
	if receipt == nil || len(guards) > 1 {
		return errors.New("selected removal requires its original live receipt and one guard")
	}
	pin, err := receipt.pin(s, proof.PrivatePath+"/receipt.json", 32*1024)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, pin.release()) }()
	selected := &removalReceiptInput{pin: pin}
	if err := selected.use(ctx, func(original *retainedInput) error {
		parents := pin.state.parents
		if len(parents) == 0 || parents[len(parents)-1].id != proof.DirectoryID {
			return ErrChanged
		}
		if runtime.GOOS == "windows" {
			// A native owner-only receipt displays 0666. Authenticate the
			// retained object's original private DACL/profile, not those bits.
			if err := validateRetainedInputPurpose(original.file, original.info, InputPrivateState, original.privateOwned); err != nil {
				return errors.Join(ErrChanged, err)
			}
		} else if original.info.Mode().Perm() != 0600 {
			return ErrChanged
		}
		if runtime.GOOS == "windows" && proof.ReceiptFileID != original.id {
			return ErrChanged
		}
		if runtime.GOOS == "windows" {
			parentID, err := removalDirectoryID(s.root)
			if len(parents) > 1 {
				parentID = parents[len(parents)-2].id
				err = nil
			}
			if err != nil || proof.ParentID != parentID {
				return errors.Join(ErrChanged, err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		// The native producer already checks proof.ReceiptFileID at each held
		// disposition boundary; bind that ID to this actual original input.
		return s.recoverRemovalPlatform(ctx, proof, guards...)
	}
	if nativeRemovalFields(proof) {
		return ErrChanged
	}
	return s.recoverRemovalPOSIXSelected(ctx, proof, selected, guards...)
}
