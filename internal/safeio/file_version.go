package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

// The native ID/profile always belongs to the still-open original reader.
func selectFileVersionAt(ctx context.Context, root *os.Root, name string, limit int64) ([]byte, *fixedInput, error) {
	return selectFileVersionProfile(ctx, root, name, limit, fixedVersion{}, false, false, true)
}

func selectObservedFileVersionAt(ctx context.Context, root *os.Root, name string, limit int64) ([]byte, *fixedInput, error) {
	return selectFileVersionProfile(ctx, root, name, limit, fixedVersion{}, false, true, true)
}

func selectExpectedFileVersion(ctx context.Context, root *os.Root, name string, limit int64, expected fixedVersion) ([]byte, *fixedInput, error) {
	return selectFileVersionProfile(ctx, root, name, limit, expected, true, false, true)
}

func selectFileVersionProfile(ctx context.Context, root *os.Root, name string, limit int64, expected fixedVersion, known, observed, capture bool) ([]byte, *fixedInput, error) {
	return selectFileVersionPurpose(ctx, root, name, limit, expected, known, observed, capture, false)
}

func selectPrivateFileVersion(ctx context.Context, root *os.Root, name string, limit int64, expected fixedVersion) ([]byte, *fixedInput, error) {
	return selectFileVersionPurpose(ctx, root, name, limit, expected, expected.ID != "", false, true, true)
}

func selectFileVersionPurpose(ctx context.Context, root *os.Root, name string, limit int64, expected fixedVersion, known, observed, capture, private bool) ([]byte, *fixedInput, error) {
	purpose := internalReadPurpose()
	if private {
		if observed || expected.NativeProfile != "" {
			return nil, nil, ErrChanged
		}
		purpose = InputPrivateState
	} else if observed || expected.NativeProfile != "" {
		purpose = InputAuthored
	}
	var mode uint32
	var seal string
	var profile nativeInputProfile
	beforeRead := func(file *os.File) error {
		info, err := file.Stat()
		if err != nil {
			return err
		}
		id, err := publicationHandleID(file)
		if err != nil {
			return err
		}
		if known && id != expected.ID {
			return ErrChanged
		}
		if known && expected.Generation != "" {
			generation, err := retainedFileGeneration(file)
			if err != nil || generation != expected.Generation {
				return errors.Join(ErrChanged, err)
			}
		}
		temporary := &retainedInput{retainedObject: &retainedObject{file: file, info: info, id: id}, purpose: purpose}
		mode, seal, err = platformReadVersionProfile(temporary, expected.Mode, expected.NativeProfile, known)
		profile = temporary.nativeProfile
		return err
	}
	raw, held, err := selectRetainedInputVersion(ctx, root, name, limit, purpose, nil, beforeRead, nil, false, capture)
	if err != nil {
		if profile != nil {
			profile.Close()
		}
		return nil, nil, err
	}
	held.nativeProfile, held.profileMode = profile, mode
	if profile != nil {
		err = profile.Check()
	}
	if err != nil {
		held.Close()
		return nil, nil, err
	}
	return raw, &fixedInput{fixedVersion{ID: held.id, SHA: held.sha, Mode: mode, NativeProfile: seal, Generation: expected.Generation}, held}, nil
}

func selectMatchingFileVersion(ctx context.Context, root *os.Root, name string, limit int64, expected fixedVersion) (*fixedInput, error) {
	_, held, err := selectFileVersionProfile(ctx, root, name, limit, expected, true, false, false)
	if err != nil {
		return nil, err
	}
	if held.version != expected {
		held.close()
		return nil, ErrChanged
	}
	return held, nil
}

func matchFileVersionAt(ctx context.Context, root *os.Root, name string, expected fixedVersion, limit int64) error {
	held, err := selectMatchingFileVersion(ctx, root, name, limit, expected)
	if err != nil {
		return err
	}
	defer held.close()

	return held.check(ctx, root, name, limit)
}

func fileVersionMode(held *retainedInput) (uint32, error) {
	if held.nativeProfile != nil {
		return held.profileMode, nil
	}
	mode, err := logicalFileMode(held.file, held.info)
	return uint32(mode), err
}

func readControlBytesAt(root *os.Root, name string, limit int64) ([]byte, error) {
	raw, held, err := selectFileVersionAt(context.Background(), root, name, limit)
	if err != nil {
		return nil, err
	}
	defer held.close()
	if held.version.Mode != 0600 {
		return nil, ErrChanged
	}
	return raw, nil
}

func sameDirectoryRoots(expected, current *os.Root) error {
	a, err := removalDirectoryID(expected)
	if err != nil {
		return err
	}
	b, err := removalDirectoryID(current)
	if err != nil || a != b {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

func checkNamedHeldFile(root *os.Root, name string, file *os.File, id string) error {
	actual, err := publicationHandleID(file)
	if err != nil || actual != id {
		return errors.Join(ErrChanged, err)
	}
	actual, err = publicationFileIDAt(root, name, file)
	if err != nil || actual != id {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

func removeExactHeldFile(ctx context.Context, root *os.Root, name string, original *retainedInput) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := original.check(ctx, root, name, 64*1024*1024); err != nil {
		return err
	}
	return removeProfiledPublication(root, name, original.file, original.id, inputProfileSeal(original))
}

func removeExactHeldDirectory(ctx context.Context, parent *os.Root, name string, original *os.Root) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := checkCreatedDirectory(parent, name, original); err != nil {
		return err
	}
	if err := privateDirectoryProfile(original); err != nil {
		return err
	}
	return platformRemoveHeldDirectory(parent, name, original)
}

type directoryVersion struct {
	id         string
	mode       fs.FileMode
	attributes uint32
	security   string // Exact native owner/DACL state; never display mode proof.
}

func selectDirectoryVersion(root *os.Root) (directoryVersion, error) {
	return selectDirectoryVersionObserved(root, nil)
}

// beforeClose observes the original owned metadata file only in package tests.
func selectDirectoryVersionObserved(root *os.Root, beforeClose func(*os.File)) (version directoryVersion, returned error) {
	file, err := root.Open(".")
	if err != nil {
		return directoryVersion{}, err
	}
	defer func() {
		returned = mergeCompletion(returned, file.Close())
		if returned != nil {
			version = directoryVersion{}
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return directoryVersion{}, err
	}
	id, err := publicationHandleID(file)
	if err != nil {
		return directoryVersion{}, err
	}
	attrs, err := metadataAttributes(file)
	if err != nil {
		return directoryVersion{}, err
	}
	security, err := directorySecurityState(file)
	if err != nil {
		return directoryVersion{}, err
	}
	if beforeClose != nil {
		beforeClose(file)
	}
	return directoryVersion{id: id, mode: info.Mode(), attributes: attrs, security: security}, nil
}

func (v directoryVersion) check(root *os.Root) error {
	current, err := selectDirectoryVersion(root)
	if err != nil || current != v {
		return errors.Join(ErrChanged, err)
	}
	return nil
}
