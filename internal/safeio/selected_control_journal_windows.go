//go:build windows

package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"syscall"
)

func validateControlJournalParentSecurity(seal string) error {
	if !removalDigest.MatchString(seal) {
		return ErrChanged
	}
	return nil
}
func controlJournalParentSecurity(parent *os.Root, expected string) (seal string, returned error) {
	file, id, err := windowsPinnedDirectory(parent)
	if err != nil {
		return "", err
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	if id.String() != expected {
		return "", ErrChanged
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return "", err
	}
	_, seal, err = windowsOrdinaryDirectoryProfile(file, user)
	return seal, err
}
func (s *Store) controlJournalParentSecurity(name, expected string) (seal string, returned error) {
	parent, _, err := s.parent(name, false)
	if err != nil {
		return "", err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	return controlJournalParentSecurity(parent, expected)
}

// Private journal bytes can live under an ordinary original user directory.
// The parent retains its full owned/no-untrusted-writer profile; the child
// still requires the exact protected owner-only native descriptor.
func openSelectedControlJournal(ctx context.Context, parent *os.Root, name string) (result *os.File, returned error) {
	selected, err := selectWindowsCreationParent(ctx, parent)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := selected.file.Close(); err != nil {
			returned = errors.Join(returned, err)
			if result != nil {
				returned = errors.Join(returned, result.Close())
				result = nil
			}
		}
	}()
	user, err := windowsCurrentUserSID()
	if err != nil {
		return nil, err
	}
	_, profile, err := windowsOrdinaryDirectoryProfile(selected.file, user)
	if err != nil {
		return nil, err
	}
	file, err := windowsOpenLeaf(selected.file, name, 0x00120089|0x00120116, windowsFileOpen, windowsNonDirectory, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
	if err != nil {
		return nil, err
	}
	fail := func(cause error) (*os.File, error) { return nil, errors.Join(cause, file.Close()) }
	if _, err := windowsHandleIdentity(file, false); err != nil {
		return fail(err)
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return fail(err)
	}
	_, after, err := windowsOrdinaryDirectoryProfile(selected.file, user)
	if err != nil || profile != after {
		return fail(errors.Join(ErrChanged, err))
	}
	if err := selected.check(ctx); err != nil {
		return fail(err)
	}
	return file, nil
}

func checkSelectedControlJournalMode(file *os.File, info fs.FileInfo) error {
	// The native private ACL is the authority; no read-side chmod is allowed.
	return validateInputPurpose(file, info, InputPrivateState)
}
