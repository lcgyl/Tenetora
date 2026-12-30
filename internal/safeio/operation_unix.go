//go:build darwin || linux

package safeio

import (
	"context"
	"io/fs"
	"os"
)

func platformConfirmFileDurable(ctx context.Context, store *Store, path, sha string, limit int64) error {
	return store.confirmFileDurableLegacy(ctx, path, sha, limit)
}

func platformOperationSupported(_ mutationOperation, _ fs.FileMode) error { return writesSupported() }
func applyPublicationMode(file *os.File, mode fs.FileMode) error          { return file.Chmod(mode) }
func logicalFileMode(_ *os.File, info fs.FileInfo) (fs.FileMode, error) {
	return info.Mode().Perm(), nil
}
func internalReadPurpose() InputPurpose { return InputAuthored }
func privateDirectoryProfile(root *os.Root) error {
	info, err := root.Stat(".")
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return ErrChanged
	}
	return nil
}
func platformRemoveHeldDirectory(parent *os.Root, name string, original *os.Root) error {
	return parent.Remove(name)
}
func platformRemoveHeldFile(root *os.Root, name string, _ *retainedInput) error {
	return root.Remove(name)
}
func nativeProofID(value string) bool { return removalDirectoryPattern.MatchString(value) }
func platformNamespaceHeld(source, destination *os.Root, oldname, newname string, _ *os.File, _ string, link bool) error {
	if link {
		return linkPinned(source, destination, oldname, newname)
	}
	return renamePinnedNoReplace(source, destination, oldname, newname)
}
func syncHeldPublication(file *os.File) error { return file.Sync() }
func removeHeldPublication(root *os.Root, name string, _ *os.File, _ string) error {
	return root.Remove(name)
}
func platformMutationProfile(input *retainedInput, expected, _ fs.FileMode) error {
	if input.info.Mode().Perm() != expected {
		return ErrChanged
	}
	return nil
}
func platformReadVersionProfile(input *retainedInput, _ uint32, seal string, _ bool) (uint32, string, error) {
	if seal != "" {
		return 0, "", ErrChanged
	}
	return uint32(input.info.Mode().Perm()), "", nil
}
func platformValidProfile(_ uint32, seal string) bool                        { return seal == "" }
func platformPreparedPublication(_ *fixedInput, _ bool, _ fs.FileMode) error { return nil }
func platformPrepareCandidate(file *os.File, _ *fixedInput, mode fs.FileMode) (nativeInputProfile, func() error, error) {
	return nil, nil, file.Chmod(mode)
}
func platformProfiledNamespaceHeld(source, destination *os.Root, oldname, newname string, file *os.File, id, _ string, link bool) error {
	return platformNamespaceHeld(source, destination, oldname, newname, file, id, link)
}
func removeProfiledPublication(root *os.Root, name string, file *os.File, id, _ string) error {
	return removeHeldPublication(root, name, file, id)
}

func platformAllowForeignPrevious(_ fixedVersion) bool { return true }
