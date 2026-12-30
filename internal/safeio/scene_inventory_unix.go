//go:build darwin || linux

package safeio

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
)

func sceneSecurity(file *os.File) (string, error) {
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", ErrChanged
	}
	return fmt.Sprintf("%d/%d/%o", stat.Uid, stat.Gid, info.Mode()), nil
}
func removeSceneEntry(ctx context.Context, parent *os.Root, name string, entry *sceneEntry) error {
	if err := entry.check(ctx, parent, name); err != nil {
		return err
	}
	if entry.link != nil {
		return parent.Remove(name)
	}
	if err := checkNamedHeldFile(parent, name, entry.file, entry.id()); err != nil {
		return err
	}
	return parent.Remove(name) // rmdir only: a late descendant makes it fail.
}

func selectSceneLink(ctx context.Context, parent *os.Root, name string) (entry *sceneEntry, returned error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	flags := syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	flags |= 0x200000 // Linux O_PATH / Darwin O_SYMLINK; both keep the link itself.
	file, err := parent.OpenFile(name, flags, 0)
	if err != nil {
		return nil, err
	}
	entry = &sceneEntry{file: file}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, file.Close())
			entry = nil
		}
	}()
	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return entry, errors.Join(ErrChanged, err)
	}
	id, err := publicationFileID(info)
	if err != nil {
		return entry, err
	}
	text, err := parent.Readlink(name)
	if err != nil {
		return entry, err
	}
	entry.info = info
	entry.link = &sceneLink{text: text}
	entry.metadata.facts = MetadataFacts{NativeID: id, Kind: "link", Mode: info.Mode(), Size: info.Size()}
	entry.security, err = sceneSecurity(file)
	if err != nil {
		return entry, err
	}
	return entry, checkSceneLink(ctx, parent, name, entry)
}

func checkSceneLink(ctx context.Context, parent *os.Root, name string, entry *sceneEntry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := entry.file.Stat()
	if err != nil {
		return err
	}
	id, err := publicationFileID(info)
	if err != nil || id != entry.id() || info.Mode() != entry.info.Mode() {
		return errors.Join(ErrChanged, err)
	}
	named, err := parent.Lstat(name)
	if err != nil || named.Mode()&os.ModeSymlink == 0 {
		return errors.Join(ErrChanged, err)
	}
	current, err := publicationFileID(named)
	if err != nil || current != entry.id() {
		return errors.Join(ErrChanged, err)
	}
	text, err := parent.Readlink(name)
	if err != nil || text != entry.link.text {
		return errors.Join(ErrChanged, err)
	}
	security, err := sceneSecurity(entry.file)
	if err != nil || security != entry.security {
		return errors.Join(ErrChanged, err)
	}
	return nil
}
