//go:build darwin || linux

package safeio

import (
	"context"
	"errors"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

type unixLinkInput struct{ entry *sceneEntry }

func selectNativeLinkInput(ctx context.Context, parent *os.Root, name string) (nativeLinkInput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// os.Root follows a link after O_NOFOLLOW fails. Darwin O_SYMLINK
	// instead requires O_NOFOLLOW to be absent. Open the one validated leaf
	// relative to the retained parent; never resolve its target here.
	directory, err := parent.Open(".")
	if err != nil {
		return nil, err
	}
	flags := unix.O_CLOEXEC | 0x200000 // Linux O_PATH / Darwin O_SYMLINK.
	if runtime.GOOS == "linux" {
		flags |= unix.O_NOFOLLOW
	}
	fd, openErr := unix.Openat(int(directory.Fd()), name, flags, 0)
	closeErr := directory.Close()
	if openErr != nil {
		return nil, errors.Join(openErr, closeErr)
	}
	file := os.NewFile(uintptr(fd), name)
	fail := func(cause error) (nativeLinkInput, error) {
		return nil, errors.Join(cause, file.Close(), closeErr)
	}
	if closeErr != nil {
		return fail(closeErr)
	}
	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return fail(errors.Join(ErrChanged, err))
	}
	id, err := publicationFileID(info)
	if err != nil {
		return fail(err)
	}
	text, err := parent.Readlink(name)
	if err != nil {
		return fail(err)
	}
	security, err := sceneSecurity(file)
	if err != nil {
		return fail(err)
	}
	entry := &sceneEntry{file: file, info: info, link: &sceneLink{text: text}, security: security}
	entry.metadata.facts = MetadataFacts{NativeID: id, Kind: "link", Mode: info.Mode(), Size: info.Size()}
	if err := checkSceneLink(ctx, parent, name, entry); err != nil {
		return fail(err)
	}
	return &unixLinkInput{entry}, nil
}
func (v *unixLinkInput) id() string     { return v.entry.id() }
func (v *unixLinkInput) target() string { return v.entry.link.text }
func (v *unixLinkInput) check(ctx context.Context, parent *os.Root, name string) error {
	return checkSceneLink(ctx, parent, name, v.entry)
}
func (v *unixLinkInput) close() error { return v.entry.close() }
