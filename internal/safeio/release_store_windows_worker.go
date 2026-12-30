//go:build windows

package safeio

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// These native read handles retain the worker's complete in-home parent chain.
// The worker leaf must separately receive windowsStoreFinalSeal before launch;
// these directory observations do not protect executable bytes from writes.
type windowsStoreWorkerChain struct {
	files    []*os.File
	ids      []windowsIdentity
	names    []string
	rootName string
}

func (s *Store) holdWindowsStoreWorkerChain(ctx context.Context, r windowsStoreRecord) (chain *windowsStoreWorkerChain, returned error) {
	chain = &windowsStoreWorkerChain{rootName: s.Path()}
	selected := chain
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, selected.close())
			chain = nil
		}
	}()
	original, id, err := windowsPinnedDirectory(s.root)
	if err != nil {
		return nil, err
	}
	if id.String() != r.RootID {
		return nil, errors.Join(ErrChanged, original.Close())
	}
	// A fresh handle via CreateFileW avoids ReOpenFile's flag-compatibility
	// restrictions on the retained root; the identity fence above and the
	// per-segment checks below bind it to the same object.
	proc32, err := windowsProc("kernel32.dll", "CreateFileW")
	if err != nil {
		return nil, errors.Join(err, original.Close())
	}
	srcText, sErr := syscall.UTF16PtrFromString(s.Path())
	if sErr != nil {
		return nil, errors.Join(sErr, original.Close())
	}
	var sa syscall.SecurityAttributes
	h, _, callErr := proc32.Call(uintptr(unsafe.Pointer(srcText)), uintptr(0x00120089),
		uintptr(syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE),
		uintptr(unsafe.Pointer(&sa)), uintptr(syscall.OPEN_EXISTING),
		uintptr(syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OPEN_REPARSE_POINT), 0)
	runtime.KeepAlive(original)
	closeErr := original.Close()
	if h == 0 || syscall.Handle(h) == syscall.InvalidHandle {
		return nil, errors.Join(windowsBOOLFailure(callErr), closeErr)
	}
	root := os.NewFile(h, s.Path())
	if root == nil {
		return nil, errors.Join(os.ErrInvalid, syscall.CloseHandle(syscall.Handle(h)), closeErr)
	}
	chain.files = append(chain.files, root)
	chain.ids = append(chain.ids, id)
	chain.names = append(chain.names, "")
	if closeErr != nil {
		return nil, closeErr
	}
	parent := root
	for _, name := range []string{"releases", r.ReleaseID, "bin"} {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		file, err := windowsOpenLeaf(parent, name, 0x00120089, windowsFileOpen, windowsDirectoryFile, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
		if err != nil {
			return nil, fmt.Errorf("worker chain open %s: %w", name, err)
		}
		native, err := windowsHandleIdentity(file, true)
		if err != nil {
			return nil, errors.Join(err, file.Close())
		}
		chain.files = append(chain.files, file)
		chain.ids = append(chain.ids, native)
		chain.names = append(chain.names, name)
		parent = file
	}
	return chain, chain.check(ctx)
}
func (c *windowsStoreWorkerChain) check(ctx context.Context) (returned error) {
	if c == nil || len(c.files) != 4 {
		return ErrChanged
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return err
	}
	for n, file := range c.files {
		if err = ctx.Err(); err != nil {
			return err
		}
		id, err := windowsHandleIdentity(file, true)
		if err != nil || id != c.ids[n] {
			return errors.Join(ErrChanged, err)
		}
		if err = windowsValidatePrivate(file, user); err != nil {
			return err
		}
		if n == 0 {
			named, e := openInputNamedDirectory(c.rootName)
			if e != nil {
				return e
			}
			actual, e := windowsHandleIdentity(named, true)
			e = errors.Join(e, named.Close())
			if e != nil || actual != id {
				return errors.Join(ErrChanged, e)
			}
		} else {
			named, e := windowsOpenLeaf(c.files[n-1], c.names[n], windowsReadAttributes, windowsFileOpen, windowsDirectoryFile, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
			if e != nil {
				return e
			}
			actual, e := windowsHandleIdentity(named, true)
			e = errors.Join(e, named.Close())
			if e != nil || actual != id {
				return errors.Join(ErrChanged, e)
			}
		}
	}
	return nil
}
func (c *windowsStoreWorkerChain) close() (returned error) {
	if c == nil {
		return nil
	}
	for n := len(c.files) - 1; n >= 0; n-- {
		returned = errors.Join(returned, c.files[n].Close())
	}
	c.files = nil
	return returned
}
