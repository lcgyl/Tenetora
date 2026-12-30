//go:build windows

package app

import (
	"errors"
	"io"
	"os"
	"sync"

	"golang.org/x/sys/windows"
)

type windowsOwnedInput struct {
	file *os.File
	once sync.Once
	err  error
}

func (input *windowsOwnedInput) Read(content []byte) (int, error) { return input.file.Read(content) }
func (input *windowsOwnedInput) Close() error {
	// Go's Windows pipe Close cancels pending native I/O and joins the read
	// before releasing the original handle. The caller transfers this handle;
	// no second reader, pipe mode change, or independently owned copy is used.
	input.once.Do(func() { input.err = input.file.Close() })
	return input.err
}

func prepareInput(original io.ReadCloser) (io.ReadCloser, error) {
	file, ok := original.(*os.File)
	if !ok {
		return original, nil
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Mode().IsRegular() {
		return original, nil
	}
	kind, err := windows.GetFileType(windows.Handle(file.Fd()))
	if err != nil {
		return nil, err
	}
	if kind != windows.FILE_TYPE_PIPE {
		return nil, errors.New("Hook input requires an owned pipe or regular file")
	}
	return &windowsOwnedInput{file: file}, nil
}
