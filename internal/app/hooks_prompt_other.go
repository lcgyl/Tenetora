//go:build !darwin && !linux

package app

import (
	"errors"
	"io"
)

// The Windows console reader is used only by the first-install language prompt.
func hooksPromptReader(io.Reader) (io.ReadCloser, error) {
	return nil, errors.New("interactive Hook decisions are unavailable on this platform; use tenetora hooks --install, --defer, or --decline")
}
