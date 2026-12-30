//go:build windows

package app

import (
	"errors"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func observationExecutablePath() (string, error) {
	// The native launcher traverses bin and current junctions. os.Executable
	// preserves that launch spelling, which EvalSymlinks cannot always resolve.
	// Select the actual loaded process image instead of following a launcher
	// again and potentially selecting a different image after activation.
	buffer := make([]uint16, 32768)
	length := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(windows.CurrentProcess(), 0, &buffer[0], &length); err != nil {
		return "", err
	}
	if length == 0 || length >= uint32(len(buffer)) {
		return "", errors.New("current process image path is unavailable")
	}
	return filepath.EvalSymlinks(windows.UTF16ToString(buffer[:length]))
}
