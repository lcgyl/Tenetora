//go:build !windows

package nativeinstall

import (
	"context"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func (s *StoreSelection) SelectWindowsCurrentRetirement(context.Context) (WindowsCurrentRetirement, error) {
	return WindowsCurrentRetirement{}, safeio.ErrChanged
}
