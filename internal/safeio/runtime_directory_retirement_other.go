//go:build !windows

package safeio

import "context"

func (s *Store) ValidateWindowsDirectoryRetirement(WindowsDirectoryRetirement) error {
	return ErrChanged
}
func (s *Store) SelectWindowsDirectoryRetirement(context.Context, SymlinkProof, string, string) (WindowsDirectoryRetirement, error) {
	return WindowsDirectoryRetirement{}, ErrChanged
}
func (s *Store) CaptureWindowsDirectoryRetirement(context.Context, WindowsDirectoryRetirement) error {
	return ErrChanged
}
func (s *Store) DiscardWindowsDirectoryRetirement(context.Context, WindowsDirectoryRetirement) error {
	return ErrChanged
}
