//go:build !windows

package safeio

import "context"

func (s *Store) CheckWindowsRetirementParents(context.Context, string, []WindowsRetirementParent) error {
	return ErrChanged
}

func (s *Store) SelectWindowsRetirementFile(context.Context, string, *InputVersion) (WindowsRetirementFile, error) {
	return WindowsRetirementFile{}, ErrChanged
}
func (s *Store) CheckWindowsRetirementFile(context.Context, WindowsRetirementFile, string, *InputVersion) error {
	return ErrChanged
}
func (s *Store) CheckWindowsRetirementDelete(context.Context, WindowsRetirementFile, string) error {
	return ErrChanged
}
func (s *Store) CheckWindowsRetirementRetry(context.Context, WindowsRetirementFile, []string) error {
	return ErrChanged
}
func (s *Store) DiscardWindowsRetirementFile(context.Context, WindowsRetirementFile, []string, func(WindowsRetirementFile) error) error {
	return ErrChanged
}
