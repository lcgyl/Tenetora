//go:build !windows

package safeio

import "os"

func validateControlJournalParentSecurity(seal string) error {
	if seal != "" {
		return ErrChanged
	}
	return nil
}
func controlJournalParentSecurity(*os.Root, string) (string, error)          { return "", nil }
func (s *Store) controlJournalParentSecurity(string, string) (string, error) { return "", nil }
