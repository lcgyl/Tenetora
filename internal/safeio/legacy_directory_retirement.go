package safeio

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"path"
	"runtime"
)

const legacyRetirementSourceName = ".harness"
const legacyRetirementArchiveName = "legacy-source"

var legacyRetirementIntentPath = lazypattern.New(`^\.tenetora/changes/backups/ginit-[0-9a-f]{32}/legacy-retirement\.json$`)

// LegacyRetirementSource binds the original Windows .harness directory and
// project root to their NTFS identities and access profiles.
type LegacyRetirementSource struct {
	DirectoryID      string `json:"directory_id"`
	RootID           string `json:"root_id"`
	DirectoryProfile string `json:"directory_profile,omitempty"`
	RootProfile      string `json:"root_profile,omitempty"`
}

func (v LegacyRetirementSource) Valid() bool {
	return runtime.GOOS == "windows" &&
		nativeProofID(v.DirectoryID) && nativeProofID(v.RootID) && v.DirectoryID != v.RootID &&
		removalDigest.MatchString(v.DirectoryProfile) && removalDigest.MatchString(v.RootProfile)
}

func (s *Store) CheckLegacyRetirementSource(ctx context.Context, original *os.Root, expected LegacyRetirementSource) error {
	if !expected.Valid() {
		return ErrChanged
	}
	actual, err := s.CaptureLegacyRetirementSource(ctx, original)
	if err != nil || actual != expected {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

func (s *Store) legacyRetirementArchive(ctx context.Context, expected LegacyRetirementSource, intent PublicationProof) (string, error) {
	if err := operationSupported(ctx, privateDirectoryOperation, 0700); err != nil {
		return "", err
	}
	if !expected.Valid() || !legacyRetirementIntentPath.MatchString(intent.Path) || intent.Mode != 0600 ||
		intent.NativeProfile != "" || validatePublication(intent, s) != nil {
		return "", ErrChanged
	}
	return path.Join(path.Dir(intent.Path), legacyRetirementArchiveName), nil
}

func legacyRetirementAbsent(parent *os.Root, name string) error {
	if _, err := parent.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	return nil
}
