//go:build darwin || linux

package nativeinstall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type emptyHomeRecord struct {
	Format          string       `json:"format"`
	HomeFingerprint string       `json:"home_fingerprint"`
	ParentID        string       `json:"parent_id"`
	Home            string       `json:"home"`
	Source          StoreCurrent `json:"source"`
	Stage           string       `json:"stage"`
	StageID         string       `json:"stage_id"`
	Previous        string       `json:"previous"`
	PreviousID      string       `json:"previous_id"`
	Phase           string       `json:"phase"`
}

func emptyHomeRecordName(home string) string {
	return ".tenetora-runtime-empty-" + digest([]byte(home))[:32] + ".json"
}
func decodeEmptyHomeRecord(raw []byte) (emptyHomeRecord, error) {
	var r emptyHomeRecord
	err := strictjson.DecodeFields(raw, &r, "format", "home_fingerprint", "parent_id", "home", "source", "stage", "stage_id", "previous", "previous_id", "phase")
	if err != nil {
		return r, err
	}
	if r.Format != "tenetora-native-empty-home-v1" || !digestPattern.MatchString(r.HomeFingerprint) || r.Home == "" || r.Home != filepath.Base(r.Home) || len(r.Home) > 200 || !unitTransactionID.MatchString(strings.TrimPrefix(r.Stage, ".tenetora-runtime-stage-")) || !strings.HasPrefix(r.Stage, ".tenetora-runtime-stage-") || !unitTransactionID.MatchString(strings.TrimPrefix(r.Previous, ".tenetora-runtime-empty-")) || !strings.HasPrefix(r.Previous, ".tenetora-runtime-empty-") || (r.Phase != "prepared" && r.Phase != "completed") {
		return r, errors.New("empty runtime home recovery record is invalid")
	}
	if _, err := EncodeStoreCurrent(r.Source); err != nil {
		return r, err
	}
	return r, nil
}
func emptyDirectory(root *os.Root) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	entries, readErr := f.ReadDir(1)
	closeErr := f.Close()
	if len(entries) != 0 || readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil {
		return errors.Join(errors.New("selected runtime home is no longer empty"), readErr, closeErr)
	}
	return nil
}
func openEmptySelected(ctx context.Context, s *safeio.Store, name, id string, empty bool) (returned *os.Root, returnedErr error) {
	m, err := s.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	defer func() {
		if e := m.Close(); e != nil {
			returnedErr = errors.Join(returnedErr, e)
			if returned != nil {
				returnedErr = errors.Join(returnedErr, returned.Close())
				returned = nil
			}
		}
	}()
	facts, err := m.Facts()
	if err != nil || facts.Kind != "directory" || facts.NativeID != id || !facts.OwnerVerified || !exactNativeMode(facts.Mode, 0700) {
		return nil, safeio.ErrChanged
	}
	root, err := s.OpenDirectory(name)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			returnedErr = errors.Join(returnedErr, root.Close())
		}
	}()
	if empty {
		if err := emptyDirectory(root); err != nil {
			return nil, err
		}
	}
	if err := m.CheckDirectory(ctx, s, name); err != nil {
		return nil, err
	}
	keep = true
	return root, nil
}
func validateFreshEmptyImage(ctx context.Context, s *safeio.Store, name, id string, b Bundle, home string) (returnedErr error) {
	root, err := openEmptySelected(ctx, s, name, id, false)
	if err != nil {
		return err
	}
	defer func() { returnedErr = errors.Join(returnedErr, root.Close()) }()
	local, err := safeio.Open(filepath.Join(s.Path(), name))
	if err != nil {
		return err
	}
	defer func() { returnedErr = errors.Join(returnedErr, local.Close()) }()
	stored, err := readStoredRelease(ctx, local, releaseID(b))
	if err != nil || stored.ManifestSHA256 != b.ManifestSHA256 {
		return errors.Join(safeio.ErrChanged, err)
	}
	raw, err := local.ReadFile(ReceiptPath, strictjson.MaxBytes)
	if err != nil {
		return err
	}
	r, err := DecodeReceipt(raw)
	if err != nil || r.Format != ReceiptFormat || r.HomeFingerprint != digest([]byte(home)) || r.ReleaseID != releaseID(b) || r.ManifestSHA256 != b.ManifestSHA256 {
		return errors.Join(safeio.ErrChanged, err)
	}
	return verifyHomeTree(root, releaseID(b))
}

func activateSelectedEmptyHome(ctx context.Context, s *safeio.Store, home, leaf, stageName string, stage, previous *os.Root, b Bundle, probe func(string) error) (out StoreOutcome, returnedErr error) {
	out = StoreOutcome{SourceVerified: true, TargetWrites: true, ReleasePublished: true, Phase: "empty-home-proof", RecoveryPath: emptyHomeRecordName(home)}
	parent, err := os.OpenRoot(s.Path())
	if err != nil {
		return out, err
	}
	parentID, err := safeio.DirectoryIdentity(parent)
	closeErr := parent.Close()
	if err != nil || closeErr != nil {
		return out, errors.Join(err, closeErr)
	}
	previousID, err := safeio.DirectoryIdentity(previous)
	if err != nil {
		return out, err
	}
	stageID, err := safeio.DirectoryIdentity(stage)
	if err != nil {
		return out, err
	}
	// Revalidate the original selected empty inode immediately before recording
	// authority; a replacement with another empty inode is still foreign.
	check, err := openEmptySelected(ctx, s, leaf, previousID, true)
	if err != nil {
		return out, err
	}
	if err := check.Close(); err != nil {
		return out, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return out, err
	}
	r := emptyHomeRecord{"tenetora-native-empty-home-v1", digest([]byte(home)), parentID, leaf, StoreCurrent{StoreCurrentFormat, releaseID(b), b.ManifestSHA256}, stageName, stageID, ".tenetora-runtime-empty-" + hex.EncodeToString(nonce[:]), previousID, "prepared"}
	raw, err := json.Marshal(r)
	if err != nil {
		return out, err
	}
	if err := s.PublishNewContext(ctx, emptyHomeRecordName(home), raw); err != nil {
		return out, err
	}
	out.RecoveryRequired = true
	if probe != nil {
		if err := probe("empty-proof-persisted"); err != nil {
			return out, err
		}
	}
	return runEmptyHomeRecord(ctx, s, home, r, raw, b, probe)
}
func runEmptyHomeRecord(ctx context.Context, s *safeio.Store, home string, r emptyHomeRecord, raw []byte, b Bundle, probe func(string) error) (out StoreOutcome, returnedErr error) {
	out = StoreOutcome{SourceVerified: true, TargetWrites: true, ReleasePublished: true, RecoveryRequired: true, Phase: "empty-home-recovery", RecoveryPath: emptyHomeRecordName(home)}
	parent, err := os.OpenRoot(s.Path())
	if err != nil {
		return out, err
	}
	id, err := safeio.DirectoryIdentity(parent)
	closeErr := parent.Close()
	if err != nil || closeErr != nil || id != r.ParentID {
		return out, errors.Join(safeio.ErrChanged, err, closeErr)
	}
	if r.HomeFingerprint != digest([]byte(home)) || r.Home != filepath.Base(home) || r.Source.ReleaseID != releaseID(b) || r.Source.ManifestSHA256 != b.ManifestSHA256 {
		return out, errors.New("empty-home recovery requires its exact original home and source")
	}
	publicID := ""
	if mode, err := s.EntryKind(r.Home); err == nil {
		if !mode.IsDir() {
			return out, safeio.ErrChanged
		}
		root, err := s.OpenDirectory(r.Home)
		if err != nil {
			return out, err
		}
		publicID, err = safeio.DirectoryIdentity(root)
		closeErr := root.Close()
		if err != nil || closeErr != nil {
			return out, errors.Join(err, closeErr)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return out, err
	}
	if publicID != r.StageID {
		if publicID != "" && publicID != r.PreviousID {
			return out, safeio.ErrChanged
		}
		if err := validateFreshEmptyImage(ctx, s, r.Stage, r.StageID, b, home); err != nil {
			return out, err
		}
		if publicID == r.PreviousID {
			previous, err := openEmptySelected(ctx, s, r.Home, r.PreviousID, true)
			if err != nil {
				return out, err
			}
			err = s.MoveDirectory(ctx, r.Home, r.Previous, previous)
			closeErr := previous.Close()
			if err != nil || closeErr != nil {
				return out, errors.Join(err, closeErr)
			}
		}
		previous, err := openEmptySelected(ctx, s, r.Previous, r.PreviousID, true)
		if err != nil {
			return out, err
		}
		if err := previous.Close(); err != nil {
			return out, err
		}
		if probe != nil {
			if err := probe("empty-captured"); err != nil {
				return out, err
			}
		}
		stage, err := openEmptySelected(ctx, s, r.Stage, r.StageID, false)
		if err != nil {
			return out, err
		}
		moveErr := s.MoveDirectory(ctx, r.Stage, r.Home, stage)
		closeErr := stage.Close()
		if selected, e := s.OpenDirectory(r.Home); e == nil {
			now, e := safeio.DirectoryIdentity(selected)
			c := selected.Close()
			if e == nil && c == nil && now == r.StageID {
				out.Published = true
				out.Committed = true
			}
		}
		if moveErr != nil || closeErr != nil {
			return out, errors.Join(moveErr, closeErr)
		}
	} else {
		out.Published = true
		out.Committed = true
	}
	if err := validateFreshEmptyImage(ctx, s, r.Home, r.StageID, b, home); err != nil {
		return out, err
	}
	if probe != nil {
		if err := probe("empty-published"); err != nil {
			return out, err
		}
	}
	// A retry confirms the actual retained parent barrier even when a prior
	// publication became visible before its original barrier was confirmed.
	root, err := os.OpenRoot(s.Path())
	if err != nil {
		return out, err
	}
	file, err := root.Open(".")
	if err != nil {
		return out, errors.Join(err, root.Close())
	}
	syncErr := file.Sync()
	closeErr = errors.Join(file.Close(), root.Close())
	if syncErr != nil || closeErr != nil {
		return out, errors.Join(syncErr, closeErr)
	}
	r.Phase = "completed"
	next, err := json.Marshal(r)
	if err != nil {
		return out, err
	}
	if err := s.ReplaceModeIfVersion(ctx, emptyHomeRecordName(home), digest(raw), 0600, next, 0600, strictjson.MaxBytes); err != nil {
		return out, err
	}
	out.Durable = true
	out.RecoveryRequired = false
	out.Phase = "empty-home-complete"
	if probe != nil {
		if err := probe("empty-completed"); err != nil {
			return out, err
		}
	}
	return out, nil
}

// resumePendingEmptyHome uses one exact home-derived record. It never scans or
// adopts orphan stages/captures based on a familiar filename.
func resumePendingEmptyHome(ctx context.Context, home string, b Bundle) (handled bool, out StoreOutcome, returnedErr error) {
	abs, err := filepath.Abs(home)
	if err != nil {
		return false, out, err
	}
	parentPath, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return false, out, nil
	}
	final := filepath.Join(parentPath, filepath.Base(abs))
	s, err := safeio.Open(parentPath)
	if err != nil {
		return false, out, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, s.Close()) }()
	raw, err := loadStoreRecord(s, emptyHomeRecordName(final))
	if err != nil || len(raw) == 0 {
		return false, out, err
	}
	r, err := decodeEmptyHomeRecord(raw)
	if err != nil {
		return false, out, err
	}
	if r.Phase == "completed" {
		return false, out, nil
	}
	m, err := s.SelectMetadata(ctx, emptyHomeRecordName(final), safeio.MetadataPrivateOwned)
	if err != nil {
		return true, out, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, m.Close()) }()
	facts, err := m.Facts()
	if err != nil || facts.Kind != "file" || !facts.OwnerVerified || !exactNativeMode(facts.Mode, 0600) {
		return true, out, safeio.ErrChanged
	}
	out, err = runEmptyHomeRecord(ctx, s, final, r, raw, b, nil)
	if err != nil {
		return true, out, &StoreError{out, err}
	}
	return true, out, nil
}
