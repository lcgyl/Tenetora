package safeio

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

// SelectedFile is one explicit native user filename in an already selected
// existing parent. Its held input is not a serializable governance proof.
// Fixed managed paths continue to use components and PublicationProof.
// Selection is read-only. Publish may restore an interrupted replacement and
// reports it. A forced replacement captures the actual target before validating
// its selected version, so its name may briefly be absent. A durable private
// journal precedes capture; complete new bytes publish exclusively. Retained
// previous versions are bounded and never silently discarded.
type SelectedFile struct {
	store                 *Store
	name                  string
	limit                 int64
	parentInfo            fs.FileInfo
	input                 *retainedInput
	inputBytes            []byte
	present, closed, used bool
	latePublication       func() error
	transition            func(string) error
}
type SelectedFileResult struct {
	Status             string   `json:"status"`
	OperationCommitted bool     `json:"operation_committed"`
	SHA256             string   `json:"sha256"`
	Size               int64    `json:"size"`
	RecoveryStatus     string   `json:"recovery_status,omitempty"`
	RecoveryRequired   bool     `json:"recovery_required"`
	RecoveredPrevious  bool     `json:"recovered_previous"`
	BackupRetained     bool     `json:"backup_retained"`
	RecoveryPaths      []string `json:"recovery_paths,omitempty"`
}

func selectedBasename(name string) error {
	if !utf8.ValidString(name) || name == "" || name == "." || name == ".." || len(name) > 4096 || strings.ContainsRune(name, 0) || strings.ContainsRune(name, os.PathSeparator) {
		return errors.New("selected output must be one native filename")
	}
	if runtime.GOOS == "windows" {
		if parts, err := components(name); err != nil || len(parts) != 1 {
			return errors.New("selected output is not a safe native Windows filename")
		}
	}
	return nil
}
func (s *Store) SelectFileBasename(name string, limit int64) (*SelectedFile, error) {
	if err := selectedBasename(name); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 64*1024*1024 {
		return nil, errors.New("selected output snapshot exceeds its bound")
	}
	info, err := s.RootInfo()
	if err != nil {
		return nil, err
	}
	f := &SelectedFile{store: s, name: name, limit: limit, parentInfo: info}
	if err = f.checkParent(); err != nil {
		return nil, err
	}
	_, err = s.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	raw, selected, err := selectRetainedInput(context.Background(), s.root, name, limit, InputAuthored)
	if err != nil {
		return nil, err
	}
	f.input, f.inputBytes = selected, raw
	f.present = true
	if err = f.checkInput(); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func (f *SelectedFile) Exists() bool { return f != nil && f.present }
func (f *SelectedFile) Bytes() []byte {
	if f == nil {
		return nil
	}
	return append([]byte{}, f.inputBytes...)
}
func (f *SelectedFile) Mode() fs.FileMode {
	if f == nil || f.input == nil || f.input.info == nil {
		return 0
	}
	return f.input.info.Mode().Perm()
}
func (f *SelectedFile) Close() error {
	if f == nil || f.closed {
		return nil
	}
	f.closed = true
	if f.input != nil {
		return f.input.Close()
	}
	return nil
}
func (f *SelectedFile) checkParent() error {
	if f == nil || f.closed || f.store == nil {
		return errors.New("selected output is absent or closed")
	}
	path := f.store.Path()
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || !info.IsDir() || redirected(info) {
			return ErrChanged
		}
		if filepath.Dir(current) == current {
			break
		}
	}
	named, err := os.Lstat(path)
	if err != nil || !os.SameFile(f.parentInfo, named) || named.Mode() != f.parentInfo.Mode() {
		return ErrChanged
	}
	opened, err := f.store.RootInfo()
	if err != nil || !os.SameFile(f.parentInfo, opened) {
		return ErrChanged
	}
	return nil
}
func (f *SelectedFile) checkInput() error {
	if err := f.checkParent(); err != nil {
		return err
	}
	if !f.present {
		if _, err := f.store.root.Lstat(f.name); errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return ErrChanged
	}
	return f.input.check(context.Background(), f.store.root, f.name, f.limit)
}
func (f *SelectedFile) Publish(ctx context.Context, content []byte, force bool) (SelectedFileResult, error) {
	return f.publish(ctx, content, force, nil, nil)
}
func (f *SelectedFile) publish(ctx context.Context, content []byte, force bool, before, after func() error) (result SelectedFileResult, returned error) {
	result = SelectedFileResult{Status: "error", SHA256: contentDigest(content), Size: int64(len(content))}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if f == nil || f.closed || f.used {
		return result, errors.New("selected output is absent, closed or already consumed")
	}
	if int64(len(content)) > f.limit {
		return result, errors.New("selected output exceeds its bound")
	}
	if err := mutationSupported(ctx); err != nil {
		return result, err
	}
	recovery, recoveryErr := f.recoverSelected(ctx)
	mergeSelectedRecovery(&result, recovery)
	if recoveryErr != nil {
		return result, recoveryErr
	}
	if recovery.RecoveredPrevious {
		if err := f.refreshSelectedInput(); err != nil {
			return result, err
		}
	}
	if f.present && !force {
		return result, fs.ErrExist
	}
	if err := mutationSupported(ctx); err != nil {
		return result, err
	}
	if err := f.checkInput(); err != nil {
		return result, err
	}
	f.used = true
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return result, err
	}
	temporary := ".tenetora-selected-write-" + hex.EncodeToString(nonce[:])
	file, err := createPrivateFile(ctx, f.store.root, temporary, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return result, err
	}
	defer func() {
		if file != nil {
			file.Close()
		}
	}()
	created, err := file.Stat()
	if err != nil {
		return result, err
	}
	cleanup := func() error {
		current, err := f.store.root.Lstat(temporary)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !os.SameFile(created, current) {
			return ErrChanged
		}
		return f.store.root.Remove(temporary)
	}
	defer func() { _ = cleanup() }()
	count, err := file.Write(content)
	if err == nil && count != len(content) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = file.Chmod(0600)
	}
	if err == nil {
		err = file.Sync()
	}
	if err != nil {
		return result, err
	}
	if before != nil {
		if err = before(); err != nil {
			return result, err
		}
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if err = f.checkInput(); err != nil {
		return result, err
	}
	prepared, info, err := readRegularAt(f.store.root, temporary, f.limit)
	if err != nil || !os.SameFile(created, info) || info.Mode().Perm() != 0600 || !bytes.Equal(prepared, content) {
		return result, ErrChanged
	}
	if f.present {
		replacement, replaceErr := f.replaceSelected(ctx, temporary, created, content)
		mergeSelectedRecovery(&result, replacement)
		if replaceErr != nil {
			if result.OperationCommitted {
				result.Status = "committed-recovery-unconfirmed"
			}
			return result, replaceErr
		}
	} else {
		if f.latePublication != nil {
			if err = f.latePublication(); err != nil {
				return result, err
			}
		}
		if err = f.store.root.Link(temporary, f.name); err != nil {
			return result, err
		}
	}
	result.OperationCommitted = true
	result.Status = "written"
	if err = syncDirectory(f.store.root); err != nil {
		result.Status = "committed-durability-unconfirmed"
		returned = errors.Join(returned, err)
	}
	if after != nil {
		if err = after(); err != nil {
			result.Status = "committed-followup-unconfirmed"
			returned = errors.Join(returned, err)
		}
	}
	checkOutput := func() error {
		if err := f.checkParent(); err != nil {
			return err
		}
		raw, info, err := readRegularAt(f.store.root, f.name, f.limit)
		if err != nil || !os.SameFile(created, info) || info.Mode().Perm() != 0600 || !bytes.Equal(raw, content) {
			return ErrChanged
		}
		return nil
	}
	if err = checkOutput(); err != nil {
		result.Status = "committed-output-changed"
		returned = errors.Join(returned, err)
	}
	if err = cleanup(); err != nil {
		if result.Status == "written" {
			result.Status = "committed-cleanup-unconfirmed"
		}
		returned = errors.Join(returned, err)
	} else if err = syncDirectory(f.store.root); err != nil {
		if result.Status == "written" {
			result.Status = "committed-durability-unconfirmed"
		}
		returned = errors.Join(returned, err)
	}
	if err = checkOutput(); err != nil {
		result.Status = "committed-output-changed"
		returned = errors.Join(returned, err)
	}
	if err = file.Close(); err != nil {
		if result.Status == "written" {
			result.Status = "committed-close-unconfirmed"
		}
		returned = errors.Join(returned, err)
	}
	file = nil
	if ctx.Err() != nil {
		if result.Status == "written" {
			result.Status = "committed-cancelled"
		}
		returned = errors.Join(returned, ctx.Err())
	}
	return result, returned
}
