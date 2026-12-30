package safeio

import (
	"bytes"
	"context"
	"errors"
	"os"
	"syscall"
)

type windowsHandoffOriginalKey struct{}
type windowsHandoffOriginal struct {
	root, state, operation, recordSHA string
	fileID, sha                       string
	version                           windowsPublicationChangeVersion
	security                          string
}

// Duplicate first: a failed private-command argument never makes this reader
// close the supplied numeric handle. Ownership of that original handle is
// accepted only after the caller also validates parent, event and worker.
func windowsRetainInheritedHandoff(ctx context.Context, supplied syscall.Handle, named *windowsStoreFile) (selected *os.File, returned error) {
	if named == nil || supplied == 0 || supplied == syscall.InvalidHandle {
		return nil, ErrChanged
	}
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return nil, err
	}
	var duplicate syscall.Handle
	if err := syscall.DuplicateHandle(process, supplied, process, &duplicate, 0, false, syscall.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(duplicate), "inherited original handoff")
	if file == nil {
		return nil, errors.Join(os.ErrInvalid, syscall.CloseHandle(duplicate))
	}
	defer func() {
		if selected == nil {
			returned = errors.Join(returned, file.Close())
		}
	}()
	identity, err := windowsHandleIdentity(file, false)
	if err != nil || identity != named.id {
		return nil, errors.Join(ErrChanged, err)
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return nil, err
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return nil, err
	}
	before, err := windowsPublicationVersion(file)
	if err != nil || before.size != int64(len(named.raw)) {
		return nil, errors.Join(ErrChanged, err)
	}
	security, err := windowsSecuritySnapshot(file)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, len(named.raw))
	if _, err := file.ReadAt(raw, 0); err != nil || !bytes.Equal(raw, named.raw) {
		return nil, errors.Join(ErrChanged, err)
	}
	after, err := windowsPublicationVersion(file)
	if err != nil || before != after {
		return nil, errors.Join(ErrChanged, err)
	}
	currentSecurity, err := windowsSecuritySnapshot(file)
	if err != nil || security != currentSecurity {
		return nil, errors.Join(ErrChanged, err)
	}
	if err := named.check(ctx); err != nil {
		return nil, err
	}
	return file, nil
}

func windowsCheckHandoffOriginal(ctx context.Context, r windowsStoreRecord, recordSHA string, file *windowsStoreFile) error {
	proof, ok := ctx.Value(windowsHandoffOriginalKey{}).(windowsHandoffOriginal)
	if !ok {
		return nil // Only a live continuation supplies this retained selection.
	}
	if file == nil {
		return ErrChanged
	}
	if proof.root != r.RootID || proof.state != r.StateID || proof.operation != r.Operation || proof.recordSHA != recordSHA || proof.fileID != file.id.String() || proof.sha != contentDigest(file.raw) {
		return ErrChanged
	}
	version, err := windowsPublicationVersion(file.file)
	if err != nil || version != proof.version {
		return errors.Join(ErrChanged, err)
	}
	security, err := windowsSecuritySnapshot(file.file)
	if err != nil || security != proof.security {
		return errors.Join(ErrChanged, err)
	}
	return file.check(ctx)
}
