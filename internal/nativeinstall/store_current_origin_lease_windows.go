//go:build windows

package nativeinstall

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// The parent lease precedes the home lease. A reference grants recovery only
// for its actual Before/After pair, never for a new same-byte publication.
type windowsCurrentOriginLease struct {
	parent      *safeio.Store
	held        *safeio.NativeLock
	input       *safeio.InputVersion
	ref         WindowsCurrentOriginReference
	publication FreshPublication
	raw         []byte
}

func validateWindowsCurrentOriginReference(parent *safeio.Store, home string, publication FreshPublication, ref WindowsCurrentOriginReference) (string, error) {
	absolute, err := installregistry.NormalizePath(home, "")
	if err != nil {
		return "", err
	}
	name := windowsCurrentOriginName(absolute)
	if ref.Format != windowsCurrentOriginReferenceFormat || ref.Parent != parent.Fingerprint() || ref.Home != digest([]byte(absolute)) || ref.RootID != publication.RootID || ref.Manifest != publication.ManifestSHA256 || ref.After.Path != name || ref.After.Mode != 0600 || ref.Lock.Path != name+".lock" || len(ref.Lock.Parents) == 0 || ref.Lock.Parents[0].ID != ref.After.ParentID || ref.Confirmed != (ref.Native != nil) {
		return "", safeio.ErrChanged
	}
	if ref.Before.Format != "" {
		if ref.Before.Path != name || ref.Before.ParentID != ref.After.ParentID || ref.Before.FileID == ref.After.FileID || ref.Before.Mode != 0600 {
			return "", safeio.ErrChanged
		}
		if err := parent.ValidatePublicationProof(ref.Before); err != nil {
			return "", err
		}
	} else {
		return "", safeio.ErrChanged
	}
	if err := parent.ValidatePublicationProof(ref.After); err != nil {
		return "", err
	}
	if ref.Native != nil && (ref.Native.Path != name || ref.Native.ID != ref.After.FileID || ref.Native.SHA256 != ref.After.SHA || len(ref.Native.Parents) == 0 || ref.Native.Parents[0].ID != ref.After.ParentID) {
		return "", safeio.ErrChanged
	}
	return name, nil
}

func openWindowsCurrentOriginLease(ctx context.Context, parent *safeio.Store, home string, publication FreshPublication, ref WindowsCurrentOriginReference) (*windowsCurrentOriginLease, error) {
	name, err := validateWindowsCurrentOriginReference(parent, home, publication, ref)
	if err != nil {
		return nil, err
	}
	held, err := parent.LockExistingNative(ctx, name+".lock")
	if err != nil {
		return nil, err
	}
	if err := held.CheckWindowsFile(ctx, ref.Lock); err != nil {
		return nil, errors.Join(err, held.Close())
	}
	return &windowsCurrentOriginLease{parent: parent, held: held, ref: ref, publication: publication}, nil
}

func (l *windowsCurrentOriginLease) Close() error {
	var err error
	if l.input != nil {
		err = l.input.Close()
	}
	return errors.Join(err, l.held.Close())
}

func (l *windowsCurrentOriginLease) checkPayload(raw []byte) error {
	var origin windowsCurrentOrigin
	if err := decodeStoreControl(raw, &origin, map[string]bool{"publication": true}, "format", "home", "manifest", "publication"); err != nil {
		return err
	}
	if origin.Format != windowsCurrentOriginFormat || origin.Home != l.ref.Home || origin.Manifest != l.ref.Manifest || origin.Publication == nil || !reflect.DeepEqual(*origin.Publication, l.publication) {
		return safeio.ErrChanged
	}
	return nil
}

func (l *windowsCurrentOriginLease) Check(ctx context.Context) error {
	if !l.ref.Confirmed || l.ref.Native == nil || l.input == nil || l.ref.Before.Format == "" {
		return safeio.ErrChanged
	}
	return errors.Join(l.held.CheckWindowsFile(ctx, l.ref.Lock), l.parent.CheckPublication(ctx, l.ref.After), l.parent.CheckWindowsRetirementFile(ctx, *l.ref.Native, l.ref.After.Path, l.input))
}

func (l *windowsCurrentOriginLease) Confirm(ctx context.Context, observe windowsOriginObserver) (writes bool, returned error) {
	if l.ref.Before.Format == "" {
		return false, safeio.ErrChanged
	}
	if err := l.held.CheckWindowsFile(ctx, l.ref.Lock); err != nil {
		return false, err
	}
	// Authenticate the original proposal through its issued anchor before any
	// recovery. Its native profile seals the original private descriptor.
	raw, anchor, err := l.parent.SelectPublicationAnchorInput(ctx, l.ref.After, strictjson.MaxBytes)
	if err != nil {
		return false, err
	}
	if err := errors.Join(l.checkPayload(raw), anchor.Close()); err != nil {
		return false, err
	}
	if !l.ref.Confirmed && l.ref.Before.Format != "" {
		out, err := l.parent.RecoverFixedPublication(ctx, l.ref.Before, l.ref.After)
		var applied interface{ NamespaceApplied() bool }
		writes = err == nil && out.Status != "not-needed" || errors.As(err, &applied) && applied.NamespaceApplied()
		if err != nil {
			return writes, err
		}
	}
	raw, input, err := l.parent.SelectPublicationInput(ctx, l.ref.After, l.ref.After.Path, strictjson.MaxBytes)
	if err != nil && !l.ref.Confirmed && l.ref.Before.Format != "" {
		// Recovery may have settled the actual Before. Reuse only the original
		// After inode; a new publisher would lose the creator's identity.
		_, before, beforeErr := l.parent.SelectPublicationInput(ctx, l.ref.Before, l.ref.Before.Path, strictjson.MaxBytes)
		if beforeErr != nil {
			return writes, errors.Join(err, beforeErr)
		}
		if err := errors.Join(before.Check(ctx, l.parent, l.ref.Before.Path), before.Close()); err != nil {
			return writes, err
		}
		if err := l.parent.RestorePreviousPublication(ctx, l.ref.After, &l.ref.Before); err != nil {
			var applied interface{ NamespaceApplied() bool }
			writes = writes || errors.As(err, &applied) && applied.NamespaceApplied()
			return writes, err
		}
		writes = true
		raw, input, err = l.parent.SelectPublicationInput(ctx, l.ref.After, l.ref.After.Path, strictjson.MaxBytes)
	}
	if err != nil {
		return writes, err
	}
	l.input = input
	if err := l.checkPayload(raw); err != nil {
		return writes, err
	}
	l.raw = raw
	if l.ref.Confirmed {
		return writes, l.Check(ctx)
	}
	// This is the first public native baseline, after the producer/recovery
	// writer has closed. Candidate cached file times are never promoted here.
	native, err := l.parent.SelectWindowsRetirementFile(ctx, l.ref.After.Path, input)
	if err != nil {
		return writes, err
	}
	l.ref.Confirmed, l.ref.Native = true, &native
	if observe == nil {
		return writes, safeio.ErrChanged
	}
	if err := observe(l.ref); err != nil {
		return writes, err
	}
	return writes, l.Check(ctx)
}

func windowsOriginPublication(descriptor windowsCurrentStoreDescriptor, state windowsCurrentStoreState) FreshPublication {
	return FreshPublication{RootID: state.RootID, ManifestSHA256: state.Origin.Manifest, Skeleton: &descriptor.Skeleton, Journal: &descriptor.Journal, Descriptor: state.Descriptor, Receipt: state.Receipt}
}

func windowsOriginNameForStore(s *safeio.Store) string {
	return windowsCurrentOriginName(filepath.Clean(s.Path()))
}
