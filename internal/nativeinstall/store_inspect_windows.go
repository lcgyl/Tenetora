//go:build windows

package nativeinstall

import (
	"bytes"
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

func readStoreCurrent(ctx context.Context, i *nativeInspection, r Receipt) (StoreCurrent, error) {
	if r.Activation == StoreActivationWindowsCurrent {
		selected, err := i.loadWindowsCurrentStore(ctx)
		if err != nil {
			return StoreCurrent{}, err
		}
		current := *selected.state.Current
		if err := i.store.CheckSymlink(ctx, current); err != nil {
			return StoreCurrent{}, err
		}
		i.extraChecks = append(i.extraChecks, func(ctx context.Context) error { return i.store.CheckSymlink(ctx, current) })
		return storePointer(current.TargetRoot[len("releases/"):])
	}
	if r.Activation != StoreActivationWindows {
		return StoreCurrent{}, errors.New("Windows native store requires the exact copy activation")
	}
	raw, err := i.readPrivate(ctx, "current", strictjson.MaxBytes, 0600)
	if err != nil {
		return StoreCurrent{}, err
	}
	p, err := DecodeStoreCurrent(raw)
	if err != nil {
		return StoreCurrent{}, err
	}
	canonical, err := EncodeStoreCurrent(p)
	if err != nil || !bytes.Equal(raw, canonical) {
		return StoreCurrent{}, errors.New("native current pointer is not the exact canonical record")
	}
	return p, nil
}
func inspectStoreActivation(ctx context.Context, i *nativeInspection, b Bundle, r Receipt) error {
	if r.Activation == StoreActivationWindowsCurrent {
		return i.inspectWindowsCurrentActivation(ctx, b)
	}
	if r.Activation != StoreActivationWindows {
		return errors.New("Windows native store activation differs from this platform")
	}
	source, err := i.readPrivate(ctx, "source", strictjson.MaxBytes, 0600)
	if err != nil {
		return err
	}
	p, err := DecodeStoreCurrent(source)
	if err != nil {
		return err
	}
	// The source locator must be exactly the same canonical pointer bytes, not
	// merely a second independently valid release selected from the store.
	expected, err := EncodeStoreCurrent(StoreCurrent{StoreCurrentFormat, r.ReleaseID, r.ManifestSHA256})
	if err != nil || !bytes.Equal(source, expected) {
		return errors.Join(errors.New("native source/current pointers differ"), err)
	}
	if p.ReleaseID != r.ReleaseID || p.ManifestSHA256 != r.ManifestSHA256 {
		return errors.New("native source locator differs from current")
	}
	launcher, err := i.readPrivate(ctx, "bin/tenetora.exe", 64*1024*1024, 0700)
	if err != nil {
		return err
	}
	if !bytes.Equal(launcher, b.Binary) {
		return errors.New("native stable executable differs from its exact immutable current source")
	}
	i.launcher = r.Launcher
	return nil
}
func storeReferencedInventory(ctx context.Context, i *nativeInspection, allowed map[string]string) error {
	if _, ok := i.platformStore.(*windowsCurrentStoreInspection); ok {
		return i.windowsCurrentInventory(ctx, allowed)
	}
	if i.proposalCheck != nil {
		if err := i.proposalCheck(ctx); err != nil {
			return err
		}
		for _, name := range []string{"state", "state/go-v1", "state/go-v1/release-store"} {
			allowed[name] = "directory"
		}
		for _, name := range i.proposalPaths {
			allowed[name] = "file"
		}
		return nil
	}
	if err := i.store.InspectWindowsReleaseStoreControl(ctx); err != nil {
		return err
	}
	// Control children are deliberately exact. No prefix, arbitrary backup or
	// generalized hidden-file namespace is admitted by static inspection.
	for name, kind := range map[string]string{"state": "directory", "state/go-v1": "directory", "state/go-v1/release-store": "directory", StoreStatePath: "file", StoreLockPath: "file"} {
		allowed[name] = kind
	}
	return nil
}
