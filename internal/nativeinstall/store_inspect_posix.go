//go:build darwin || linux

package nativeinstall

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type posixStoreState struct {
	Format          string                    `json:"format"`
	HomeFingerprint string                    `json:"home_fingerprint"`
	Current         safeio.SymlinkProof       `json:"current"`
	History         []safeio.SymlinkProof     `json:"history"`
	Source          safeio.RuntimeAliasProof  `json:"source"`
	Launcher        safeio.RuntimeAliasProof  `json:"launcher"`
	OldLauncher     *safeio.RuntimeAliasProof `json:"old_launcher"`
}

func decodePosixStoreState(raw []byte) (posixStoreState, error) {
	var p posixStoreState
	err := decodeStoreControl(raw, &p, map[string]bool{"old_launcher": true}, "format", "home_fingerprint", "current", "history", "source", "launcher", "old_launcher")
	if err != nil {
		return p, err
	}
	if p.Format != "tenetora-posix-release-store-v1" || !digestPattern.MatchString(p.HomeFingerprint) || len(p.History) == 0 || len(p.History) > StoreReleaseLimit || p.Current.Path != "current" || p.Source.Path != "source" || p.Source.Target != "current" || p.Launcher.Path != "bin/tenetora" || p.Launcher.Target != "../current/bin/tenetora" {
		return p, errors.New("native store state is invalid or exceeds its retained proof bound")
	}
	if p.History[len(p.History)-1] != p.Current {
		return p, errors.New("native store current proof differs from terminal history")
	}
	return p, nil
}
func (i *nativeInspection) storeLink(ctx context.Context, name, target string) error {
	info, err := os.Lstat(filepath.Join(i.store.Path(), filepath.FromSlash(name)))
	if err != nil || !nativeLinkOwner(info) {
		return errors.New("native store link owner or kind is unsafe")
	}
	text, err := i.store.ReadLink(name)
	if err != nil || text != target {
		return errors.New("native store fixed alias or current relation changed")
	}
	if i.storeLinks == nil {
		i.storeLinks = map[string]fs.FileInfo{}
		i.storeTargets = map[string]string{}
	}
	if old := i.storeLinks[name]; old != nil && !os.SameFile(old, info) {
		return safeio.ErrChanged
	}
	i.storeLinks[name] = info
	i.storeTargets[name] = target
	return ctx.Err()
}
func readStoreCurrent(ctx context.Context, i *nativeInspection, r Receipt) (StoreCurrent, error) {
	if r.Activation != StoreActivationPOSIX {
		return StoreCurrent{}, errors.New("native store activation is incompatible with this platform")
	}
	target, err := i.store.ReadLink("current")
	if err != nil || !strings.HasPrefix(target, "releases/") {
		return StoreCurrent{}, errors.New("native current is missing or redirected outside its exact store")
	}
	p, err := storePointer(strings.TrimPrefix(target, "releases/"))
	if err != nil || target != "releases/"+p.ReleaseID {
		return StoreCurrent{}, errors.New("native current target is not a canonical release")
	}
	if err := i.storeLink(ctx, "current", target); err != nil {
		return StoreCurrent{}, err
	}
	return p, nil
}
func inspectStoreActivation(ctx context.Context, i *nativeInspection, b Bundle, r Receipt) error {
	if err := i.storeLink(ctx, "current", "releases/"+releaseID(b)); err != nil {
		return err
	}
	if err := i.storeLink(ctx, "source", "current"); err != nil {
		return err
	}
	return i.storeLink(ctx, "bin/tenetora", "../current/bin/tenetora")
}
func storeReferencedInventory(ctx context.Context, i *nativeInspection, allowed map[string]string) error {
	raw, err := i.readPrivate(ctx, StoreStatePath, strictjson.MaxBytes, 0600)
	if err != nil {
		return err
	}
	st, err := decodePosixStoreState(raw)
	if err != nil || st.HomeFingerprint != i.store.Fingerprint() {
		return errors.Join(errors.New("native store state belongs to another home or is invalid"), err)
	}
	if err := i.store.CheckSymlink(ctx, st.Current); err != nil {
		return err
	}
	if err := i.store.CheckRuntimeAlias(ctx, st.Source, st.Source.Path); err != nil {
		return err
	}
	if err := i.store.CheckRuntimeAlias(ctx, st.Launcher, st.Launcher.Path); err != nil {
		return err
	}
	addLink := func(name string, check func() error) error {
		_, err := i.store.EntryMode(ctx, name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := check(); err != nil {
			return err
		}
		allowed[name] = "link"
		target, err := i.store.ReadLink(name)
		if err != nil {
			return err
		}
		return i.storeLink(ctx, name, target)
	}
	for n, p := range st.History {
		if p.Path != "current" || p.Root != st.HomeFingerprint {
			return errors.New("native store history contains an unrelated pointer")
		}
		for _, name := range []string{p.Anchor, p.Temporary} {
			name := name
			if err := addLink(name, func() error { return i.store.CheckSymlinkFile(ctx, p, name) }); err != nil {
				return err
			}
		}
		if n > 0 {
			before := st.History[n-1]
			name := p.PreviousTemporary
			if err := addLink(name, func() error { return i.store.CheckSymlinkFile(ctx, before, name) }); err != nil {
				return err
			}
		}
	}
	for _, p := range []safeio.RuntimeAliasProof{st.Source, st.Launcher} {
		for _, name := range []string{p.Anchor, p.Temporary} {
			name := name
			if err := addLink(name, func() error { return i.store.CheckRuntimeAlias(ctx, p, name) }); err != nil {
				return err
			}
		}
	}
	if st.OldLauncher != nil {
		p := *st.OldLauncher
		for _, name := range []string{p.Anchor, st.Launcher.PreviousTemporary} {
			name := name
			if err := addLink(name, func() error { return i.store.CheckRuntimeAlias(ctx, p, name) }); err != nil {
				return err
			}
		}
	}
	return nil
}
func marshalPosixState(st posixStoreState) ([]byte, error) {
	raw, err := json.Marshal(st)
	if err == nil {
		_, err = decodePosixStoreState(raw)
	}
	return raw, err
}
